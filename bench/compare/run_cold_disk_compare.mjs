#!/usr/bin/env node
/**
 * ZDB Track C — Reproducible Incompressible Cold-Disk Benchmark Runner
 *
 * Generates high-entropy incompressible ~2 KiB payloads (`crypto.randomBytes(1536).toString("base64")`)
 * to prevent SSTable compression shortcuts, caps ZDB's BlockCache (`--block-cache-mb 32`), measures
 * exact on-disk size, and benchmarks cold Point-Get + cold Indexed Range+Sort LIMIT 20.
 *
 * Usage:
 *   node bench/compare/run_cold_disk_compare.mjs --smoke
 *   node bench/compare/run_cold_disk_compare.mjs --records 100000 --block-cache-mb 32
 *
 * True OS-cold-cache two-phase run on Linux:
 *   node bench/compare/run_cold_disk_compare.mjs --phase seed --data-dir /tmp/zdb-cold --records 100000 --block-cache-mb 32
 *   sudo sh -c 'sync && echo 3 > /proc/sys/vm/drop_caches'
 *   node bench/compare/run_cold_disk_compare.mjs --phase read --data-dir /tmp/zdb-cold --records 100000 --block-cache-mb 32
 */

import { spawn } from "node:child_process";
import crypto from "node:crypto";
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

function parsePositiveInt(raw, flagName) {
  const n = Number.parseInt(raw, 10);
  if (!Number.isFinite(n) || n <= 0) {
    throw new Error(`Invalid integer for ${flagName}: "${raw}"`);
  }
  return n;
}

function parseArgs(argv) {
  const opts = {
    records: null,
    blockCacheMb: 32,
    clients: 16,
    reads: null,
    queries: null,
    phase: "all",
    dataDir: "",
    url: "",
    serverBin: path.resolve(REPO_ROOT, "zig-out", "bin", "zdb-server"),
    token: process.env.ZDB_TOKEN || "",
    smoke: false,
    json: false,
    jsonOnly: false,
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
    } else if (flag === "--records") {
      opts.records = parsePositiveInt(val(), "--records");
    } else if (flag === "--block-cache-mb") {
      opts.blockCacheMb = parsePositiveInt(val(), "--block-cache-mb");
    } else if (flag === "--clients") {
      opts.clients = parsePositiveInt(val(), "--clients");
    } else if (flag === "--reads") {
      opts.reads = parsePositiveInt(val(), "--reads");
    } else if (flag === "--queries") {
      opts.queries = parsePositiveInt(val(), "--queries");
    } else if (flag === "--phase") {
      const p = val().toLowerCase();
      if (p !== "all" && p !== "seed" && p !== "read") {
        throw new Error(`Invalid --phase "${p}" (expected all, seed, or read)`);
      }
      opts.phase = p;
    } else if (flag === "--data-dir") {
      opts.dataDir = path.resolve(val());
    } else if (flag === "--url") {
      opts.url = val();
    } else if (flag === "--server-bin") {
      opts.serverBin = path.resolve(val());
    } else if (flag === "--token") {
      opts.token = val();
    } else {
      throw new Error(`Unknown flag: ${a} (run with --help for usage)`);
    }
  }

  if (opts.records === null) opts.records = opts.smoke ? 1000 : 100_000;
  if (opts.reads === null) opts.reads = opts.smoke ? 500 : 5000;
  if (opts.queries === null) opts.queries = opts.smoke ? 100 : 500;

  if (opts.phase === "read" && !opts.dataDir && !opts.url) {
    throw new Error("--phase read requires --data-dir <path> (from a prior --phase seed run) or --url <ws://...>");
  }

  return opts;
}

function printHelp() {
  console.log(`ZDB Track C — Reproducible Incompressible Cold-Disk Benchmark Runner

Usage:
  node bench/compare/run_cold_disk_compare.mjs [OPTIONS]

Options:
  --smoke                      Fast smoke preset (1,000 records, 500 reads, 100 range queries)
  --records <N>                Number of ~2 KiB incompressible records (default: 100000; 1000 in --smoke)
  --block-cache-mb <MB>        ZDB SSTable BlockCache cap in MiB (default: 32)
  --clients <N>                Concurrent WebSocket reader clients (default: 16)
  --reads <N>                  Total random Point-Get reads (default: 5000; 500 in --smoke)
  --queries <N>                Total Indexed Range+Sort LIMIT 20 queries (default: 500; 100 in --smoke)
  --phase <all|seed|read>      Run full cycle (restarts server between seed & read), seed only, or read only
  --data-dir <path>            Persistent data directory (required for two-phase Linux drop_caches runs)
  --url <ws://...>             Connect to an externally managed zdb-server
  --server-bin <path>          Path to zdb-server binary (default: ./zig-out/bin/zdb-server)
  --token <jwt>                Bearer JWT for authenticated zdb-server (or ZDB_TOKEN env)
  --json                       Append a machine-readable JSON summary block
  --json-only                  Emit only JSON to stdout (logs go to stderr)
  -h, --help                   Show this help message

True Linux Cold-Cache Workflow:
  1. node bench/compare/run_cold_disk_compare.mjs --phase seed --data-dir /tmp/zdb-cold --records 100000 --block-cache-mb 32
  2. sudo sh -c 'sync && echo 3 > /proc/sys/vm/drop_caches'
  3. node bench/compare/run_cold_disk_compare.mjs --phase read --data-dir /tmp/zdb-cold --records 100000 --block-cache-mb 32`);
}

function makeIncompressibleDoc(i) {
  // 1536 random bytes -> 2048-byte base64 string (~2 KiB incompressible payload)
  const blob = crypto.randomBytes(1536).toString("base64");
  return {
    doc_id: `c_${String(i).padStart(6, "0")}`,
    status: STATUSES[i % 3],
    score: (i * 7919) % 100_000,
    owner: `u_${String(i % 200).padStart(3, "0")}`,
    blob,
  };
}

function rangeWindowForRecords(records) {
  // Score space is [0, 99_999], 1/3 are status == "open".
  // At 100k records, window=1500 has ~500 open docs; at 1k records, window=25000 has ~83 open docs.
  if (records >= 50_000) return 1500;
  return Math.min(90_000, Math.max(1500, Math.ceil(25_000_000 / Math.max(records, 100))));
}

function dirSizeBytes(dirPath) {
  if (!dirPath || !fs.existsSync(dirPath)) return 0;
  let total = 0;
  const entries = fs.readdirSync(dirPath, { withFileTypes: true });
  for (const ent of entries) {
    const full = path.join(dirPath, ent.name);
    if (ent.isDirectory()) {
      total += dirSizeBytes(full);
    } else if (ent.isFile()) {
      total += fs.statSync(full).size;
    }
  }
  return total;
}

function percentile(sorted, p) {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.floor((sorted.length * p) / 100)));
  return Number(sorted[idx].toFixed(3));
}

function summarize(latenciesMs, elapsedNs, errors = 0) {
  const sorted = [...latenciesMs].sort((a, b) => a - b);
  const elapsedS = Number(elapsedNs) / 1e9;
  return {
    ops: sorted.length,
    errors,
    elapsed_s: Number(elapsedS.toFixed(3)),
    ops_per_sec: Number((sorted.length / Math.max(elapsedS, 1e-9)).toFixed(1)),
    p50_ms: percentile(sorted, 50),
    p95_ms: percentile(sorted, 95),
    p99_ms: percentile(sorted, 99),
  };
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

async function waitForHealthz(httpBase, timeoutMs = 30_000) {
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

async function startServer(serverBin, dataDir, blockCacheMb) {
  if (!fs.existsSync(serverBin)) {
    throw new Error(
      `zdb-server binary not found at "${serverBin}". Build it first with:\n  zig build -Doptimize=ReleaseFast server`,
    );
  }
  fs.mkdirSync(dataDir, { recursive: true });
  const port = await pickFreePort();
  const listen = `127.0.0.1:${port}`;
  const child = spawn(
    serverBin,
    ["--dev", "--listen", listen, "--data-dir", dataDir, "--block-cache-mb", String(blockCacheMb)],
    { stdio: ["ignore", "ignore", "pipe"] },
  );

  let stderrTail = "";
  child.stderr?.on("data", (chunk) => {
    stderrTail = (stderrTail + chunk.toString("utf8")).slice(-2048);
  });

  let exited = false;
  child.once("exit", () => {
    exited = true;
  });

  const stop = async () => {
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
        }, 5000);
        timer.unref?.();
        child.once("exit", () => {
          clearTimeout(timer);
          resolve();
        });
      });
    }
  };
  const unregister = registerCleanup(stop);

  try {
    await waitForHealthz(`http://${listen}`, 30_000);
  } catch (err) {
    await stop();
    unregister();
    throw new Error(`${err.message}${stderrTail ? `\nServer stderr:\n${stderrTail}` : ""}`);
  }

  return {
    wsUrl: `ws://${listen}/ws`,
    stop: async () => {
      unregister();
      await stop();
    },
  };
}

async function runConcurrentTotal(nClients, totalOps, makeConn, closeConn, opFn) {
  const effectiveClients = Math.min(nClients, Math.max(1, totalOps));
  const conns = await Promise.all(Array.from({ length: effectiveClients }, (_, tid) => makeConn(tid)));
  const base = Math.floor(totalOps / effectiveClients);
  const rem = totalOps % effectiveClients;

  const allLats = [];
  let errors = 0;
  const tStart = process.hrtime.bigint();
  try {
    await Promise.all(
      conns.map(async (conn, tid) => {
        const count = base + (tid < rem ? 1 : 0);
        const startOp = tid * base + Math.min(tid, rem);
        const localLats = new Array(count);
        let ok = 0;
        for (let j = 0; j < count; j++) {
          const t0 = process.hrtime.bigint();
          try {
            await opFn(conn, tid, startOp + j);
            localLats[ok++] = Number(process.hrtime.bigint() - t0) / 1e6;
          } catch (err) {
            errors += 1;
            if (errors <= 3) process.stderr.write(`  [worker ${tid}] error: ${err?.message || err}\n`);
          }
        }
        for (let k = 0; k < ok; k++) allLats.push(localLats[k]);
      }),
    );
  } finally {
    const elapsedNs = process.hrtime.bigint() - tStart;
    await Promise.all(conns.map((c) => closeConn(c).catch(() => {})));
    return summarize(allLats, elapsedNs, errors);
  }
}

async function seedDataset(wsUrl, token, records, clients, log) {
  const mkClient = async (tag) => {
    const c = new ZdbClient({ url: wsUrl, token: token || undefined, clientId: `cold-${tag}`, requestTimeoutMs: 60_000 });
    await c.connect();
    return c;
  };

  const setup = await mkClient("setup");
  try {
    await setup.ensureIndex({
      name: "cold_status_score",
      collectionPattern: "/cold/$docId",
      kind: "composite",
      state: "ready",
      fields: [
        { name: "status", direction: "asc" },
        { name: "score", direction: "desc" },
      ],
    });
  } finally {
    await setup.close();
  }

  log(`  [seed] Writing ${records.toLocaleString("en-US")} incompressible ~2 KiB documents across ${clients} clients ...`);
  const t0 = process.hrtime.bigint();
  const res = await runConcurrentTotal(
    clients,
    records,
    (tid) => mkClient(`seed-${tid}`),
    (c) => c.close(),
    async (c, _tid, idx) => {
      await c.doc(`/cold/c_${String(idx).padStart(6, "0")}`).set(makeIncompressibleDoc(idx), {
        mutationId: `cold-seed-${idx}`,
      });
    },
  );
  if (res.errors > 0) throw new Error(`Cold-disk seed encountered ${res.errors} errors`);
  const seedS = Number((Number(process.hrtime.bigint() - t0) / 1e9).toFixed(2));
  log(`  [seed] Completed in ${seedS}s (${res.ops_per_sec.toFixed(1)} writes/s)`);
  return { seed_s: seedS, seed_writes_per_sec: res.ops_per_sec };
}

async function runColdReads(wsUrl, token, opts, log) {
  const mkClient = async (tag) => {
    const c = new ZdbClient({ url: wsUrl, token: token || undefined, clientId: `cold-${tag}`, requestTimeoutMs: 60_000 });
    await c.connect();
    return c;
  };

  // Deterministic pseudo-random key permutation across [0, opts.records)
  const stride = 7919;
  log(`  [read] Running ${opts.reads.toLocaleString("en-US")} cold Point-Gets (${opts.clients}c) ...`);
  const coldPointGet = await runConcurrentTotal(
    opts.clients,
    opts.reads,
    (tid) => mkClient(`get-${tid}`),
    (c) => c.close(),
    async (c, _tid, opIdx) => {
      const idx = (opIdx * stride + 104729) % opts.records;
      const v = await c.doc(`/cold/c_${String(idx).padStart(6, "0")}`).get();
      if (v === ABSENT) throw new Error(`missing cold record c_${idx}`);
    },
  );

  const windowSize = rangeWindowForRecords(opts.records);
  const maxLo = Math.max(1, 100_000 - windowSize);
  log(`  [read] Running ${opts.queries.toLocaleString("en-US")} cold Indexed Range+Sort LIMIT 20 queries (${opts.clients}c) ...`);
  const coldRange = await runConcurrentTotal(
    opts.clients,
    opts.queries,
    (tid) => mkClient(`rng-${tid}`),
    (c) => c.close(),
    async (c, _tid, opIdx) => {
      const lo = (opIdx * 2657 + 131) % maxLo;
      const rows = await c
        .collection("/cold")
        .where("status", "==", "open")
        .where("score", ">=", lo)
        .where("score", "<=", lo + windowSize)
        .orderBy("score", "desc")
        .limit(20)
        .get();
      if (rows.length === 0) throw new Error("cold range query returned 0 rows");
    },
  );

  return { cold_point_get: coldPointGet, cold_range_limit20: coldRange };
}

function fmtNum(n) {
  return Number(n).toLocaleString("en-US", { maximumFractionDigits: 1 });
}

function printLinuxDropCacheInstructions(dataDir, opts, log) {
  const targetDir = dataDir || "/tmp/zdb-cold-bench";
  log("");
  log("True Cold-Disk OS Page Cache Drop Instructions (Linux):");
  log(`  1. Seed & flush to disk:`);
  log(`     node bench/compare/run_cold_disk_compare.mjs --phase seed --data-dir ${targetDir} --records ${opts.records} --block-cache-mb ${opts.blockCacheMb}`);
  log(`  2. Drop Linux OS page cache, dentries, and inodes (requires root/sudo):`);
  log(`     sudo sh -c 'sync && echo 3 > /proc/sys/vm/drop_caches'`);
  log(`  3. Measure true cold-disk reads against a freshly booted zdb-server:`);
  log(`     node bench/compare/run_cold_disk_compare.mjs --phase read --data-dir ${targetDir} --records ${opts.records} --block-cache-mb ${opts.blockCacheMb}`);
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.help) {
    printHelp();
    return;
  }

  const log = (msg) => {
    if (opts.jsonOnly) process.stderr.write(`${msg}\n`);
    else console.log(msg);
  };

  const ephemeralDir = !opts.dataDir && !opts.url;
  const dataDir = opts.dataDir || (opts.url ? "" : fs.mkdtempSync(path.join(os.tmpdir(), "zdb-cold-compare-")));
  let unregisterTemp = null;
  if (ephemeralDir) {
    unregisterTemp = registerCleanup(() => fs.rmSync(dataDir, { recursive: true, force: true }));
  }

  log(
    `ZDB Track C (Incompressible Cold-Disk) — Node ${process.version} | phase=${opts.phase} | records=${opts.records} | block-cache=${opts.blockCacheMb} MiB | clients=${opts.clients}${opts.smoke ? " (--smoke)" : ""}`,
  );

  let seedStats = null;
  let readStats = null;
  let diskBytes = 0;

  try {
    if (opts.phase === "all" || opts.phase === "seed") {
      if (opts.url) {
        seedStats = await seedDataset(opts.url, opts.token, opts.records, opts.clients, log);
      } else {
        const srv = await startServer(opts.serverBin, dataDir, opts.blockCacheMb);
        try {
          seedStats = await seedDataset(srv.wsUrl, opts.token, opts.records, opts.clients, log);
        } finally {
          await srv.stop();
        }
      }
    }

    if (dataDir) {
      diskBytes = dirSizeBytes(dataDir);
    }

    if (opts.phase === "all" || opts.phase === "read") {
      if (opts.url) {
        readStats = await runColdReads(opts.url, opts.token, opts, log);
      } else {
        log(`  [server] Starting fresh zdb-server (--block-cache-mb=${opts.blockCacheMb}) so in-process BlockCache is cold ...`);
        const srv = await startServer(opts.serverBin, dataDir, opts.blockCacheMb);
        try {
          readStats = await runColdReads(srv.wsUrl, opts.token, opts, log);
        } finally {
          await srv.stop();
        }
      }
      if (dataDir) {
        diskBytes = dirSizeBytes(dataDir);
      }
    }

    const diskMib = Number((diskBytes / (1024 * 1024)).toFixed(2));
    const cacheRatio = Number((diskMib / opts.blockCacheMb).toFixed(2));

    const payload = {
      track: "C",
      node_version: process.version,
      platform: `${os.platform()}/${os.arch()}`,
      phase: opts.phase,
      smoke: opts.smoke,
      records: opts.records,
      payload_bytes_approx: 2048,
      block_cache_mb: opts.blockCacheMb,
      clients: opts.clients,
      disk_bytes: diskBytes,
      disk_mib: diskMib,
      dataset_to_cache_ratio: cacheRatio,
      seed: seedStats,
      reads: readStats,
    };

    if (opts.jsonOnly) {
      console.log(JSON.stringify(payload, null, 2));
      return;
    }

    console.log("");
    console.log(`### Track C Cold-Disk Summary (${opts.records.toLocaleString("en-US")} × ~2 KiB incompressible docs, BlockCache=${opts.blockCacheMb} MiB)`);
    console.log("");
    console.log("| Metric | Value |");
    console.log("| :--- | ---: |");
    console.log(`| **On-Disk Dataset Size** | **${diskBytes > 0 ? `${diskMib} MiB (${diskBytes.toLocaleString("en-US")} B)` : "N/A (external --url)"}** |`);
    if (diskBytes > 0) {
      console.log(`| **Dataset / BlockCache Ratio** | **${cacheRatio}×** (${diskMib} MiB / ${opts.blockCacheMb} MiB) |`);
    }
    if (seedStats) {
      console.log(`| **Seed Throughput** | ${fmtNum(seedStats.seed_writes_per_sec)} writes/s (${seedStats.seed_s}s) |`);
    }
    if (readStats) {
      const pg = readStats.cold_point_get;
      const rg = readStats.cold_range_limit20;
      console.log(`| **Cold Point-Get (${opts.clients}c, ${pg.ops} ops)** | **${fmtNum(pg.ops_per_sec)} ops/s** (p50 ${pg.p50_ms.toFixed(3)} ms · p95 ${pg.p95_ms.toFixed(3)} ms · p99 ${pg.p99_ms.toFixed(3)} ms · err ${pg.errors}) |`);
      console.log(`| **Cold Range+Sort LIMIT 20 (${opts.clients}c, ${rg.ops} ops)** | **${fmtNum(rg.ops_per_sec)} ops/s** (p50 ${rg.p50_ms.toFixed(3)} ms · p95 ${rg.p95_ms.toFixed(3)} ms · p99 ${rg.p99_ms.toFixed(3)} ms · err ${rg.errors}) |`);
    }

    if (opts.phase === "seed") {
      printLinuxDropCacheInstructions(dataDir, opts, console.log);
    } else if (opts.phase === "all") {
      console.log("");
      console.log("> Note: `--phase all` restarts `zdb-server` to clear ZDB's in-process BlockCache, but OS page cache remains warm unless cleared.");
      printLinuxDropCacheInstructions(ephemeralDir ? "/tmp/zdb-cold-bench" : dataDir, opts, console.log);
    }

    if (opts.json) {
      console.log("");
      console.log("=== JSON SUMMARY ===");
      console.log(JSON.stringify(payload, null, 2));
    }
  } finally {
    if (unregisterTemp) unregisterTemp();
    if (ephemeralDir) {
      fs.rmSync(dataDir, { recursive: true, force: true });
    }
  }
}

main()
  .catch((err) => {
    process.stderr.write(`Error: ${err?.message || err}\n`);
    process.exitCode = 1;
  })
  .finally(() => runAllCleanups());
