#!/usr/bin/env node
import assert from "node:assert/strict";
import { mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { connected, hostDetails, launch, options, printReport, scoped, wireDatabase } from "./comparison.mjs";
import { points, ranges, seed, verifyPlan } from "./client_workloads.mjs";
import { fixture } from "./fixtures.mjs";

function footprint(dir) {
  let bytes = 0;
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const name = join(dir, entry.name);
    if (entry.isDirectory()) bytes += footprint(name);
    else if (entry.isFile()) bytes += statSync(name).size;
  }
  return bytes;
}

async function single(opts, engine, dir) {
  const { records, cache, phase, clients, reads, queries, url } = opts;
  const f = fixture(records, true);
  const data = join(dir, "data");
  const marker = join(dir, "fixture.json");
  const metadata = { recipe: "hemefox-cold-v1", engine, records };
  const result = {
    blob_bytes: 2048, window: f.width, block_cache_mib: url ? null : cache,
    process_restart_per_workload: !url, os_cache: "uncontrolled", workloads: {},
  };

  // The server must have exited before measuring the next operation type.
  async function session(run) {
    return scoped(async (_, defer) => {
      const db = await wireDatabase(opts, engine, data, defer, "cold", cache);
      await run(db);
      result.info = db.info;
    }, data);
  }

  if (phase !== "read") {
    if (!url) {
      mkdirSync(dir, { recursive: true });
      assert.equal(readdirSync(dir).length, 0, "Seeding requires an empty directory");
      mkdirSync(data);
    }
    await session(async db => {
      result.seed_s = await seed(db, f, clients);
      await verifyPlan(db, f);
    });
    if (!url) writeFileSync(marker, JSON.stringify(metadata), { flag: "wx" });
  }
  if (!url) {
    assert.deepEqual(JSON.parse(readFileSync(marker)), metadata, "Wrong dataset");
    result.disk_bytes = footprint(data);
    result.disk_to_cache = result.disk_bytes / (cache * 1024 ** 2);
    result.blob_to_cache = 2048 * records / (cache * 1024 ** 2);
  }
  if (phase !== "seed") {
    for (const [key, n, measure] of [["point_get", reads, points], ["range", queries, ranges]]) {
      console.error(engine, key, n);
      await session(async db => {
        result.workloads[key] = await connected(db, clients, key, pool => measure(pool, n, f));
        await verifyPlan(db, f);
      });
    }
  }
  return result;
}

export async function run(opts) {
  const { smoke, records, clients, phase, reads, queries } = opts;
  const started = new Date().toISOString(), host = hostDetails(), results = [];
  for (const engine of opts.engines) {
    console.error(engine, phase, records, "documents");
    results.push(await scoped(dir => single(opts, engine, dir), opts.directory));
  }
  return { suite: "cold-disk", format: 2, started, completed: new Date().toISOString(),
    host, phase, smoke, records, clients, reads, queries, results };
}

if (import.meta.main) await launch(async () => {
  const opts = options(process.argv.slice(2), true);
  if (opts.help) return console.log(`node bench/compare/run_cold_disk_compare.mjs [options]

  --engines hemefox,zig                 Default hemefox
  --records 100000 --block-cache-mb 32 --clients 16 --reads 5000 --queries 500
  --phase all | seed | read             Default all
  --data-dir PATH                       Retains a single engine's dataset between phases
  --server-bin PATH --zig-bin PATH      Override the managed executables
  --url WS_URL --token JWT              Disposable external server, no restart or cache controls
  --smoke --json --json-only

Each managed read workload gets its own server restart. The OS page cache is uncontrolled.`);
  const report = await run(opts);
  for (const r of report.results) {
    if (r.disk_bytes) console.error(r.info.label, r.disk_bytes, "bytes,", r.disk_to_cache.toFixed(2), "times block cache");
  }
  printReport(opts, report);
});
