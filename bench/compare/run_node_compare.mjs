#!/usr/bin/env node
import { join } from "node:path";
import { hostDetails, launch, options, printReport, runId, scoped, wireDatabase } from "./comparison.mjs";
import { fixture } from "./fixtures.mjs";
import { counts, workload } from "./client_workloads.mjs";

async function open(engine, opts, dir, defer) {
  switch (engine) {
    case "hemefox":
    case "zig":
      return wireDatabase(opts, engine, dir, defer, opts.url ? "bench" + runId() : "bench");
    case "sqlite":
      return (await import("./sqlite_client.mjs")).sqlite(join(dir, "bench.db"), opts.sqliteSync, defer);
    case "pg":
      return (await import("./pg_client.mjs")).postgres(opts, dir, defer);
    case "redis":
      return (await import("./redis_client.mjs")).redis(opts, dir, defer);
    case "rocksdb":
      return (await import("./rocksdb_client.mjs")).rocksdb(opts, dir, defer);
  }
}

export async function run(opts) {
  const { smoke, records, clients, subscribers } = opts;
  const started = new Date().toISOString(), host = hostDetails(), results = [];
  const f = fixture(records);
  for (const engine of opts.engines) {
    console.error(`${engine} / ${records} documents / ${clients} clients`);
    results.push(await scoped(async (dir, defer) => {
      const db = await open(engine, opts, dir, defer);
      return workload(db, f, opts);
    }));
  }
  return { suite: "node-compare", format: 2, started, completed: new Date().toISOString(), host,
    smoke, records, clients, subscribers, counts: counts(smoke, clients), window: f.width, results };
}

if (import.meta.main) await launch(async () => {
  const opts = options(process.argv.slice(2));
  if (opts.help) return console.log(`node bench/compare/run_node_compare.mjs [options]

  --engines hemefox,zig,pg,redis,sqlite,rocksdb    Default hemefox
  --records 10000 --clients 16 --subscribers 16
  --smoke                  1000 rows and shorter measurements
  --json | --json-only     Include a report or emit just JSON
  --server-bin PATH        Hemefox binary
  --zig-bin PATH           Zig server at 8d57d98
  --url WS_URL             One disposable WebSocket server (writes persist)
  --token JWT              Token for --url, also HEMEFOX_TOKEN
  --pg-url URL             Test server override, also PG_URL
  --redis-url URL          Test server override, also REDIS_URL
  --sqlite-sync FULL       NORMAL is available for relaxed durability diagnostics

By default every engine runs on fresh local storage. See bench/compare/README.md for dependencies.`);
  printReport(opts, await run(opts));
});
