#!/usr/bin/env node
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, readFileSync } from "node:fs";
import { arch, cpus, platform, release, totalmem } from "node:os";
import { resolve } from "node:path";
import { storageInfo } from "./host_info.mjs";
import { binaryInfo, sourceId, verifyBuild } from "./source_id.mjs";

const args = process.argv.slice(2);
assert(!args.length || (args.length === 2 && args[0] === "--verify"), "usage: run_index_catchup.mjs [--verify file.json]");
const saved = args.length ? JSON.parse(readFileSync(args[1], "utf8")) : null;
const executable = resolve(process.env.HEMEFOX_BENCH_BIN ?? "build/bin/hemefox-bench");
const started = saved?.started ?? new Date().toISOString();
const source = saved?.source ?? sourceId();
const binary = saved ? null : binaryInfo(executable, "hemefox-bench", source);
verifyBuild(saved ?? { started, source, ...binary }, "hemefox-bench");
if (!saved) mkdirSync(".hemefox-bench", { recursive: true });
const storage = saved ? saved.storage : storageInfo(".hemefox-bench");
assert(storage && Number.isFinite(Date.parse(storage.observed_at)));
for (const field of ["filesystem", "medium"]) {
  assert(typeof storage[field] === "string" && storage[field].length > 0);
  if (storage[field] === "unknown") assert(storage.operator_description, "Set HEMEFOX_STORAGE_DESCRIPTION to identify the disk and filesystem");
}

const trials = 6;
const order = trial => trial % 2 ? ["vector", "fulltext"] : ["fulltext", "vector"];
const runs = saved ? saved.runs : [];
if (!saved) {
  for (let trial = 0; trial < trials; trial++) {
    for (const kind of order(trial)) {
      const stdout = execFileSync(executable, ["--catchup-" + kind], { encoding: "utf8", timeout: 120_000 });
      const row = JSON.parse(stdout);
      assert.equal(row.kind, kind);
      runs.push({ ...row, trial });
    }
  }
}
const positive = n => assert(Number.isSafeInteger(n) && n > 0);
const host = saved ?? { platform: platform(), arch: arch(), release: release(),
  cpu: cpus()[0].model, memory_bytes: totalmem() };
assert(["darwin", "linux"].includes(host.platform));
positive(host.memory_bytes);
for (const key of ["arch", "release", "cpu"]) {
  assert(typeof host[key] === "string" && host[key].trim().length > 0);
}
const barrier = host.platform === "darwin" ? "F_FULLFSYNC (fsync fallback)" : "fdatasync (fsync fallback)";
assert.equal(runs.length, trials * 2);
const crc = runs[0].crc;
assert(["arm_crc32c", "sse4.2", "portable"].includes(crc));
for (const [i, row] of runs.entries()) {
  const trial = Math.floor(i / 2);
  assert.equal(row.trial, trial);
  assert.equal(row.kind, order(trial)[i % 2]);
  assert.equal(row.file_sync, barrier);
  assert.equal(row.crc, crc);
  assert.equal(row.sync_failures, 0);
  assert.equal(row.sync_fallbacks, 0);
  assert.equal(row.durable_meta, true);
  // 40 durable setup batches, including metadata barriers.
  assert(Number.isSafeInteger(row.syncs) && row.syncs >= 80);
  assert.equal(row.initial_rows, 1024);
  assert.equal(row.events, 4096);
  assert.equal(row.events_per_revision, 8);
  assert.equal(row.final_revision, 640);
  assert.equal(row.verified_rows, 5120);
  positive(row.catchup_ns);
  for (const field of ["rss_before", "rss_after", "peak_rss"]) positive(row[field]);
  for (const phase of ["before", "during", "after"]) {
    const sample = row[phase];
    positive(sample.samples);
    if (phase !== "during") assert.equal(sample.samples, 512);
    let prev = 0;
    for (const key of ["p50_ns", "p95_ns", "p99_ns", "max_ns"]) {
      positive(sample[key]);
      assert(sample[key] >= prev);
      prev = sample[key];
    }
  }
}
const summary = ["fulltext", "vector"].map(kind => {
  const group = runs.filter(row => row.kind === kind);
  const median = select => {
    const sorted = group.map(select).sort((a, b) => a - b);
    return (sorted[2] + sorted[3]) / 2;
  };
  return { kind, median_catchup_ns: median(row => row.catchup_ns),
    median_p99_ns: Object.fromEntries(["before", "during", "after"].map(phase =>
      [phase, median(row => row[phase].p99_ns)])),
    longest_overlapping_search_ns: Math.max(...group.map(row => row.during.max_ns)),
    min_overlapping_samples: Math.min(...group.map(row => row.during.samples)),
    median_peak_rss_bytes: median(row => row.peak_rss) };
});
if (saved) {
  assert.deepEqual(saved.summary, summary);
  console.log(args[1], "12 index catch-up trials verified");
} else {
  assert.deepEqual(sourceId(), source);
  assert.deepEqual(binaryInfo(executable, "hemefox-bench", source), binary);
  console.log(JSON.stringify({ started, source, ...binary, storage, ...host, summary, runs }, null, 2));
}
