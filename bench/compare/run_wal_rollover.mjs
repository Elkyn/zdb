#!/usr/bin/env node
// Capture the raw observations before computing nearest-rank percentiles.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { arch, cpus, platform, release, totalmem } from "node:os";
import { resolve } from "node:path";
import { storageInfo } from "./host_info.mjs";
import { sourceId, binaryInfo, verifyBuild, verifySource } from "./source_id.mjs";

const allowDirty = process.argv.includes("--allow-dirty");
const args = process.argv.slice(2).filter(arg => arg !== "--allow-dirty");
const historical = args.at(-1) === "--historical";
if (historical) {
  args.pop();
  assert(args[0] === "--verify" && !allowDirty, "Use --historical with a recorded build and --verify");
}
assert(args.length === 0 || (args.length === 2 && args[0] === "--verify"), "usage: run_wal_rollover.mjs [--verify file.json [--historical]] [--allow-dirty]");
const saved = args.length ? JSON.parse(readFileSync(args[1], "utf8")) : null;
const executable = resolve(process.env.HEMEFOX_BENCH_BIN ?? "build/bin/hemefox-bench");
const storage = saved?.storage ?? storageInfo();
const started = saved?.started ?? new Date().toISOString();
const source = saved?.source ?? sourceId();
if (!allowDirty) assert.equal(source.dirty, false, "Published results require a clean source checkout");
const binary = saved ? null : binaryInfo(executable, "hemefox-bench", source);
if (!allowDirty) verifyBuild(saved ?? { started, source, ...binary }, "hemefox-bench");
if (saved && !allowDirty) verifySource(saved, { historical });
const runs = saved?.runs ?? execFileSync(executable, ["--wal-rollover"], { encoding: "utf8" })
  .trim().split("\n").map(row => JSON.parse(row));
const order = ["inline", "sidecar", "sidecar", "inline", "inline", "sidecar", "sidecar", "inline"];
assert.equal(runs.length, order.length * 2);
function summarize(ns) {
  assert(ns.length && ns.every(n => Number.isSafeInteger(n) && n > 0));
  const sorted = ns.toSorted((a, b) => a - b);
  const rank = p => sorted[Math.ceil(p * sorted.length) - 1] / 1e6;
  return {count: sorted.length, p50_ms: rank(0.50), p95_ms: rank(0.95), p99_ms: rank(0.99), max_ms: rank(1)};
}
const cases = new Map();
for (const [i, r] of runs.entries()) {
  assert.equal(r.mode, order[Math.floor(i / 2)]);
  assert.equal(r.segment_bytes, i % 2 ? 16777216 : 65536);
  assert.equal(r.file_sync, runs[0].file_sync);
  assert.equal(r.crc, runs[0].crc);
  const os = saved ? saved.platform : platform();
  assert.equal(r.file_sync, os === "darwin" ? "F_FULLFSYNC (fsync fallback)" : "fdatasync (fsync fallback)");
  const { primary, fallback, failed } = r.file_barriers;
  assert(Number.isSafeInteger(primary) && primary >= 0);
  assert(Number.isSafeInteger(fallback) && fallback >= 0);
  assert.equal(failed, 0);
  assert(["inline", "sidecar"].includes(r.mode));
  assert.equal(r.header_bytes, r.mode === "inline" ? 64 : 16);
  assert([65536, 16777216].includes(r.segment_bytes));
  assert.equal(r.value_bytes, r.segment_bytes === 65536 ? 16384 : 262144);
  assert.equal(r.replayed, r.segment_bytes === 65536 ? 154 : 1639);
  assert.equal(r.frame_bytes, r.value_bytes + 38);
  const key = r.mode + "/" + r.segment_bytes;
  if (!cases.has(key)) cases.set(key, []);
  cases.get(key).push(r);
  const perSegment = Math.floor((r.segment_bytes - r.header_bytes) / r.frame_bytes);
  const rotations = Math.ceil(r.replayed / perSegment) - 1;
  assert.equal(rotations, r.rollover_ns.length);
  assert.equal(r.ordinary_ns.length + rotations, r.replayed);
  const group = r.mode === "inline" ? 1 : 2;
  assert.equal(r.setup_bytes, r.segment_bytes + (group - 1) * 48);
  assert.deepEqual(r.phase_barriers, {
    setup: group, ordinary: group * (r.replayed - rotations),
    rollover: (group + 3) * rotations, replay: group,
  });
  assert.equal(primary + fallback, group * (r.replayed + 2) + 3 * rotations);
  assert.equal(r.wal_bytes, rotations * r.segment_bytes + (r.frame_bytes + 24) * r.replayed);
  assert(r.verify_ns > 0);
  for (const key of ["ordinary", "rollover"]) {
    const stats = summarize(r[key + "_ns"]);
    if (saved) assert.deepEqual(r[key], stats);
    else r[key] = stats;
  }
}
assert.equal(cases.size, 4);
const pooled = Array.from(cases.values(), group => {
  assert.equal(group.length, 4);
  const {mode, segment_bytes, value_bytes} = group[0];
  const ordinary = summarize(group.flatMap(run => run.ordinary_ns));
  const rollover = summarize(group.flatMap(run => run.rollover_ns));
  assert(rollover.count >= 100);
  return {mode, segment_bytes, value_bytes, ordinary, rollover};
});
if (saved) {
  assert.deepEqual(saved.pooled, pooled);
  assert.deepEqual(saved.order, order);
  assert.match(saved.binary_sha256, /^[a-f0-9]{64}$/);
  assert.match(saved.source.inputs_sha256, /^[a-f0-9]{64}$/);
  assert.match(saved.source.commit, /^[a-f0-9]{40}$/);
  assert.equal(typeof saved.source.dirty, "boolean");
  assert(Number.isFinite(Date.parse(saved.started)));
  assert(Number.isFinite(Date.parse(saved.storage.observed_at)));
  assert.equal(saved.quantiles, "nearest rank");
  console.log(args[1], runs.length, "runs verified");
} else {
  assert.deepEqual(binaryInfo(executable, "hemefox-bench", sourceId()), binary);
  console.log(JSON.stringify({
    started, storage, source, platform: platform(), release: release(), arch: arch(), cpu: cpus()[0].model,
    memory_bytes: totalmem(), ...binary,
    quantiles: "nearest rank", order, pooled, runs,
  }, null, 2));
}
