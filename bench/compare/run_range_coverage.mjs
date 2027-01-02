#!/usr/bin/env node
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { arch, cpus, platform, release, totalmem } from "node:os";
import { resolve } from "node:path";
import { binaryInfo, sourceId, verifyBuild, verifySource } from "./source_id.mjs";

const args = process.argv.slice(2);
const historical = args.at(-1) === "--historical";
if (historical) {
  args.pop();
  assert(args[0] === "--verify", "Use --historical with a recorded build and --verify");
}
assert(!args.length || (args.length === 2 && args[0] === "--verify"), "usage: run_range_coverage.mjs [--verify file.json [--historical]]");
const saved = args.length ? JSON.parse(readFileSync(args[1], "utf8")) : null;
const executable = resolve(process.env.HEMEFOX_BENCH_BIN ?? "build/bin/hemefox-bench");
const started = saved?.started ?? new Date().toISOString();
const source = saved?.source ?? sourceId();
const binary = saved ? null : binaryInfo(executable, "hemefox-bench", source);
verifyBuild(saved ?? { started, source, ...binary }, "hemefox-bench");
if (saved) verifySource(saved, { historical });
const runs = saved?.runs ?? execFileSync(executable, ["--range-coverage"], { encoding: "utf8" })
  .trim().split("\n").map(row => JSON.parse(row));

// Recreate the expected answer independently, newest visible sequence first.
// The input permutation is bijective for every (power of two) size below.
function expectedSum({ ranges, probes, trial, shape }) {
  const seqAt = new Uint32Array(ranges);
  for (let n = 0; n < ranges; n++) seqAt[(n * 313) % ranges] = n + 1;
  let sum = 0;
  for (let n = 0; n < probes; n++) {
    const key = (n * 7919 + trial * 271) % (2 * ranges);
    const snapshot = n % 3 === 0 ? (n * 229) % ranges : ranges;
    if (shape === "disjoint") {
      if (key % 2 === 0 && seqAt[key / 2] <= snapshot) sum += seqAt[key / 2];
    } else {
      for (let seq = snapshot; seq > 0; seq--) {
        const lo = ((seq - 1) * 313) % ranges;
        if (key >= lo && key < lo + ranges) {
          sum += seq;
          break;
        }
      }
    }
  }
  return sum;
}

const median = values => {
  const sorted = values.toSorted((a, b) => a - b);
  return (sorted[2] + sorted[3]) / 2;
};
const summary = [];
assert.equal(runs.length, 48);
for (const ranges of [8, 128, 2048, 8192]) {
  for (const shape of ["disjoint", "overlap"]) {
    const group = runs.filter(r => r.ranges === ranges && r.shape === shape);
    assert.deepEqual(group.map(r => r.trial), [0, 1, 2, 3, 4, 5]);
    for (const row of group) {
      assert.equal(row.probes, 4096);
      assert.equal(row.sum, expectedSum(row));
      assert.equal(row.build_ns, group[0].build_ns);
      for (const field of ["build_ns", "indexed_ns", "linear_ns"]) {
        assert(Number.isSafeInteger(row[field]) && row[field] > 0);
      }
    }
    const measure = metric => median(group.map(r => r[metric] / r.probes));
    summary.push({ ranges, shape, build_ns: group[0].build_ns,
      indexed_ns_per_lookup: measure("indexed_ns"), linear_ns_per_lookup: measure("linear_ns") });
  }
}
if (saved) {
  assert.deepEqual(saved.summary, summary);
  console.log(args[1], runs.length, "paired range observations verified");
} else {
  assert.deepEqual(sourceId(), source);
  assert.deepEqual(binaryInfo(executable, "hemefox-bench", source), binary);
  console.log(JSON.stringify({ started, source, ...binary, platform: platform(), arch: arch(),
    release: release(), cpu: cpus()[0].model, memory_bytes: totalmem(), summary, runs }, null, 2));
}
