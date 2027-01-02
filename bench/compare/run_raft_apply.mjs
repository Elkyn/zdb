#!/usr/bin/env node
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { arch, cpus, platform, release, totalmem } from "node:os";
import { resolve } from "node:path";
import { storageInfo } from "./host_info.mjs";
import { binaryInfo, sourceId, verifyBuild, verifySource } from "./source_id.mjs";

const args = process.argv.slice(2);
const historical = args.at(-1) === "--historical";
if (historical) {
  args.pop();
  assert(["--verify", "--verify-tables"].includes(args[0]), "Historical checks cannot publish tables.");
}
const tables = args[0] === "--update-tables" || args[0] === "--verify-tables";
assert(!args.length || (args.length === 2 && (args[0] === "--verify" || tables)),
  "usage: run_raft_apply.mjs [--verify|--update-tables|--verify-tables file.json [--historical]]");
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

const runs = saved ? saved.runs : execFileSync(executable, ["--raft-apply"], {
  encoding: "utf8", stdio: ["ignore", "pipe", "inherit"], timeout: 600_000,
}).trim().split("\n").map(row => JSON.parse(row));
const trials = 6;
const widths = [1, 8, 64];
const modes = ["inline", "sidecar"];
const host = saved ?? {
  platform: platform(), release: release(), arch: arch(), cpu: cpus()[0].model, memory_bytes: totalmem(),
};
assert(["darwin", "linux"].includes(host.platform));
for (const key of ["arch", "release", "cpu"]) assert.equal(typeof host[key], "string");
const positive = n => assert(Number.isSafeInteger(n) && n > 0);
positive(host.memory_bytes);
const barrier = host.platform === "darwin" ? "F_FULLFSYNC" : "fdatasync";
assert.equal(runs.length, trials * modes.length * widths.length);
const crc = runs[0].crc;
assert(["arm_crc32c", "sse4.2", "portable"].includes(crc));
for (const [i, row] of runs.entries()) {
  const trial = Math.floor(i / 6);
  const slot = Math.floor(i / 2) % 3;
  assert.equal(row.trial, trial);
  assert.equal(row.width, widths[(trial + slot) % 3]);
  assert.equal(row.mode, modes[(trial + i + 1) % 2]);
  assert.equal(row.crc, crc);
  assert.equal(row.file_sync, barrier + " (fsync fallback)");
  assert.equal(row.batches, 32);
  assert.equal(row.data_bytes, 128);
  assert.equal(row.reported, row.batches * row.width);
  assert.equal(row.recovered_index, row.reported + 1, "election no-op plus committed commands");
  assert.equal(row.segment_syncs, 2 * row.batches, "one log sync and one apply sync per group");
  assert.equal(row.watermark_syncs, row.mode === "sidecar" ? row.segment_syncs : 0);
  assert.equal(row.measured_file_syncs, row.segment_syncs + row.watermark_syncs);
  assert.equal(row.file_barriers.fallback, 0);
  assert.equal(row.file_barriers.failed, 0);
  positive(row.file_barriers.primary);
  assert(row.file_barriers.primary >= row.measured_file_syncs);
  positive(row.reopen_ns);
  assert.equal(row.samples_ns.length, row.batches);
  for (const sample of row.samples_ns) {
    assert.equal(sample.length, 3);
    sample.forEach(positive);
    assert(sample[2] >= sample[0] + sample[1], "receipt checks precede the final timestamp");
  }
}

function median(values) {
  const v = values.toSorted((a, b) => a - b);
  return (v[v.length >> 1] + v[(v.length - 1) >> 1]) / 2;
}
function p95(values) {
  return values.toSorted((a, b) => a - b)[Math.ceil(values.length * 0.95) - 1];
}
const summary = modes.flatMap(mode => widths.map(width => {
  const group = runs.filter(r => r.width === width && r.mode === mode);
  assert.equal(group.length, trials);
  const samples = group.flatMap(r => r.samples_ns);
  return {
    mode, width, groups: samples.length,
    file_syncs_per_group: group[0].measured_file_syncs / group[0].batches,
    proposal_median_ns: median(samples.map(s => s[0])),
    apply_median_ns: median(samples.map(s => s[1])),
    poll_median_ns: median(samples.map(s => s[2] - s[1] - s[0])),
    total_median_ns: median(samples.map(s => s[2])),
    total_p95_ns: p95(samples.map(s => s[2])),
    median_records_per_second: median(group.map(r =>
      r.reported * 1e9 / r.samples_ns.reduce((sum, s) => sum + s[2], 0))),
  };
}));
if (saved) {
  verifySource(saved, { historical });
  assert.deepEqual(saved.summary, summary);
  console.log(args[1], "36 disk trials, 1,152 proposal groups and 36 reopens verified");
} else {
  assert.deepEqual(sourceId(), source);
  assert.deepEqual(binaryInfo(executable, "hemefox-bench", source), binary);
  console.log(JSON.stringify({ started, source, ...binary, storage, ...host, summary, runs }, null, 2));
}

if (tables) {
  assert.equal(resolve(args[1]), resolve("bench/results/raft-apply.json"));
  const filename = "docs/BENCHMARKS.md";
  const original = readFileSync(filename, "utf8");
  const heading = "### Single-voter results\n\n";
  const start = original.indexOf(heading);
  assert(start >= 0 && start === original.lastIndexOf(heading));
  const end = original.indexOf("\n#", start + heading.length - 1);
  const ms = n => (n / 1e6).toFixed(2);
  const count = n => Math.round(n).toLocaleString("en-US");
  const compiler = saved.build.compiler.match(/blood (\d+\.\d+\.\d+)/i)[1];
  const disk = [storage.location, storage.filesystem, storage.medium].filter(Boolean).join(" ");
  const all = runs.reduce((n, r) => n + r.file_barriers.primary, 0);
  const timed = runs.reduce((n, r) => n + r.measured_file_syncs, 0);
  const rows = [
    heading + "The [raw samples](../bench/results/raft-apply.json) use commit `" + source.commit.slice(0, 7) +
      "`, Blood " + compiler + ", " + host.cpu + ", " + count(host.memory_bytes / 2 ** 30) +
      " GiB RAM and " + disk + " on " + host.platform + " " + host.release + " " + host.arch + ".",
    "",
    "| Watermark | Records/group | File syncs/group | Proposal p50 ms | Apply p50 ms | Total p50 ms | Total p95 ms | Records/s |",
    "|---|---:|---:|---:|---:|---:|---:|---:|",
    ...summary.map(r => "| " + [r.mode, r.width, r.file_syncs_per_group, ms(r.proposal_median_ns),
      ms(r.apply_median_ns), ms(r.total_median_ns), ms(r.total_p95_ns), count(r.median_records_per_second)].join(" | ") + " |"),
    "",
    "All " + count(all) + " file syncs used `" + barrier + "` with no fallback or failure. The timed groups accounted for " +
      count(timed) + " of them. Every group synced the Raft log once and the applied changes once. The sidecar mode also synced a watermark file at each step.",
    "",
  ];
  const text = original.slice(0, start) + rows.join("\n") + (end < 0 ? "" : original.slice(end));
  if (args[0] === "--update-tables") writeFileSync(filename, text);
  else assert.equal(original, text, "Raft tables differ from the saved measurements");
}
