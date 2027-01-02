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
  "usage: run_index_catchup.mjs [--verify|--update-tables|--verify-tables file.json [--historical]]");
const saved = args.length ? JSON.parse(readFileSync(args[1], "utf8")) : null;
const executable = resolve(process.env.HEMEFOX_BENCH_BIN ?? "build/bin/hemefox-bench");
const started = saved?.started ?? new Date().toISOString();
const source = saved?.source ?? sourceId();
if (saved) verifySource(saved, { historical });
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
const queries = saved ? saved.queries : [];
const handoffs = saved ? saved.handoffs : [];
const hasHandoff = !saved || saved.format === 2 || saved.handoffs !== undefined;
if (!historical) assert(hasHandoff, "current reports require publication measurements");
if (!saved) {
  for (let trial = 0; trial < trials; trial++) {
    for (const kind of order(trial)) {
      for (const executor of trial % 2 ? [true, false] : [false, true]) {
        const flag = (executor ? "--query-catchup-" : "--catchup-") + kind;
        const stdout = execFileSync(executable, [flag], { encoding: "utf8", timeout: 120_000 });
        const row = JSON.parse(stdout);
        assert.equal(row.kind, kind);
        (executor ? queries : runs).push({ ...row, trial });
      }
      const raw = execFileSync(executable, ["--handoff-" + kind], { encoding: "utf8", timeout: 120_000 });
      handoffs.push({ ...JSON.parse(raw), trial });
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
assert.equal(queries.length, trials * 2);
const crc = runs[0].crc;
assert(["arm_crc32c", "sse4.2", "portable"].includes(crc));
function checkTrial(row, i, executor, handoff = false) {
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
  if (handoff) {
    assert.equal(row.final_revision, 641);
    assert.equal(row.verified_rows, 5128);
    assert.equal(row.verified_indexes, 2);
    assert.equal(row.scanned, 5120);
    assert.equal(row.interleaved, 8);
    assert.equal(row.gate.samples, 43);
    for (const key of ["elapsed_ns", "prepare_ns", "defer_ns", "install_ns"]) positive(row[key]);
    for (const key of ["p50_ns", "p95_ns", "p99_ns", "max_ns"]) positive(row.gate[key]);
    assert(row.gate.p50_ns <= row.gate.p95_ns && row.gate.p95_ns <= row.gate.p99_ns);
    assert(row.gate.p99_ns <= row.gate.max_ns && row.gate.max_ns < row.elapsed_ns);
    assert(row.install_ns <= row.gate.max_ns && row.defer_ns <= row.gate.max_ns);
    assert(row.prepare_ns + row.defer_ns + row.install_ns < row.elapsed_ns);
    return;
  }
  assert.equal(row.final_revision, 640);
  assert.equal(row.verified_rows, 5120);
  if (executor) {
    assert.equal(row.rls, "owner");
    assert.equal(row.verified_results, 2580);
    positive(row.pair_ns);
    assert.equal(row.during_ns.length, 2);
    row.during_ns.forEach(positive);
    assert(row.during_ns[0] <= row.during_ns[1] && row.during_ns[1] <= row.pair_ns);
  } else {
    positive(row.catchup_ns);
    for (const field of ["rss_before", "rss_after", "peak_rss"]) positive(row[field]);
    assert(row.peak_rss >= row.rss_before && row.peak_rss >= row.rss_after);
  }
  for (const phase of executor ? ["before", "after"] : ["before", "during", "after"]) {
    const sample = row[phase];
    positive(sample.samples);
    if (phase !== "during") assert.equal(sample.samples, executor ? 128 : 512);
    let prev = 0;
    for (const key of ["p50_ns", "p95_ns", "p99_ns", "max_ns"]) {
      positive(sample[key]);
      assert(sample[key] >= prev);
      prev = sample[key];
    }
  }
}
runs.forEach((row, i) => checkTrial(row, i, false));
queries.forEach((row, i) => checkTrial(row, i, true));
if (hasHandoff) {
  assert.equal(handoffs.length, trials * 2);
  handoffs.forEach((row, i) => checkTrial(row, i, false, true));
}

function medianOf(group, select) {
  const sorted = group.map(select).sort((a, b) => a - b);
  assert.equal(sorted.length, trials);
  return (sorted[2] + sorted[3]) / 2;
}
const summary = ["fulltext", "vector"].map(kind => {
  const group = runs.filter(row => row.kind === kind);
  const clients = queries.filter(row => row.kind === kind);
  const median = select => medianOf(group, select);
  const builds = handoffs?.filter(row => row.kind === kind);
  return { kind, median_catchup_ns: median(row => row.catchup_ns),
    median_p99_ns: Object.fromEntries(["before", "during", "after"].map(phase =>
      [phase, median(row => row[phase].p99_ns)])),
    longest_overlapping_search_ns: Math.max(...group.map(row => row.during.max_ns)),
    min_overlapping_samples: Math.min(...group.map(row => row.during.samples)),
    median_peak_rss_bytes: median(row => row.peak_rss),
    ...(hasHandoff ? { publication: {
      median_elapsed_ns: medianOf(builds, row => row.elapsed_ns),
      median_prepare_ns: medianOf(builds, row => row.prepare_ns),
      median_defer_ns: medianOf(builds, row => row.defer_ns),
      median_install_ns: medianOf(builds, row => row.install_ns),
      max_gate_ns: Math.max(...builds.map(row => row.gate.max_ns)),
    } } : {}),
    executor: {
      median_before_p99_ns: medianOf(clients, row => row.before.p99_ns),
      median_shorter_ns: medianOf(clients, row => row.during_ns[0]),
      median_longer_ns: medianOf(clients, row => row.during_ns[1]),
      longest_ns: Math.max(...clients.map(row => row.during_ns[1])),
      median_after_p99_ns: medianOf(clients, row => row.after.p99_ns),
    } };
});
if (saved) {
  assert.deepEqual(saved.summary, summary);
  console.log(args[1], "12 direct and 12 authenticated catch-up trials verified" + (hasHandoff ? ", 12 publication trials verified" : ""));
} else {
  assert.deepEqual(sourceId(), source);
  assert.deepEqual(binaryInfo(executable, "hemefox-bench", source), binary);
  console.log(JSON.stringify({ format: 2, started, source, ...binary, storage, ...host, summary, runs, queries, handoffs }, null, 2));
}

if (tables) {
  assert(saved.build && !source.dirty, "Only a clean, measured build can supply the tables");
  assert.equal(resolve(args[1]), resolve("bench/results/index-catchup.json"));
  const filename = "docs/BENCHMARKS.md";
  const original = readFileSync(filename, "utf8");
  const prefix = "### Recorded results\n\nThe [recorded trials](../bench/results/index-catchup.json)";
  const start = original.indexOf(prefix);
  assert(start >= 0 && start === original.lastIndexOf(prefix), "missing or duplicate catch-up results");
  const end = original.indexOf("\n#", start + prefix.length);
  const count = n => n.toLocaleString("en-US");
  const ms = ns => (ns / 1e6).toFixed(2);
  const us = ns => (ns / 1e3).toFixed(2);
  const label = r => r.kind === "vector" ? "Vector" : "Full-text";
  const syncs = [...runs, ...queries, ...(handoffs ?? [])].reduce((n, r) => n + r.syncs, 0);
  const compiler = saved.build.compiler.match(/blood (\d+\.\d+\.\d+)/i)?.[1];
  assert(compiler);
  const drive = [storage.location, storage.filesystem, storage.medium].filter(Boolean).join(" ");
  const description = prefix + " used commit `" + source.commit.slice(0, 7) +
    "`, Blood " + compiler + ", " + host.cpu + ", " + (host.memory_bytes / (1024 ** 3)).toFixed(0) +
    " GiB RAM and " + drive + " on " + host.platform + " " + host.release + " " + host.arch +
    ". All " + count(syncs) + " file barriers used `" + barrier.split(" ")[0] +
    "` without a fallback or failure.";
  const rows = [
    description, "",
    "| Direct index | Catch-up ms | p99 before µs | p99 during µs | p99 after µs | Longest during µs | Peak RSS MiB |",
    "|---|---:|---:|---:|---:|---:|---:|",
    ...summary.map(r => "| " + [label(r), ms(r.median_catchup_ns),
      ...["before", "during", "after"].map(key => us(r.median_p99_ns[key])),
      us(r.longest_overlapping_search_ns), (r.median_peak_rss_bytes / 1048576).toFixed(2)].join(" | ") + " |"),
    "",
    "The smallest samples during catch-up contained " + count(summary[0].min_overlapping_samples) +
      " full-text searches and " + count(summary[1].min_overlapping_samples) + " vector searches.",
    "",
    "| Authenticated query | p99 before µs | Shorter during ms | Longer during ms | Longest during ms | p99 after µs |",
    "|---|---:|---:|---:|---:|---:|",
    ...summary.map(r => {
      const q = r.executor;
      return "| " + [label(r), us(q.median_before_p99_ns), ms(q.median_shorter_ns), ms(q.median_longer_ns),
        ms(q.longest_ns), us(q.median_after_p99_ns)].join(" | ") + " |";
    }), "",
  ];
  if (hasHandoff) rows.push(
    "The online builder adds a second index over 5,120 records. The first index is 4,096 changes behind. " +
    "After replay, one transaction adds eight records before the worker reacquires the write lock. " +
    "Each trial checks both indexes at revision 641, with 5,128 rows each and one backfill pass.", "",
    "The table gives medians of six trials per type. Build time includes the interleaved transaction and ends at local completion, before catalog publication. " +
    "The last column is the maximum lock hold across all 43 worker steps in each trial, including checkpoint syncs. " +
    "These are storage timings on one process. Client latency also depends on queueing and transport.", "",
    "| Second index | Build ms | Replay outside lock ms | Defer under lock µs | Install under lock ms | Longest step under lock ms |",
    "|---|---:|---:|---:|---:|---:|",
    ...summary.map(r => {
      const h = r.publication;
      return "| " + [label(r), ms(h.median_elapsed_ns), ms(h.median_prepare_ns), us(h.median_defer_ns),
        ms(h.median_install_ns), ms(h.max_gate_ns)].join(" | ") + " |";
    }), "",
  );
  const rendered = original.slice(0, start) + rows.join("\n") + (end < 0 ? "" : original.slice(end));
  if (args[0] === "--update-tables") writeFileSync(filename, rendered);
  else assert.equal(original, rendered, "catch-up tables differ from verified runs");
}
