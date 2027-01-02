#!/usr/bin/env node
// Paired delivery trials. Every sample is one process with a fresh database.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { arch, cpus, platform, release, totalmem } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { localReference, referenceDir, verifyReference } from "./build_reference.mjs";
import { checkRealtime, expectedDelivery, readSummary } from "./check_workloads.mjs";
import { median, quietHost, serialized, verifyQuiet } from "./pair_host.mjs";
import { storageInfo } from "./host_info.mjs";
import { binaryInfo, sourceId, verifyBuild, verifySource } from "./source_id.mjs";

const root = fileURLToPath(new URL("../..", import.meta.url));
const command = "hemefox-bench";
const count = 4096;
const repeats = 6;
const duration = id => id === 7 ? 150 : 10;
const names = ["hemefox", "zig"];
const order = (trial, id) => (trial + id) % 2 ? names : [...names].reverse();
const workloads = trial => trial % 2 ? [8, 7] : [7, 8];
const label = id => id === 7 ? "Paths and one top-10 query" : "80% matching paths";

export function deliveryArgs(engine, id, smoke) {
  assert(names.includes(engine) && [7, 8].includes(id));
  return ["--json", "--workload=" + id, "--subscribers=" + count,
    ...(engine === "hemefox" ? ["--authorized-delivery"] : []), ...(smoke ? ["--smoke"] : [])];
}

export function checkDelivery(engine, data, id, os, smoke = false) {
  assert(names.includes(engine) && [7, 8].includes(id));
  assert.equal(data.mode, smoke ? "smoke" : "full");
  assert.equal(data.io_backend, "posix");
  assert.equal(data.workloads.length, 1);
  const row = data.workloads[0];
  assert.equal(row.id, id);
  assert.equal(row.security_tier, "member_rls_delivery");
  assert.equal(row.durability_tier, "synchronous_wal");
  assert.equal(data.config.subscribers, count);
  assert.equal(data.config.fanout_subscribers, count);
  assert.equal(row.ops, smoke ? (id === 7 ? 40 : 5) : duration(id));
  assert(row.elapsed_ms > 0 && Number.isFinite(row.elapsed_ms));
  assert(Math.abs(row.ops_per_sec - 1000 * row.ops / row.elapsed_ms) < 0.05);
  let previous = 0;
  for (const field of ["p50_us", "p95_us", "p99_us", "p999_us"]) {
    assert(Number.isFinite(row[field]) && row[field] >= previous && row[field] > 0, field);
    previous = row[field];
  }
  const expected = expectedDelivery(id, count, row.ops);
  if (engine === "hemefox") {
    checkRealtime(data, row, { authorized: true });
    assert.equal(data.wal_sync_durable_meta_per_commit, false);
    assert.equal(data.file_sync, os === "darwin" ? "F_FULLFSYNC (fsync fallback)" : "fdatasync (fsync fallback)");
    assert.equal(data.file_barriers.failed, 0);
    assert.equal(data.file_barriers.fallback, 0);
    assert(Number.isSafeInteger(data.file_barriers.primary) && data.file_barriers.primary >= row.ops);
  } else {
    assert.match(row.detail, /^subs=4096(?: |,)/);
    if (id === 7) assert.match(row.detail, /\(A\+B\), shared_views=1,/);
    const counts = row.detail.match(/, events=(\d+), view_deltas=(\d+)$/);
    assert(counts, "expected delivery counters");
    assert.equal(Number(counts[1]), expected.events);
    assert.equal(Number(counts[2]), expected.view_deltas);
  }
  return row;
}

export function summarizeDelivery(samples, os, smoke = false) {
  assert(["darwin", "linux"].includes(os));
  const trials = smoke ? 1 : repeats;
  assert.equal(samples.length, trials * 4);
  let i = 0;
  const groups = { 7: [], 8: [] };
  for (let trial = 0; trial < trials; trial++) {
    for (const id of workloads(trial)) {
      const pair = {};
      for (const engine of order(trial, id)) {
        const sample = samples[i++];
        if (!smoke) verifyQuiet(sample.before);
        assert.deepEqual([sample.trial, sample.id, sample.engine], [trial, id, engine]);
        assert.deepEqual(sample.args, deliveryArgs(engine, id, smoke));
        pair[engine] = checkDelivery(engine, sample.data, id, os, smoke);
      }
      groups[id].push(pair);
    }
  }
  return [7, 8].map(id => {
    const pairs = groups[id];
    const writes = pairs[0].hemefox.ops;
    const ratios = pairs.map(pair => pair.zig.elapsed_ms / pair.hemefox.elapsed_ms);
    const result = { id, writes, subscribers: count, ...expectedDelivery(id, count, writes),
      median_paired_rate_ratio: median(ratios), min_paired_rate_ratio: Math.min(...ratios),
      max_paired_rate_ratio: Math.max(...ratios) };
    for (const name of names) {
      result[name] = Object.fromEntries(["ops_per_sec", "p50_us", "p99_us"].map(key =>
        [key, median(pairs.map(p => p[name][key]))]));
    }
    return result;
  });
}

function measure(smoke) {
  const source = sourceId();
  const started = new Date().toISOString();
  const reference = localReference();
  const bin = resolve(process.env.HEMEFOX_BENCH_BIN ?? join(root, "build/bin", command));
  const records = binaryInfo(bin, command, source);
  if (!smoke) verifyBuild({ source, started, ...records }, command);
  const base = join(root, "build/delivery");
  mkdirSync(base, { recursive: true });
  const host = { platform: platform(), arch: arch(), release: release(), cpu: cpus()[0].model,
    memory_bytes: totalmem(), node: process.version, storage: storageInfo(base) };
  const samples = [];
  for (let trial = 0; trial < (smoke ? 1 : repeats); trial++) {
    for (const id of workloads(trial)) {
      for (const engine of order(trial, id)) {
        const cwd = mkdtempSync(join(base, "trial-"));
        try {
          const args = deliveryArgs(engine, id, smoke);
          const before = smoke ? [] : quietHost();
          const output = execFileSync(engine === "hemefox" ? bin : join(referenceDir, "zdb-delivery"), args,
            { cwd, encoding: "utf8", timeout: 240_000, env: { ...process.env, TMPDIR: cwd + "/" } });
          const data = readSummary(output);
          checkDelivery(engine, data, id, host.platform, smoke);
          samples.push({ trial, id, engine, args, before, data });
        } finally {
          rmSync(cwd, { recursive: true, force: true });
        }
      }
    }
  }
  assert.deepEqual(sourceId(), source);
  assert.deepEqual(records, binaryInfo(bin, command, source));
  assert.deepEqual(reference, localReference());
  const summary = summarizeDelivery(samples, host.platform, smoke);
  return { format: 1, smoke, started, completed: new Date().toISOString(), source, ...records,
    reference, host, summary, samples };
}

function verify(report, historical) {
  assert.equal(report.format, 1);
  assert.equal(report.smoke, false);
  verifyBuild(report, command);
  verifySource(report, { historical });
  verifyReference(report.reference);
  const { host } = report;
  assert(Date.parse(report.reference.completed) <= Date.parse(report.started));
  assert(Date.parse(report.started) < Date.parse(report.completed));
  assert.equal(report.reference.os, host.platform);
  assert.equal(report.reference.arch, host.arch);
  assert.equal(report.build.platform, host.platform);
  assert.equal(report.build.arch, host.arch);
  for (const value of [host.cpu, host.release, host.node, host.storage.medium, host.storage.filesystem]) {
    assert(typeof value === "string" && value.length > 0 && value !== "unknown");
  }
  assert(Number.isSafeInteger(host.memory_bytes) && host.memory_bytes > 0);
  assert.deepEqual(summarizeDelivery(report.samples, host.platform), report.summary);
}

function table(report) {
  const { reference, host, summary } = report;
  const { medium, filesystem } = host.storage;
  const fixed = n => n.toFixed(2);
  const lines = [
    "Hemefox `" + report.source.commit.slice(0, 12) + "` and Zig `" + reference.commit.slice(0, 12) +
    "` ran on " + host.cpu + " with " + Math.round(host.memory_bytes / 2 ** 30) + " GiB RAM, " +
    (host.platform === "darwin" ? "Darwin " : "Linux ") +
    host.release + " " + host.arch + ", " + filesystem + " " + medium +
    ". Both requested " + (host.platform === "darwin" ? "`F_FULLFSYNC`" : "`fdatasync`") +
    " with inline WAL watermarks. Hemefox recorded no file sync fallback or failure. " +
    "The Zig driver checks the durable sequence after every write and does not record the OS fallback count.", "",
    "The [24 process runs](../bench/results/delivery.json) form six pairs per workload. The table reports median writes per second, " +
    "median per-process p99 in milliseconds and the median paired rate ratio (Hemefox divided by Zig). " +
    "A ratio above 1 favors Hemefox. The range covers all six pairs.", "",
    "| Workload | Writes | Events | View deltas | Hemefox/s | Zig/s | Hemefox p99 ms | Zig p99 ms | Rate ratio | Pair range |",
    "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ...summary.map(r => "| " + [label(r.id), r.writes, r.events, r.view_deltas,
      fixed(r.hemefox.ops_per_sec), fixed(r.zig.ops_per_sec), fixed(r.hemefox.p99_us / 1000),
      fixed(r.zig.p99_us / 1000), fixed(r.median_paired_rate_ratio),
      fixed(r.min_paired_rate_ratio) + "–" + fixed(r.max_paired_rate_ratio)].join(" | ") + " |"),
    "",
  ];
  return lines.join("\n");
}

function main(args) {
  const historical = args.at(-1) === "--historical";
  if (historical) args.pop();
  if (!args.length || args[0] === "--smoke") {
    assert(!historical && args.length <= 1);
    assert(["darwin", "linux"].includes(platform()));
    const report = serialized(() => measure(args.length === 1));
    if (!report.smoke) verify(report, false);
    console.log(JSON.stringify(report, null, 2));
    return;
  }
  const [mode, file] = args;
  assert(args.length === 2 && ["--verify", "--verify-tables", "--update-tables"].includes(mode),
    "Expected --smoke or --verify|--verify-tables|--update-tables FILE [--historical]");
  const report = JSON.parse(readFileSync(file, "utf8"));
  verify(report, historical);
  if (mode !== "--verify") {
    assert.equal(resolve(file), join(root, "bench/results/delivery.json"));
    const path = join(root, "docs/BENCHMARKS.md");
    const text = readFileSync(path, "utf8");
    const title = "### Delivery results\n\n";
    const at = text.indexOf(title);
    assert(at > 0 && at === text.lastIndexOf(title));
    const end = text.indexOf("\n## ", at + title.length);
    assert(end > at);
    const generated = text.slice(0, at + title.length) + table(report) + text.slice(end);
    if (mode === "--update-tables") {
      assert(!historical);
      writeFileSync(path, generated);
    } else assert.equal(generated, text, "delivery table mismatch");
  }
  console.log("Verified 12 pairs at", report.source.commit, historical ? "(historical)" : "(matching inputs)");
}

if (import.meta.main) main(process.argv.slice(2));
