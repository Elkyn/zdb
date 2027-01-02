#!/usr/bin/env node
// One fresh process per embedded workload. For live traffic one common
// client starts each server in a private directory and runs E1 through E8.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { arch, cpus, platform, release, totalmem } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { localReference, verifyReference } from "./build_reference.mjs";
import { checkEmbedded, readSummary } from "./check_workloads.mjs";
import { storageInfo } from "./host_info.mjs";
import { median, quietHost, serialized, verifyQuiet } from "./pair_host.mjs";
import { binaryInfo, sourceId, verifyBuild, verifySource } from "./source_id.mjs";

const root = fileURLToPath(new URL("../..", import.meta.url));
const build = join(root, "build");
const command = "hemefox-bench";
const engines = ["hemefox", "zig"];
const repeats = 6;
const embedded = Array.from({ length: 18 }, (_, i) => "W" + (i + 1));
const websocket = Array.from({ length: 8 }, (_, i) => "E" + (i + 1));
const titles = [
  "Exact LSM read", "Index write sweep", "32 KiB patch", "Indexed top 20",
  "Selective RLS top 20", "Register idle context", "Mixed subscriptions¹", "Broadcast¹",
  "Reconnect", "Offline replay", "Subtree records removed", "Mixed load",
  "HNSW 128D", "Field filters", "Aggregation", "Hybrid RRF",
  "Geographic search", "Collection group", "Point read, 1 client", "Point read, 8 clients",
  "Write, 1 client", "Write, 16 clients", "Indexed top 20", "Cursor page",
  "Subscriber delta", "JWT, write and query²",
];
const operationCounts = [10000, 960, 200, 500, 250, 100000, 150, 10, 100, 1000, 2000, null, 1000, 300, 200, 200, 250, 200];
const smokeCounts = [800, 96, 16, 25, 15, 1000, 40, 5, 20, 1000, 400, null, 100, 30, 20, 20, 25, 20];
const serverName = engine => engine === "zig" ? "reference/zdb-server" : "bin/hemefox";
const benchName = (engine, suite) => suite === "E" || engine === "hemefox" ? "bin/" + command : "reference/zdb-bench";

export function schedule(smoke = false) {
  const result = [];
  for (let trial = 0; trial < (smoke ? 1 : repeats); trial++) {
    const groups = [...embedded, "E"];
    if (trial % 2) groups.reverse();
    for (const suite of groups) {
      const id = suite === "E" ? 19 : Number(suite.slice(1));
      const order = (trial + id) % 2 ? engines : [...engines].reverse();
      for (const engine of order) {
        const args = ["--json", ...(smoke ? ["--smoke"] : []),
          ...suite === "E" ? ["--e2e", "--server-bin=$BUILD/" + serverName(engine)] : ["--workload=" + id]];
        result.push({ trial, suite, engine, binary: benchName(engine, suite), args });
      }
    }
  }
  return result;
}

function checkRate(row, network) {
  assert(Number.isSafeInteger(row.ops) && row.ops > 0);
  assert(Number.isFinite(row.elapsed_ms) && row.elapsed_ms > 0);
  assert(Number.isFinite(row.ops_per_sec) && row.ops_per_sec > 0);
  // Durations are rounded to a microsecond and rates to 0.01/s.
  const residual = Math.abs(row.elapsed_ms * row.ops_per_sec - 1000 * row.ops);
  assert(residual <= row.elapsed_ms * 0.0051 + row.ops_per_sec * 0.00051, "rate disagrees with duration");
  let previous = 0;
  for (const key of ["p50_us", "p95_us", "p99_us", network ? "max_us" : "p999_us"]) {
    assert(Number.isFinite(row[key]) && row[key] >= previous, key);
    previous = row[key];
  }
  assert(!row.detail.includes("FAILED"));
}

function checkNetwork(data, engine, smoke) {
  assert.equal(data.auto_spawned, true);
  assert.equal(data.managed_watermark_requested, false);
  assert.equal(data.managed_server_bin, "$BUILD/" + serverName(engine));
  assert.match(data.target_url, /^ws:\/\/127\.0\.0\.1:\d+\/ws$/);
  const clients = smoke ? [1, 8, 1, 8, 1, 1, 9, 4] : [1, 8, 1, 16, 1, 1, 17, 8];
  const ops = smoke ? [200, 640, 50, 200, 60, 10, 160, 120] : [1000, 3200, 200, 800, 300, 50, 1920, 600];
  assert.equal(data.e2e_benchmarks.length, 8);
  for (const [i, row] of data.e2e_benchmarks.entries()) {
    assert.deepEqual([row.id, row.clients, row.ops], [i + 1, clients[i], ops[i]]);
    checkRate(row, true);
  }
  const rows = data.e2e_benchmarks;
  assert.match(rows[0].detail, smoke ? /over 500 seeded docs/ : /over 5000 seeded docs/);
  assert.match(rows[5].detail, smoke ? /250\/250 docs, limit=25/ : /2500\/2500 docs, limit=50/);
  assert.match(rows[6].detail, /post_ack_skew_p99_us=/);
  assert.match(rows[7].detail, /HS256 JWT clients .*cross-org denial verified/);
  return rows;
}

function checkWorkload(data, id, engine, smoke, os) {
  assert.equal(data.io_backend, "posix");
  assert.deepEqual(data.config, { duration_sec: smoke ? 1 : 5, connections: smoke ? 1000 : 100000,
    subscribers: smoke ? 500 : 10000, fanout_subscribers: smoke ? 1000 : 50000,
    records: smoke ? 200 : 2000, offline_mutations: 1000 });
  assert.equal(data.workloads.length, 1);
  const row = data.workloads[0];
  assert.equal(row.id, id);
  checkRate(row, false);
  if (id === 12) {
    assert(row.elapsed_ms >= 1000 * data.config.duration_sec);
    assert.match(row.detail, /keys=100,/);
    if (engine === "hemefox") {
      const inspected = /max_gc_scanned=(\d+),/.exec(row.detail);
      assert(inspected && Number(inspected[1]) <= 64, "W12 must report and enforce the GC inspection limit");
    }
  } else assert.equal(row.ops, (smoke ? smokeCounts : operationCounts)[id - 1]);

  if (engine === "hemefox") {
    assert.equal(data.file_sync, os === "darwin" ? "F_FULLFSYNC (fsync fallback)" : "fdatasync (fsync fallback)");
    assert.equal(data.file_barriers.fallback, 0);
    assert.equal(data.wal_sync_durable_meta_per_commit, false);
    checkEmbedded(data, { workload: id, authorized: false });
  }
  if (id === 1) assert.match(row.detail, /vs local_lsm/);
  if ([2, 3].includes(id)) assert.equal(row.durability_tier, "local_durable_wal_lsm");
  if (id === 2) assert.deepEqual(data.index_sweep.map(p => p.index_count), [0, 5, 20, 30]);
  if (id === 5) assert.equal(row.security_tier, "rls_compiled_v1");
  if (id === 7) assert.match(row.detail, engine === "zig" ? /shared_views=1,/ : /shared_views=5,/);
  if (id === 10) assert.match(row.detail, /committed=822, idempotent_hits=128, conflicts=50/);
  if ([15, 16, 17].includes(id)) assert.equal(row.security_tier, "rls_post_filter");
  if (id === 18) assert.equal(row.security_tier, "per_doc_rls");

  if (!smoke) {
    const checks = {
      4: /total_scanned=10500, returned=10000\)/,
      5: /rls_filtered\/q=189$/,
      8: /candidates\/write=40000\.0, fanout=40000\.0,/,
      9: /delta_catchup=50 \(40 deltas\), retention_expired_snapshot_fallback=50$/,
      11: /deleted=2000 recs, .*compact_steps=[1-9]/,
      13: /vectors=10000x128D, .*k=10, ef=64, recall@10=[0-9.]+%$/,
      14: /scanned=266700, returned=6000\)/,
      15: /groups=4, scanned=400000, rls_filtered=200000$/,
      16: /docs=800, returned=2000, rls_filtered=[1-9]\d*$/,
      17: /returned=5000, rls_filtered=28250$/,
      18: /across 4 partitions .*returned=4000, rls_filtered=100000$/,
    };
    if (checks[id]) assert.match(row.detail, checks[id]);
  }
  return [row];
}

export function checkSample(data, run, smoke, os = platform()) {
  assert(["darwin", "linux"].includes(os));
  assert.equal(data.mode, smoke ? "smoke" : "full");
  return run.suite === "E" ? checkNetwork(data, run.engine, smoke) :
    checkWorkload(data, Number(run.suite.slice(1)), run.engine, smoke, os);
}

export function summarize(samples, smoke = false, os = platform()) {
  const expected = schedule(smoke);
  assert.equal(samples.length, expected.length);
  const groups = Object.fromEntries([...embedded, ...websocket].map(id => [id, []]));
  for (const [index, sample] of samples.entries()) {
    const { data, before, ...run } = sample;
    assert.deepEqual(run, expected[index]);
    if (!smoke) verifyQuiet(before);
    const rows = checkSample(data, run, smoke, os);
    for (const row of rows) {
      const id = run.suite[0] + row.id;
      const pair = groups[id][run.trial] ??= {};
      pair[run.engine] = row;
    }
  }
  return Object.entries(groups).map(([id, pairs], i) => {
    assert.equal(pairs.length, smoke ? 1 : repeats);
    if (id === "W13") for (const pair of pairs) {
      assert.equal(pair.hemefox.detail.split("recall@10=")[1], pair.zig.detail.split("recall@10=")[1]);
    }
    const ratios = pairs.map(p => p.hemefox.ops_per_sec / p.zig.ops_per_sec);
    const row = { id, label: titles[i], median_paired_rate_ratio: median(ratios),
      min_paired_rate_ratio: Math.min(...ratios), max_paired_rate_ratio: Math.max(...ratios) };
    for (const engine of engines) {
      row[engine] = Object.fromEntries(["ops_per_sec", "p50_us", "p99_us"].map(key =>
        [key, median(pairs.map(pair => pair[engine][key]))]));
    }
    return row;
  });
}

function measure(smoke) {
  assert(["darwin", "linux"].includes(platform()));
  const started = new Date().toISOString();
  const source = sourceId();
  const reference = localReference();
  const binaries = Object.fromEntries([command, "hemefox"].map(name =>
    [name, binaryInfo(join(build, "bin", name), name, source)]));
  if (!smoke) for (const name of Object.keys(binaries)) verifyBuild({ source, started, ...binaries[name] }, name);
  const host = { platform: platform(), arch: arch(), release: release(), cpu: cpus()[0].model,
    logical_cpus: cpus().length, memory_bytes: totalmem(), node: process.version, storage: storageInfo(build) };
  const base = join(build, "paired");
  mkdirSync(base, { recursive: true });
  const samples = [];
  const plan = schedule(smoke);
  for (const run of plan) {
    const cwd = mkdtempSync(join(base, "process-"));
    try {
      const args = run.args.map(arg => arg.replace("$BUILD/", () => build + "/"));
      const before = smoke ? [] : quietHost();
      const output = execFileSync(join(build, run.binary), args,
        { cwd, encoding: "utf8", timeout: 240_000, env: { ...process.env, TMPDIR: cwd + "/" } });
      const data = readSummary(output, run.suite === "E" ? "E2E " : "");
      if (run.suite === "E") {
        assert.equal(data.managed_server_bin, join(build, serverName(run.engine)));
        data.managed_server_bin = "$BUILD/" + serverName(run.engine);
      }
      const rows = checkSample(data, run, smoke);
      samples.push({ ...run, before, data });
      console.error(samples.length + "/" + plan.length, run.suite, run.engine,
        rows.map(r => r.ops_per_sec).join(" "));
    } finally {
      rmSync(cwd, { recursive: true, force: true });
    }
  }
  assert.deepEqual(sourceId(), source);
  for (const name of Object.keys(binaries)) {
    assert.deepEqual(binaryInfo(join(build, "bin", name), name, source), binaries[name]);
  }
  assert.deepEqual(localReference(), reference);
  const summary = summarize(samples, smoke);
  return { format: 1, started, completed: new Date().toISOString(), source, smoke, ...binaries[command],
    server_sha256: binaries.hemefox.binary_sha256, reference, host, summary, samples };
}

function verify(report, historical) {
  assert.equal(report.format, 1);
  assert.equal(report.smoke, false);
  verifyBuild(report, command);
  verifyBuild({ ...report, binary_sha256: report.server_sha256 }, "hemefox");
  verifySource(report, { historical });
  verifyReference(report.reference);
  const { host } = report;
  assert(Date.parse(report.reference.completed) <= Date.parse(report.started));
  assert(Date.parse(report.started) < Date.parse(report.completed));
  assert(["darwin", "linux"].includes(host.platform));
  for (const item of [report.reference, report.build]) {
    assert.equal(item.os ?? item.platform, host.platform);
    assert.equal(item.arch, host.arch);
  }
  for (const text of [host.cpu, host.release, host.node, host.storage.medium, host.storage.filesystem]) {
    assert(typeof text === "string" && text.length > 0 && text !== "unknown");
  }
  for (const n of [host.memory_bytes, host.logical_cpus]) assert(Number.isSafeInteger(n) && n > 0);
  assert.deepEqual(summarize(report.samples, false, host.platform), report.summary);
}

const rate = n => n.toLocaleString("en-US", { maximumFractionDigits: 1 });
const ratio = n => n.toFixed(3);

export function pairedTable(report) {
  const { host, reference, summary } = report;
  const idle = Math.min(...report.samples.map(s => {
    const { idle, total } = s.before.at(-1);
    return 100 * idle / total;
  }));
  const recall = [...new Set(report.samples.filter(s => s.suite === "W13")
    .map(s => s.data.workloads[0].detail.split("recall@10=")[1]))].join(", ");
  return [
    "Hemefox `" + report.source.commit.slice(0, 12) + "` and Zig `" + reference.commit.slice(0, 12) +
      "` ran on the same " + host.cpu + " (" + host.logical_cpus + " logical CPUs, " +
      Math.round(host.memory_bytes / 2 ** 30) + " GiB RAM), " + (host.platform === "darwin" ? "Darwin " : "Linux ") + host.release + " " + host.arch +
      ", " + host.storage.filesystem + " " + host.storage.medium + ". The lowest aggregate idle CPU reading in " +
      "the second before a measured process started was " + idle.toFixed(1) + "%.", "",
    "Each row uses six pairs. Rates are median operations per second. The p99 columns are medians of " +
      "per-run percentiles in microseconds. The ratio is the median of the six Hemefox/Zig rate ratios. " +
      "The range includes every pair. A ratio over 1 favors Hemefox. " +
      "[Full measurements](../bench/results/paired.json) include the build hashes, arguments and counters.", "",
    "| ID | Operation | Hemefox/s | Zig/s | Hemefox p99 µs | Zig p99 µs | Rate ratio | Pair range |",
    "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ...summary.map(r => "| " + [r.id, r.label, rate(r.hemefox.ops_per_sec), rate(r.zig.ops_per_sec),
      rate(r.hemefox.p99_us), rate(r.zig.p99_us),
      ...["W7", "W8"].includes(r.id) ? ["—", "—"] :
        [ratio(r.median_paired_rate_ratio), ratio(r.min_paired_rate_ratio) + "–" + ratio(r.max_paired_rate_ratio)],
    ].join(" | ") + " |"), "",
    "¹ W7 and W8 measure the stock queue paths. W7 maintains five top-k views in Hemefox and one in Zig. " +
      "These rates do not measure authorized delivery. See the separate delivery trials below.", "",
    "² E8 counts each JWT refresh, RLS write and RLS query as one operation. Both servers also rejected a cross-organization read.", "",
    "W13 used 10,000 vectors of 128 dimensions, k = 10 and ef = 64. Both engines reported recall@10 of " + recall + ".", "",
  ].join("\n");
}

function main(args) {
  const historical = args.at(-1) === "--historical";
  if (historical) args.pop();
  if (!args.length || args[0] === "--smoke") {
    assert(!historical && args.length <= 1);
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
    assert.equal(resolve(file), join(root, "bench/results/paired.json"));
    const path = join(root, "docs/BENCHMARKS.md");
    const text = readFileSync(path, "utf8");
    const title = "### Paired results\n\n";
    const at = text.indexOf(title);
    assert(at > 0 && at === text.lastIndexOf(title));
    const end = text.indexOf("\n## ", at + title.length);
    assert(end > at);
    const generated = text.slice(0, at + title.length) + pairedTable(report) + text.slice(end);
    if (mode === "--update-tables") {
      assert(!historical);
      writeFileSync(path, generated);
    } else assert.equal(generated, text, "paired table mismatch");
  }
  console.log("Verified 26 workloads across six pairs each at", report.source.commit);
}

if (import.meta.main) main(process.argv.slice(2));
