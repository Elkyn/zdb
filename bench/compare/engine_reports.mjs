import assert from "node:assert/strict";
import { counts } from "./client_workloads.mjs";
import { median, verifyQuiet } from "./pair_host.mjs";

export const engines = ["hemefox", "zig", "pg", "redis", "sqlite", "rocksdb"];
const network = engines.slice(0, 4);

// Rotate adjacent pairs and reverse the order on alternate passes.
// Every engine occupies each of the six positions once.
export function schedule(cold = true) {
  const steps = [];
  for (let trial = 0; trial < 6; trial++) {
    const i = trial - trial % 2;
    const order = [...engines.slice(i), ...engines.slice(0, i)];
    if (trial % 2) order.reverse();
    for (const engine of order) steps.push({ trial, engine, suite: "node-compare" });
  }
  if (cold) for (const trial of [0, 1]) {
    for (const engine of trial ? ["zig", "hemefox"] : ["hemefox", "zig"]) {
      steps.push({ trial, engine, suite: "cold-disk" });
    }
  }
  return steps;
}

function checkRate(r, n) {
  assert.equal(r.ops, n);
  assert.equal(r.errors, 0);
  assert(Number.isSafeInteger(r.elapsed_ns) && r.elapsed_ns > 0);
  assert.equal(r.ops_per_sec, n * 1e9 / r.elapsed_ns);
  assert(Number.isFinite(r.p99_ms) && r.p50_ms >= 0 && r.p50_ms <= r.p95_ms && r.p95_ms <= r.p99_ms);
  assert(r.p99_ms <= r.elapsed_ns / 1e6);
}

export function checkEngine(report, expected, hashes) {
  const { engine, suite } = expected;
  const cold = suite === "cold-disk";
  assert.equal(report.format, 2);
  assert.equal(report.suite, suite);
  assert.equal(report.smoke, false);
  assert.equal(report.clients, 16);
  assert.equal(report.records, cold ? 100000 : 10000);
  assert.equal(report.results.length, 1);
  const [result] = report.results;
  const { info, workloads } = result;
  assert.equal(info.engine, engine);
  assert(result.seed_s > 0 && Number.isFinite(result.seed_s));
  assert(info.index);
  if (engine === "hemefox" || engine === "zig") {
    assert.equal(info.server_sha256, hashes[engine]);
    assert.equal(info.index, (cold ? "cold" : "bench") + "_status_score");
    assert.equal(info.access, "loopback dev, unindexed scan threshold 0");
    assert.equal(info.durability, "WAL group commit, " +
      (report.host.platform === "darwin" ? "F_FULLFSYNC" : "fdatasync") + " requested");
  } else {
    assert.match(info.version, /^\d+\.\d+/);
    if (engine === "pg" || engine === "redis") assert.equal(info.transport, "loopback TCP");
    if (engine === "pg") assert.equal(info.durability, "fsync=on, synchronous_commit=on, wal_sync_method=" +
      (report.host.platform === "darwin" ? "fsync_writethrough" : "fdatasync"));
    if (engine === "redis") assert.equal(info.durability, "AOF, appendfsync always");
    if (engine === "sqlite") assert.equal(info.durability, "WAL, synchronous=FULL, fullfsync=ON");
    if (engine === "rocksdb") assert.equal(info.durability, "WAL, WriteBatch sync=true");
  }
  let sizes;
  if (cold) {
    assert.equal(report.phase, "all");
    assert.equal(report.reads, 5000);
    assert.equal(report.queries, 500);
    assert.equal(result.block_cache_mib, 32);
    assert.equal(result.blob_bytes, 2048);
    assert.equal(result.window, 1500);
    assert.equal(result.os_cache, "uncontrolled");
    assert.equal(result.process_restart_per_workload, true);
    assert(result.disk_bytes > report.records * 2048);
    assert.equal(result.disk_to_cache, result.disk_bytes / (32 * 1024 ** 2));
    assert.equal(result.blob_to_cache, 2048 * report.records / (32 * 1024 ** 2));
    sizes = { point_get: 5000, range: 500 };
  } else {
    assert.deepEqual(report.counts, counts(false, 16));
    assert.equal(report.subscribers, 16);
    assert.equal(report.window, 500);
    assert.equal(result.inserts_read_back, 1800);
    const { warmup_gets, warmup_ranges, events, ...rest } = report.counts;
    sizes = rest;
    if (network.includes(engine)) {
      sizes.realtime_fanout = 16 * events;
      assert.equal(workloads.realtime_fanout.writes, events);
      assert.equal(workloads.realtime_fanout.subscribers, 16);
      assert.equal(workloads.realtime_fanout.metric_unit, "deliveries/s");
    }
  }
  assert.deepEqual(Object.keys(workloads).sort(), Object.keys(sizes).sort());
  for (const [name, n] of Object.entries(sizes)) checkRate(workloads[name], n);
}

export function summarize(samples, hashes, cold) {
  const steps = schedule(cold);
  assert.equal(samples.length, steps.length);
  const byEngine = new Map();
  let previous = 0, machine;
  for (const [i, sample] of samples.entries()) {
    const { before, run, ...step } = sample;
    assert.deepEqual(step, steps[i]);
    verifyQuiet(before);
    checkEngine(run, step, hashes);
    assert(Date.parse(run.started) >= previous && Date.parse(run.completed) > Date.parse(run.started));
    previous = Date.parse(run.completed);
    const { storage: { observed_at, ...storage }, ...hardware } = run.host;
    machine ??= { ...hardware, storage };
    assert.deepEqual({ ...hardware, storage }, machine);
    const [result] = run.results;
    const k = step.suite + "/" + step.engine;
    if (!byEngine.has(k)) byEngine.set(k, []);
    const group = byEngine.get(k);
    assert.deepEqual(result.info, group[0]?.info ?? result.info);
    group.push(result);
  }
  const metrics = ["ops_per_sec", "p50_ms", "p95_ms", "p99_ms"];
  return [...byEngine].map(([k, group]) => {
    const { info, workloads } = group[0];
    const row = { suite: k.split("/")[0], info, runs: group.length, rates: {} };
    if (group[0].disk_bytes) row.disk_bytes = median(group.map(r => r.disk_bytes));
    for (const name of Object.keys(workloads)) {
      row.rates[name] = Object.fromEntries(metrics.map(metric =>
        [metric, median(group.map(r => r.workloads[name][metric]))]));
    }
    return row;
  });
}

const pretty = (x, digits = 1) => x.toLocaleString("en-US", { maximumFractionDigits: digits });
const cells = values => "| " + values.join(" | ") + " |";

export function tables(summary) {
  const warm = summary.filter(r => r.suite === "node-compare");
  const cold = summary.filter(r => r.suite === "cold-disk");
  const headings = ["Engine", "Get (1)", "Get (16)", "Top 20 (1)", "Top 20 (16)", "Insert (1)", "Insert (16)", "Fan-out"];
  const columns = ["point_get_1c", "point_get_nc", "range_1c", "range_nc", "write_1c", "write_nc", "realtime_fanout"];
  const result = [];
  for (const key of ["ops_per_sec", "p99_ms"]) {
    result.push(key === "ops_per_sec" ? "Median operations per second across six runs. Parentheses give the number of clients. Fan-out counts deliveries per second." :
      "Median of six per-run p99 latencies in milliseconds.", "", cells(headings), cells(["---", ...columns.map(() => "---:")]));
    for (const { info, rates } of warm) {
      result.push(cells([info.label, ...columns.map(c => rates[c] ?
        pretty(rates[c][key], key === "p99_ms" ? 3 : 1) : "—")]));
    }
    result.push("");
  }
  if (cold.length) {
    result.push("Each of the two runs uses 100,000 documents, 16 clients and a 32 MiB block cache. " +
      "Point reads and top-20 queries use separate server restarts. The OS page cache can stay warm. " +
      "Disk usage includes WAL files, indexes and metadata. Each value is the mean of the two observations.", "",
      "| Engine | Disk MiB | Point reads/s | Point p99 ms | Top 20/s | Top 20 p99 ms |",
      "| --- | ---: | ---: | ---: | ---: | ---: |");
    for (const { info, disk_bytes, rates } of cold) result.push(cells([info.label, pretty(disk_bytes / 2 ** 20),
      pretty(rates.point_get.ops_per_sec), pretty(rates.point_get.p99_ms, 3),
      pretty(rates.range.ops_per_sec), pretty(rates.range.p99_ms, 3)]));
    result.push("");
  }
  return result.join("\n");
}
