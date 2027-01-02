import assert from "node:assert/strict";
import test from "node:test";
import { checkDelivery, deliveryArgs, summarizeDelivery } from "./run_delivery.mjs";
import { checkEmbedded, expectedDelivery, readSummary } from "./check_workloads.mjs";
import { checkSample, schedule, summarize } from "./run_paired.mjs";
import { median, verifyQuiet } from "./pair_host.mjs";

test("six alternating pairs per workload use one WebSocket client", () => {
  const plan = schedule();
  assert.equal(plan.length, 228);
  for (let i = 0; i < plan.length; i += 2) {
    const a = plan[i], b = plan[i + 1];
    assert.equal(a.trial, b.trial);
    assert.equal(a.suite, b.suite);
    assert.notEqual(a.engine, b.engine);
    if (a.suite === "E") {
      assert.equal(a.binary, "bin/hemefox-bench");
      assert.equal(b.binary, a.binary);
      assert.notDeepEqual(a.args, b.args);
    } else {
      assert.notEqual(a.binary, b.binary);
      assert.deepEqual(a.args, b.args);
    }
  }
  for (const suite of new Set(plan.map(p => p.suite))) {
    const pairs = plan.filter(p => p.suite === suite);
    assert.equal(pairs.length, 12);
    for (let i = 2; i < 12; i += 2) assert.notEqual(pairs[i].engine, pairs[i - 2].engine);
  }
  assert.throws(() => summarize(plan.slice(1)));
  assert.throws(() => summarizeDelivery([], "darwin"));
  assert.equal(median([11, 1, 90, 5, 3, 9]), 7);
});

test("all pre-run CPU observations, including busy intervals, must precede the first quiet sample", () => {
  const busy = { idle: 89, total: 100 };
  const quiet = { idle: 90, total: 100 };
  verifyQuiet([busy, quiet]);
  for (const readings of [[], [busy], [quiet, quiet], [{ idle: 12, total: 10 }]]) {
    assert.throws(() => verifyQuiet(readings));
  }
});

test("authorized queue counts are derived from each write and subscriber, including partial cycles", () => {
  for (const size of [1, 2, 3, 59, 60, 61, 4096]) {
    for (const writes of [1, 10, 31, 40, 150]) {
      let events = 0, changes = 0, broadcast = 0;
      for (let n = 0; n < size; n++) {
        if (n % 5) broadcast += writes;
        if (n >= Math.floor(size / 2)) changes += 2 * writes;
        else for (let i = 0; i < writes; i++) if (i % 30 === n % 30) events++;
      }
      assert.deepEqual(expectedDelivery(7, size, writes), { events, view_deltas: changes });
      assert.deepEqual(expectedDelivery(8, size, writes), { events: broadcast, view_deltas: 0 });
    }
  }
  assert.throws(() => expectedDelivery(8, 4097, 10));
  assert(deliveryArgs("hemefox", 8, false).includes("--authorized-delivery"));
  assert(!deliveryArgs("zig", 8, false).includes("--authorized-delivery"));
});

test("an incomplete batch, weaker sync or mismatched security tier invalidates a delivery sample", () => {
  const data = {
    mode: "full", io_backend: "posix", wal_sync_durable_meta_per_commit: false,
    file_sync: "F_FULLFSYNC (fsync fallback)", file_barriers: { primary: 10, fallback: 0, failed: 0 },
    config: { subscribers: 4096, fanout_subscribers: 4096 },
    workloads: [{ id: 8, security_tier: "member_rls_delivery", durability_tier: "synchronous_wal",
      ops: 10, elapsed_ms: 50, ops_per_sec: 200, p50_us: 4800, p95_us: 5300, p99_us: 5500, p999_us: 5500,
      realtime: { active_subscriptions: 4096, shared_views: 0, events: 32760, view_deltas: 0,
        segment_syncs: 10, watermark_syncs: 0, retired_items: 0 } }],
  };
  const valid = sample => checkDelivery("hemefox", sample, 8, "darwin");
  valid(data);
  for (const edit of [
    d => d.workloads[0].realtime.events--,
    d => d.workloads[0].realtime.segment_syncs--,
    d => d.workloads[0].realtime.retired_items++,
    d => d.workloads[0].security_tier = "trusted_queue_retirement",
    d => d.file_barriers.fallback++,
    d => d.workloads[0].ops_per_sec++,
    d => d.config.subscribers++,
  ]) {
    const copy = structuredClone(data);
    edit(copy);
    assert.throws(() => valid(copy));
  }
});

test("missing counters, wrong durations and extra summaries invalidate embedded results", () => {
  const run = schedule().find(p => p.suite === "W18" && p.engine === "zig");
  const data = { mode: "full", io_backend: "posix",
    config: { duration_sec: 5, connections: 100000, subscribers: 10000, fanout_subscribers: 50000,
      records: 2000, offline_mutations: 1000 },
    workloads: [{ id: 18, security_tier: "per_doc_rls", ops: 200, ops_per_sec: 4000,
      elapsed_ms: 50, p50_us: 200, p95_us: 260, p99_us: 350, p999_us: 400,
      detail: "collection_group(comments) across 4 partitions + per-doc RLS: returned=4000, rls_filtered=100000" }],
  };
  checkSample(data, run, false);
  const row = data.workloads[0];
  row.elapsed_ms++;
  assert.throws(() => checkSample(data, run, false));
  row.elapsed_ms--;
  row.detail = row.detail.split(",")[0];
  assert.throws(() => checkSample(data, run, false));
  const log = "=== JSON SUMMARY ===\n{}\n=== END JSON SUMMARY ===";
  assert.throws(() => readSummary(log + log));
});

test("W10 requires the exact sync count for the recorded MemTable layout", () => {
  for (const legacy of [true, false]) for (const separate of [true, false]) {
    const automatic = legacy ? 8 : 7;
    const metrics = {
      w10_automatic_wal_syncs: automatic, w10_explicit_wal_syncs: 1,
      w10_watermark_syncs: separate ? automatic + 1 : 0,
      setup_physical_bytes: 0, measured_physical_bytes: 0, measured_logical_bytes: 0,
      write_amplification: null, block_cache_hits: 0, block_cache_misses: 0, cache_hit_ratio: null,
      commit_latency_samples: 0, commit_latency_p50: null, commit_latency_p95: null,
      commit_latency_p99: null, commit_latency_p999: null,
    };
    const data = {
      io_backend: "posix", wal_sync_durable_meta_per_commit: separate, index_sweep: [],
      observability_metrics: metrics, config: { offline_mutations: 1000 },
      file_barriers: { primary: automatic + 1 + metrics.w10_watermark_syncs, fallback: 0, failed: 0 },
      workloads: [{ id: 10, durability_tier: "async_apply_with_barriers", ops: 1000,
        ops_per_sec: 100, p50_us: 10, p95_us: 50, p99_us: 80, p999_us: 100 }],
    };
    assert.equal(checkEmbedded(data, { legacy }), 1);
    assert.throws(() => checkEmbedded(data, { legacy: !legacy }));
    metrics.w10_watermark_syncs++;
    assert.throws(() => checkEmbedded(data, { legacy }));
  }
});
