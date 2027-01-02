#!/usr/bin/env node
import assert from "node:assert/strict";
import { barrierTotals } from "./file_barriers.mjs";
import { verifyBuild, verifySource } from "./source_id.mjs";
import { readFile } from "node:fs/promises";

export function summarize(values) {
  const v = [...values].sort((a, b) => a - b);
  const quantile = p => v[Math.ceil(p * v.length) - 1];
  return { n: v.length, p50: quantile(.50), p95: quantile(.95), p99: quantile(.99), max: v.at(-1) };
}

export function checkGatewayLoad(run, historical = false) {
  const { configuration: c, writes, latency, samples_us: metrics, indexes, memory } = run;
  if (!historical || run.format === 2 || run.file_barriers) {
    assert.equal(run.file_barriers.length, c.cores);
    barrierTotals(run.file_barriers, run.os.split(" ")[0], c.rounds);
  }
  const clients = c.perGateway * c.gateways;
  assert.equal(writes.length, c.rounds);
  for (const [key, ops] of Object.entries({
    point_read: clients, subscribe_ack: clients, unsubscribe: clients, individual_delivery: clients,
    durable_write: 1, last_delivery: 1, health: c.cores + c.gateways,
  })) {
    const values = metrics[key];
    assert.equal(values.length, c.rounds * ops, key);
    assert(values.every(v => Number.isSafeInteger(v) && v >= 0), key);
    assert.deepEqual(summarize(values), latency[key], key);
  }
  for (const [i, w] of writes.entries()) {
    assert.equal(w.round, i);
    assert.equal(w.recipients, clients);
    assert.equal(w.commit, metrics.durable_write[i]);
    assert.equal(w.last, metrics.last_delivery[i]);
    assert.equal(w.last, Math.max(...metrics.individual_delivery.slice(i * clients, (i + 1) * clients)));
    if (i > 0) assert(w.issued >= writes[i - 1].issued + Math.max(writes[i - 1].commit, writes[i - 1].last) - 1);
  }
  assert(run.measured_us >= writes.at(-1).issued + Math.max(writes.at(-1).last, writes.at(-1).commit) - 1);
  if (c.groups) {
    for (const views of [run.raft.initial, run.raft.final]) {
      assert.equal(views.length, c.cores);
      for (const view of views) {
        assert(view.ready);
        assert.equal(view.raft_groups.length, c.groups);
        for (const group of view.raft_groups) {
          assert(group.healthy && group.leader_id > 0);
          assert(views.every(v => v.raft_groups.some(g => g.group_id === group.group_id && g.leader_id === group.leader_id)));
        }
      }
    }
  }
  if (c.indexes !== "none") {
    assert.equal(indexes.results.length, 2);
    const last = indexes.progress.at(-1);
    assert.equal(last.jobs.length, c.cores);
    for (const index of indexes.results) {
      assert(index.issued <= index.acknowledged && index.acknowledged <= index.ready);
      assert(last.ready.every(ids => ids.includes(index.id)));
      for (const jobs of last.jobs) {
        const job = jobs.find(j => j.partition_id === "items" && j.index_id === index.id);
        assert.equal(job.scanned_records, c.seedCount + 2);
        assert.equal(job.indexed_entries, c.seedCount + 2);
        assert(!job.error_name);
      }
      if (c.indexes === "online") {
        const overlap = writes.filter(w => w.issued < index.ready && w.issued + Math.max(w.commit, w.last) > index.issued);
        assert.equal(index.overlap_rounds, overlap.length);
        assert(overlap.length > 0);
      }
    }
    assert(memory);
  }
  if (memory) {
    assert.equal(memory.processes.length, c.cores + c.gateways);
    assert(memory.rss.length >= 2);
    for (const sample of memory.rss) {
      assert.equal(sample.kib.length, memory.processes.length);
      assert(sample.kib.every(k => Number.isSafeInteger(k) && k > 0));
    }
  }
}

if (import.meta.main) {
  const allowDirty = process.argv.includes("--allow-dirty");
  const files = process.argv.slice(2).filter(arg => arg !== "--allow-dirty");
  const historical = files.at(-1) === "--historical";
  if (historical) files.pop();
  assert(!historical || !allowDirty, "Historical reports require a recorded build");
  assert(files.length && !files.some(file => file.startsWith("--")), "Supply saved run JSON files followed by optional --historical");
  for (const file of files) {
    const run = JSON.parse(await readFile(file, "utf8"));
    if (!allowDirty) assert.equal(run.source.dirty, false, "Published results require a clean source checkout");
    assert.match(run.source.commit, /^[a-f0-9]{40}$/);
    assert.match(run.source.inputs_sha256, /^[a-f0-9]{64}$/);
    assert.match(run.binary_sha256, /^[a-f0-9]{64}$/);
    if (!allowDirty) {
      verifyBuild(run, "hemefox");
      verifySource(run, { historical });
    }
    checkGatewayLoad(run, historical);
    console.log(file, run.latency.individual_delivery.n, "deliveries verified");
  }
}
