#!/usr/bin/env node
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, readFileSync } from "node:fs";
import { arch, cpus, platform, release, totalmem } from "node:os";
import { resolve } from "node:path";
import { storageInfo } from "./host_info.mjs";
import { binaryInfo, sourceId, verifyBuild, verifySource } from "./source_id.mjs";

const args = process.argv.slice(2);
const historical = args.at(-1) === "--historical";
if (historical) {
  args.pop();
  assert(args[0] === "--verify", "Use --historical with a recorded build and --verify");
}
assert(!args.length || (args.length === 2 && args[0] === "--verify"), "usage: run_storage_maintenance.mjs [--verify file.json [--historical]]");
const saved = args.length ? JSON.parse(readFileSync(args[1], "utf8")) : null;
const executable = resolve(process.env.HEMEFOX_BENCH_BIN ?? "build/bin/hemefox-bench");
const started = saved?.started ?? new Date().toISOString();
const source = saved?.source ?? sourceId();
const binary = saved ? null : binaryInfo(executable, "hemefox-bench", source);
verifyBuild(saved ?? { started, source, ...binary }, "hemefox-bench");
if (saved) verifySource(saved, { historical });
if (!saved) mkdirSync(".hemefox-bench", { recursive: true });
const storage = saved ? saved.storage : storageInfo(".hemefox-bench");
assert(storage && Number.isFinite(Date.parse(storage.observed_at)));
for (const field of ["filesystem", "medium"]) {
  assert(typeof storage[field] === "string" && storage[field].length > 0);
  if (storage[field] === "unknown") assert(storage.operator_description, "Set HEMEFOX_STORAGE_DESCRIPTION to identify the disk and filesystem");
}
const measure = flag => execFileSync(executable, [flag], { encoding: "utf8" })
  .trim().split("\n").map(row => JSON.parse(row));
const checkpoints = saved ? saved.checkpoints : measure("--checkpoint-capture");
const contended = saved ? saved.contended : measure("--checkpoint-contended");
const polls = saved ? saved.polls : measure("--archive-polling");
const settings = {
  file_sync: checkpoints[0].file_sync,
  crc: checkpoints[0].crc,
  wal_sync_durable_meta_per_commit: checkpoints[0].wal_sync_durable_meta_per_commit,
};
const os = saved ? saved.platform : platform();
assert.equal(settings.file_sync, os === "darwin" ? "F_FULLFSYNC (fsync fallback)" : "fdatasync (fsync fallback)");
assert(["portable", "arm_crc32c", "sse4.2"].includes(settings.crc));
assert.equal(settings.wal_sync_durable_meta_per_commit, true);
for (const row of [...checkpoints, ...contended, ...polls]) {
  for (const [key, value] of Object.entries(settings)) assert.equal(row[key], value);
}
const median = values => {
  const sorted = values.toSorted((a, b) => a - b);
  return (sorted[sorted.length / 2 - 1] + sorted[sorted.length / 2]) / 2;
};
const positive = n => assert(Number.isSafeInteger(n) && n > 0);
const capture = [];
assert.equal(checkpoints.length, 48);
for (let l0 = 0; l0 < 8; l0++) {
  const samples = checkpoints.filter(r => r.l0_before === l0);
  assert.deepEqual(samples.map(r => r.trial), [0, 1, 2, 3, 4, 5]);
  for (const row of samples) {
    assert.equal(row.trigger, 4);
    assert.equal(row.rows, 1024);
    assert.equal(row.value_bytes, 1024);
    assert.equal(row.verified_rows, 8192);
    positive(row.trial_syncs);
    assert.equal(row.trial_fallback, 0);
    assert.equal(row.trial_failed, 0);
    assert.equal(row.trial_syncs, checkpoints.find(r => r.trial === row.trial).trial_syncs);
    positive(row.capture_ns);
  }
  const times = samples.map(r => r.capture_ns);
  capture.push({ l0_before: l0, median_ns: median(times), max_ns: Math.max(...times) });
}

assert.deepEqual(contended.map(r => r.trial), [0, 1, 2, 3, 4, 5]);
for (const row of contended) {
  assert.equal(row.l0_before, 4);
  assert.equal(row.trigger, 4);
  assert.equal(row.rows, 1024);
  assert.equal(row.value_bytes, 1024);
  assert.equal(row.waited, true, "checkpoint did not wait for maintenance");
  assert.equal(row.cut_seq, 5);
  assert.equal(row.write_seq, 6);
  assert.equal(row.verified_rows, 5121);
  positive(row.trial_syncs);
  assert.equal(row.trial_fallback, 0);
  assert.equal(row.trial_failed, 0);
  for (const t of [row.compact_ns, row.capture_ns, row.writer_ns]) positive(t);
}
const contention = ["compact_ns", "capture_ns", "writer_ns"].map(field => {
  const times = contended.map(row => row[field]);
  return { field, min_ns: Math.min(...times), median_ns: median(times), max_ns: Math.max(...times) };
});

const archive = [];
assert.equal(polls.length, 336);
for (const bytes of [4096, 65536]) {
  for (const threshold of [0, 262144]) {
    const elapsed = [];
    const frame = bytes + 36; // frame header, entry count, operation, lengths, 3-byte key
    let result;
    for (let trial = 0; trial < 4; trial++) {
      const group = polls.filter(r =>
        r.value_bytes === bytes && r.min_bytes === threshold && r.trial === trial);
      assert.equal(group.length, 21);
      let published = 0, uploaded = 0, sent = 0, last = 0, maxLag = 0, ns = 0;
      for (let i = 0; i < group.length; i++) {
        const row = group[i];
        const seq = i + 1;
        const due = !last || (seq - last) * frame >= threshold || seq - last >= 10;
        if (due) {
          sent++;
          published = 16 + seq * frame; // immutable header and frames
          uploaded += published;
          last = seq;
        }
        maxLag = Math.max(maxLag, seq - last);
        assert.equal(row.seq, seq);
        positive(row.syncs);
        assert(row.syncs >= seq && (seq === 1 || row.syncs > group[seq - 2].syncs));
        assert.equal(row.fallback, 0);
        assert.equal(row.failed, 0);
        assert.equal(row.sent, due);
        assert.equal(row.published, published);
        assert.equal(row.uploaded, uploaded);
        positive(row.poll_ns);
        ns += row.poll_ns;
      }
      assert.equal(last, 21);
      elapsed.push(ns);
      result = { value_bytes: bytes, min_bytes: threshold, sent, published, uploaded, max_unpublished_writes: maxLag };
    }
    archive.push({ ...result, median_total_poll_ns: median(elapsed) });
  }
}
const summary = { settings, capture, contention, archive };
if (saved) {
  assert.deepEqual(saved.summary, summary);
  console.log(args[1], "48 isolated captures, 6 contended captures and 336 archive polls verified");
} else {
  assert.deepEqual(sourceId(), source);
  assert.deepEqual(binaryInfo(executable, "hemefox-bench", source), binary);
  console.log(JSON.stringify({ started, source, ...binary, storage, platform: platform(), arch: arch(),
    release: release(), cpu: cpus()[0].model, memory_bytes: totalmem(), summary, checkpoints, contended, polls }, null, 2));
}
