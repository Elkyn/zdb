#!/usr/bin/env node
// The server, storage device, runtime and build must match across all five runs.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { barrierTotals } from "./file_barriers.mjs";
import { summarize } from "./check_gateway_load.mjs";

const root = fileURLToPath(new URL("../..", import.meta.url));
const docs = name => join(root, "docs", name + ".md");
const results = name => join(root, "bench/results", name + ".json");
const load = name => JSON.parse(readFileSync(results(name), "utf8"));
const fmt = n => n.toLocaleString("en-US");
const ms = n => (n / 1000).toFixed(3);
const row = cols => "| " + cols.join(" | ") + " |";
const configs = [
  ["gateway-48", "Standalone", 24, 100, 10, "none"],
  ["gateway-96", "Standalone", 48, 300, 20, "none"],
  ["gateway-raft-prebuilt", "Raft, indexes ready", 24, 100, 10, "prebuilt"],
  ["gateway-raft-maintenance", "Raft, building indexes", 24, 100, 10, "online"],
];

function replaceTable(text, marker, newRows) {
  const lines = text.split("\n");
  const index = lines.findIndex(line => line.startsWith("| " + marker + " |"));
  assert(index > 0 && lines[index + 1].startsWith("| ---"), "missing table " + marker);
  let end = index + 2;
  while (lines[end]?.startsWith("|")) end++;
  lines.splice(index + 2, end - index - 2, ...newRows);
  return lines.join("\n");
}

function machine(report) {
  const { observed_at, ...disk } = report.storage;
  assert(Number.isFinite(Date.parse(observed_at)));
  return { source: report.source, build: report.build, binary: report.binary_sha256,
    node: report.node, cpu: report.cpu, disk };
}

export function reportNote(report, windows, writes) {
  const { source, platform, node, cpu, storage: disk, durability } = report;
  const [os, arch, release] = platform;
  assert.equal(durability, os === "darwin" ? "F_FULLFSYNC" : "fdatasync");
  const system = os === "darwin" ? "Darwin" : os;
  const hardware = [cpu, system + " " + release, arch, disk.filesystem, disk.medium].filter(Boolean);
  const host = "Measured at `" + source.commit.slice(0, 12) + "` with Node.js " + node + " on " +
    hardware.join(", ") + ". ";
  if (!windows) {
    return host + "The server was configured for `" + durability +
      "` with an inline WAL watermark. These runs did not record barrier counts.";
  }
  const b = barrierTotals(windows, os, writes);
  return host + "Across all storage processes the measured intervals recorded " +
    fmt(b.fullfsync) + " `F_FULLFSYNC` calls, " + fmt(b.fdatasync) + " `fdatasync` calls, " +
    fmt(b.fallback) + " `fsync` fallbacks and " + fmt(b.failed) + " failed file barriers. " +
    "The WAL used an inline watermark with " + fmt(b.segments) + " segment syncs and " +
    fmt(b.watermarks) + " separate watermark syncs. These counts include background I/O.";
}

function stamp(text, note) {
  const source = /^Measured at `[a-f0-9]{12}` with Node\.js [^\n]+$/gm;
  assert.equal(text.match(source)?.length, 1, "missing measurement source");
  return text.replace(source, () => note);
}

export function deployments(partitions, gateways) {
  assert.equal(gateways.length, configs.length);
  const measured = partitions.format === 2;
  assert([undefined, 2].includes(partitions.format));
  assert(gateways.every(g => g.format === partitions.format), "mixed file barrier formats");
  assert(partitions.runs.every(r => Boolean(r.file_barriers) === measured));
  assert(gateways.every(g => Boolean(g.file_barriers) === measured));
  const scopes = [...new Set(partitions.runs.map(x => x.scope))];
  assert.equal(scopes.length, 2);
  const visits = [];
  for (const scope of scopes) {
    for (const count of [1, 32, 256, 1024]) {
      const pair = partitions.runs.filter(r => r.scope === scope && r.partitions === count);
      assert.equal(pair.length, 2);
      const t = summarize(pair.flatMap(x => x.samples_us));
      visits.push(row([scope === "/p0000" ? "Active only" : "All", fmt(count), fmt(t.n),
        fmt(pair[0].visits + pair[1].visits), ms(t.p50), ms(t.p95), ms(t.p99)]));
    }
  }
  const delivery = [], usage = [];
  for (const [i, g] of gateways.entries()) {
    const [name, label, perGateway, rounds, warmup, indexes] = configs[i];
    const { configuration: c, latency: t } = g;
    assert.deepEqual(machine(g), machine(partitions));
    assert.equal(g.os, partitions.platform[0] + " " + partitions.platform[2]);
    assert.equal(g.arch, partitions.platform[1]);
    const raft = indexes !== "none";
    assert.deepEqual([c.gateways, c.cores, c.groups, c.perGateway, c.rounds, c.warmup,
      c.seedCount, c.indexes, c.vector_dimensions, c.text_bytes],
    [2, raft ? 3 : 1, raft ? 2 : 0, perGateway, rounds, warmup, raft ? 512 : 0, indexes, raft ? 16 : 0, 256]);
    assert.equal(c.auth, "local HS256, owner RLS");
    assert.equal(c.transport, "loopback WS, encrypted core RPC");
    assert.equal(c.durability, "server default, WAL sync, no separate watermark");
    assert.equal(c.latency_unit, "microseconds");
    delivery.push(row(["[" + label + "](../bench/results/" + name + ".json)",
      2 * perGateway, rounds, fmt(t.individual_delivery.n), ms(t.subscribe_ack.p99),
      ms(t.durable_write.p99), ms(t.last_delivery.p99)]));
    if (raft) {
      const rss = g.memory.rss.map(sample => sample.kib.reduce((a, b) => a + b, 0));
      const jobs = g.indexes.results;
      assert.deepEqual(jobs.map(job => job.name).sort(), ["embedding", "words"]);
      const prebuilt = indexes === "prebuilt";
      assert.equal(g.indexes.origin, prebuilt ? "before warmup" : "measurement start");
      // Prebuilt jobs finish before warmup and have a different time origin.
      const overlap = prebuilt ? [] : g.writes.filter(w => jobs.some(job =>
        w.issued < job.ready && w.issued + Math.max(w.commit, w.last) > job.issued));
      const p50 = key => overlap.length ? ms(summarize(overlap.map(w => w[key])).p50) : "—";
      usage.push(row([indexes === "prebuilt" ? "Ready" : "Online", overlap.length,
        p50("commit"), p50("last"), ms(t.durable_write.max), ms(t.last_delivery.max),
        fmt(Math.max(...rss)), rss.length]));
    }
  }
  const indexNote = reportNote(partitions, measured && partitions.runs.map(r => r.file_barriers),
    partitions.runs.length * partitions.rounds);
  const gatewayNote = reportNote(partitions, measured && gateways.flatMap(g => g.file_barriers),
    gateways.reduce((sum, g) => sum + g.configuration.rounds, 0));
  let bench = stamp(readFileSync(docs("BENCHMARKS"), "utf8"), indexNote);
  bench = replaceTable(bench, "Index coverage", visits);
  let live = stamp(readFileSync(docs("REALTIME"), "utf8"), gatewayNote);
  live = replaceTable(live, "Topology", delivery);
  live = replaceTable(live, "Raft indexes", usage);
  return { BENCHMARKS: bench, REALTIME: live };
}

export function verifyTable(name, rendered, actual) {
  assert(rendered === actual, name + " table or source mismatch");
}

if (import.meta.main) {
  const args = process.argv.slice(2);
  const historical = args.length === 1 && args[0] === "--historical";
  const update = args.length === 1 && args[0] === "--update-tables";
  assert(!args.length || historical || update, "usage: verify_deployments.mjs [--historical | --update-tables]");
  function verify(program, files) {
    execFileSync(process.execPath, [join(root, "bench/compare", program + ".mjs"), ...files,
      ...(historical ? ["--historical"] : [])], { cwd: root, stdio: "inherit" });
  }
  verify("run_index_partitions", ["--verify", results("index-partitions")]);
  verify("check_gateway_load", configs.map(([name]) => results(name)));
  const partitions = load("index-partitions");
  const tables = deployments(partitions, configs.map(([name]) => load(name)));
  for (const [name, text] of Object.entries(tables)) {
    if (update) writeFileSync(docs(name), text);
    else verifyTable(name, text, readFileSync(docs(name), "utf8"));
  }
  console.log("Verified partition and gateway build and tables for", partitions.source.commit,
    historical ? "(historical only)" : "(matches checkout)");
}
