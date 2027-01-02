// Check each sample independently before comparing its build with the
// release verification and rendering the published storage tables.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { verifyBuild, verifySource } from "./source_id.mjs";

const root = fileURLToPath(new URL("../..", import.meta.url));
const drivers = {
  "verification": "verify_release",
  "wal-rollover": "run_wal_rollover",
  "range-coverage": "run_range_coverage",
  "storage-maintenance": "run_storage_maintenance",
};

export function checkBuildSet(reports, options) {
  const { source, build } = reports.verification;
  for (const name of Object.keys(drivers)) {
    if (name === "verification") continue;
    const sample = reports[name];
    verifyBuild(sample, "hemefox-bench");
    assert.deepEqual(sample.source, source, name + " has different source inputs");
    assert.deepEqual(sample.build, build, name + " was built separately");
    assert.equal(sample.binary_sha256, build.binaries["hemefox-bench"], name + " benchmark digest");
    assert.equal(sample.platform, build.platform, name + " platform");
    assert.equal(sample.arch, build.arch, name + " architecture");
  }
  verifySource(reports.verification, options);
}

const fmt = n => n.toLocaleString("en-US");
const ms = ns => (ns / 1e6).toFixed(3);
const size = bytes => bytes % 1048576 === 0 ? (bytes / 1048576) + " MiB" : (bytes / 1024) + " KiB";
const latencies = r => [r.p50_ms, r.p95_ms, r.p99_ms, r.max_ms].map(n => n.toFixed(2)).join(" / ");

export function barrierSummary(runs) {
  assert(runs.length > 0, "missing WAL trials");
  const policy = runs[0].file_sync;
  assert(["F_FULLFSYNC (fsync fallback)", "fdatasync (fsync fallback)"].includes(policy));
  const counts = { primary: 0, fallback: 0, failed: 0 };
  for (const run of runs) {
    assert.equal(run.file_sync, policy, "inconsistent WAL sync policy");
    for (const field of Object.keys(counts)) {
      const n = run.file_barriers[field];
      assert(Number.isSafeInteger(n) && n >= 0, "invalid barrier count");
      counts[field] += n;
    }
  }
  const { primary, fallback, failed } = counts;
  const total = primary + fallback + failed;
  assert(Number.isSafeInteger(total) && total > 0);
  assert.equal(failed, 0, "WAL barrier failure");
  return "Of " + fmt(total) + " file barriers, " + fmt(primary) + " used `" +
    policy.split(" ")[0] + "`, " + fmt(fallback) + " fell back to `fsync` and " + fmt(failed) + " failed.";
}

export function renderTables(reports, original) {
  let text = original;
  for (const name of ["storage-maintenance", "range-coverage", "wal-rollover"]) {
    const link = "(../bench/results/" + name + ".json) at commit `";
    const at = text.indexOf(link);
    assert(at >= 0 && text.lastIndexOf(link) === at, "missing or ambiguous commit for " + name);
    const start = at + link.length;
    assert(/^[0-9a-f]{12}`/.test(text.slice(start)), "invalid commit for " + name);
    text = text.slice(0, start) + reports[name].source.commit.slice(0, 12) + text.slice(start + 12);
  }
  function table(header, rows) {
    const lines = text.split("\n");
    const at = lines.findIndex(line => line.startsWith("| " + header + " |"));
    assert(at >= 0 && lines[at + 1].startsWith("| ---"), "missing table " + header);
    assert(!lines.slice(at + 1).some(line => line.startsWith("| " + header + " |")), "ambiguous table " + header);
    let end = at + 2;
    while (lines[end]?.startsWith("|")) end++;
    lines.splice(at + 2, end - at - 2, ...rows.map(row => "| " + row.join(" | ") + " |"));
    text = lines.join("\n");
  }

  const { capture, archive } = reports["storage-maintenance"].summary;
  table("L0 files at start", capture.map(r => {
    const trials = reports["storage-maintenance"].checkpoints.filter(c => c.l0_before === r.l0_before);
    assert.deepEqual(trials.map(c => c.trial), [0, 1, 2, 3, 4, 5]);
    const times = trials.map(c => c.capture_ns);
    return [r.l0_before, ms(Math.min(...times)), ms(r.median_ns), ms(r.max_ns), times.map(ms).join(" / ")];
  }));
  const labels = { compact_ns: "Compaction", capture_ns: "Checkpoint", writer_ns: "Durable write" };
  const maintenance = reports["storage-maintenance"];
  table("Overlapping operation", maintenance.summary.contention.map(r => [
    labels[r.field], ms(r.min_ns), ms(r.median_ns), ms(r.max_ns),
    maintenance.contended.map(c => ms(c[r.field])).join(" / "),
  ]));
  table("Value | Upload threshold", archive.map(r => {
    const totals = [0, 0, 0, 0];
    for (const sample of reports["storage-maintenance"].polls) {
      if (sample.value_bytes === r.value_bytes && sample.min_bytes === r.min_bytes) {
        totals[sample.trial] += sample.poll_ns;
      }
    }
    return [size(r.value_bytes), r.min_bytes ? size(r.min_bytes) : "Every change", r.sent,
      fmt(r.published), fmt(r.uploaded), r.max_unpublished_writes,
      [Math.min(...totals), r.median_total_poll_ns, Math.max(...totals)].map(ms).join(" / ")];
  }));
  table("Ranges | Shape", reports["range-coverage"].summary.map(r => [
    fmt(r.ranges), r.shape === "overlap" ? "Overlapping" : "Disjoint",
    r.indexed_ns_per_lookup.toFixed(1), r.linear_ns_per_lookup.toFixed(1),
  ]));
  const { runs } = reports["wal-rollover"];
  const sentence = /Of [\d,]+ file barriers, [^.\n]+ failed\./g;
  assert.equal(text.match(sentence)?.length, 1, "expected one WAL barrier summary");
  text = text.replace(sentence, barrierSummary(runs));
  const pooled = [...reports["wal-rollover"].pooled];
  pooled.sort((a, b) => a.segment_bytes - b.segment_bytes || a.mode.localeCompare(b.mode));
  table("Segment | Value | Watermark", pooled.map(r => [
    size(r.segment_bytes), size(r.value_bytes), r.mode === "inline" ? "Inline" : "Separate",
    fmt(r.rollover.count + r.ordinary.count), fmt(r.rollover.count), latencies(r.ordinary), latencies(r.rollover),
  ]));
  return text;
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  const args = process.argv.slice(2);
  const update = args.length === 1 && args[0] === "--update-tables";
  const historical = args.length === 1 && args[0] === "--historical";
  assert(update || historical || !args.length,
    "usage: node bench/compare/verify_storage_set.mjs [--historical | --update-tables]");
  const reports = {};
  for (const [name, driver] of Object.entries(drivers)) {
    const path = join(root, "bench/results", name + ".json");
    execFileSync(process.execPath, [join(root, "bench/compare", driver + ".mjs"), "--verify", path, ...(historical ? ["--historical"] : [])],
                 { cwd: root, stdio: "inherit" });
    reports[name] = JSON.parse(readFileSync(path, "utf8"));
  }
  checkBuildSet(reports, { historical });
  const guide = join(root, "docs/STORAGE.md");
  const text = readFileSync(guide, "utf8");
  const rendered = renderTables(reports, text);
  if (update) writeFileSync(guide, rendered);
  else assert(rendered === text, "storage table mismatch. Review reports before running --update-tables");
  console.log("Verified four reports, shared build, Git inputs and storage tables for " +
    reports.verification.source.commit + (historical ? " (historical only)" : " (matches checkout)"));
}
