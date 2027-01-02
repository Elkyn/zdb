#!/usr/bin/env node
// Run on one isolated Linux guest. The WebSocket client is identical for
// both servers. The six-engine comparison uses local processes only.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { readSummary } from "../compare/check_workloads.mjs";
import { fileHash } from "../compare/comparison.mjs";
import { median, quietHost, serialized, verifyQuiet } from "../compare/pair_host.mjs";
import { collect, verifySet } from "../compare/run_engine_set.mjs";
import { checkSample, schedule } from "../compare/run_paired.mjs";

const build = fileURLToPath(new URL("../../build", import.meta.url)).replace(/\/$/, "");
const plan = schedule().filter(s => s.suite === "E");
const bench = join(build, "bin/hemefox-bench");

function measureWs(step) {
  const cwd = mkdtempSync(join(build, "guest-"));
  try {
    const args = step.args.map(s => s.replace("$BUILD/", build + "/"));
    const before = quietHost();
    const output = execFileSync(bench, args, {
      cwd, encoding: "utf8", timeout: 600000, env: { ...process.env, TMPDIR: cwd + "/" },
    });
    const data = readSummary(output, "E2E ");
    assert.equal("--server-bin=" + data.managed_server_bin, args.at(-1));
    data.managed_server_bin = step.args.at(-1).slice("--server-bin=".length);
    checkSample(data, step, false, "linux");
    console.error("E1–E8", step.trial + 1, step.engine);
    return { ...step, before, data };
  } finally { rmSync(cwd, { recursive: true, force: true }); }
}

export function wsResults(samples) {
  assert.equal(samples.length, plan.length);
  const groups = Array.from({ length: 8 }, () => ({ hemefox: [], zig: [] }));
  for (const [index, { data, before, ...step }] of samples.entries()) {
    assert.deepEqual(step, plan[index]);
    verifyQuiet(before);
    for (const row of checkSample(data, step, false, "linux")) groups[row.id - 1][step.engine].push(row);
  }
  return groups.map(({ hemefox, zig }, i) => {
    const values = rows => Object.fromEntries(["ops_per_sec", "p50_us", "p99_us"].map(k => [k, median(rows.map(r => r[k]))]));
    const ratios = hemefox.map((r, j) => r.ops_per_sec / zig[j].ops_per_sec);
    return { id: "E" + (i + 1), hemefox: values(hemefox), zig: values(zig),
      paired_ratio: median(ratios), min_ratio: Math.min(...ratios), max_ratio: Math.max(...ratios) };
  });
}

export function verifyVm(report) {
  assert.equal(report.format, 1);
  verifySet(report.engines, false);
  const host = report.engines.samples[0].run.host;
  assert.equal(host.platform, "linux");
  assert.equal(host.arch, "x64");
  assert.match(report.client_sha256, /^[a-f0-9]{64}$/);
  assert.deepEqual(report.websocket.summary, wsResults(report.websocket.samples));
  assert(Date.parse(report.engines.completed) <= Date.parse(report.websocket.started));
  assert(Date.parse(report.websocket.started) < Date.parse(report.websocket.completed));
}

function measure() {
  const engines = collect(false);
  writeFileSync(join(build, "guest-engines.json"), JSON.stringify(engines));
  const client_sha256 = fileHash(bench);
  const started = new Date().toISOString();
  const samples = plan.map(measureWs);
  const completed = new Date().toISOString();
  assert.equal(fileHash(bench), client_sha256);
  assert.equal(engines.binaries.hemefox, fileHash(join(build, "bin/hemefox")));
  assert.equal(engines.binaries.zig, fileHash(join(build, "reference/zdb-server")));
  const report = { format: 1, engines, client_sha256, websocket: { started, completed, samples, summary: wsResults(samples) } };
  verifyVm(report);
  return report;
}

if (import.meta.main) {
  if (process.argv[2] === "--verify") {
    verifyVm(JSON.parse(readFileSync(process.argv[3])));
    console.log("Verified six engine rotations and six WebSocket pairs");
  } else {
    assert.equal(process.argv.length, 2);
    console.log(JSON.stringify(serialized(measure), null, 2));
  }
}
