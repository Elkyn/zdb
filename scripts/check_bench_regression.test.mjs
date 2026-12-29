import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const SCRIPT_PATH = path.join(REPO_ROOT, "scripts", "check_bench_regression.mjs");
const BASELINES_PATH = path.join(REPO_ROOT, "bench", "baselines.json");

function makeValidEmbedded() {
  return {
    mode: "full",
    observability_metrics: {
      records_scanned_per_result: 1.0,
    },
    workloads: [
      {
        id: 1,
        name: "Local LSM Exact Read",
        ops_per_sec: 1200000,
        p99_us: 2.5,
        detail: "ok",
      },
      {
        id: 2,
        name: "Insert/Patch Sweep",
        ops_per_sec: 4500,
        p99_us: 400,
        detail: "ok",
      },
      {
        id: 4,
        name: "Indexed Query Top-20",
        ops_per_sec: 25000,
        p99_us: 60,
        detail: "records_scanned_per_result=1.000",
      },
      {
        id: 11,
        name: "Tombstone Compaction",
        ops_per_sec: 5000,
        p99_us: 200,
        compact_steps: 4,
        storage_before_bytes: 500000,
        storage_after_bytes: 120000,
        reclaimed_bytes: 380000,
        detail: "compact_steps=4, reclaimed_bytes=380000",
      },
      {
        id: 12,
        name: "Sustained Compaction & GC",
        ops_per_sec: 3500,
        p99_us: 900,
        compactions: 250,
        stalls: 0,
        gc_sweeps: 80,
        p99_ratio: 1.15,
        recorder_mem_bytes: 101520,
        detail:
          "duration=5s, keys=100, p99_h1=800us -> h2=920us (ratio=1.15x), compactions=250, stalls=0, gc_sweeps=80, recorder_mem_bytes=101520 (3x33840)",
      },
    ],
  };
}

function makeValidE2e() {
  return {
    mode: "full",
    e2e_benchmarks: [
      { id: 1, name: "E1 Point-Get (1 client)", ops_per_sec: 25000, p99_us: 120 },
      { id: 2, name: "E2 Point-Get (8 clients)", ops_per_sec: 120000, p99_us: 220 },
      { id: 4, name: "E4 Concurrent Durable Writes (16 clients)", ops_per_sec: 28000, p99_us: 1200 },
      { id: 5, name: "E5 Indexed Query Top-20", ops_per_sec: 12000, p99_us: 160 },
      {
        id: 7,
        name: "E7 Realtime WS Fan-Out (17 clients)",
        ops_per_sec: 48000,
        p99_us: 420,
        detail: "1 writer -> 16 active WS subscribers x 120 commits (+5 warmup) = 1920 end-to-end deltas, post_ack_skew_p99_us=48.5",
      },
      { id: 8, name: "E8 Auth JWT + RLS (8 clients)", ops_per_sec: 24000, p99_us: 1400 },
    ],
  };
}

function runGate({ embedded = makeValidEmbedded(), e2e = makeValidE2e(), extraArgs = [] }) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "zdb-gate-test-"));
  try {
    const args = [SCRIPT_PATH, "--baselines", BASELINES_PATH, "--platform", "linux"];
    if (embedded !== null) {
      const embPath = path.join(tmpDir, "embedded.json");
      fs.writeFileSync(embPath, JSON.stringify(embedded, null, 2), "utf8");
      args.push("--embedded", embPath);
    }
    if (e2e !== null) {
      const e2ePath = path.join(tmpDir, "e2e.json");
      fs.writeFileSync(e2ePath, JSON.stringify(e2e, null, 2), "utf8");
      args.push("--e2e", e2ePath);
    }
    args.push(...extraArgs);

    const res = spawnSync(process.execPath, args, {
      encoding: "utf8",
      cwd: REPO_ROOT,
    });
    return {
      status: res.status,
      stdout: res.stdout || "",
      stderr: res.stderr || "",
    };
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

test("1. Valid full metrics + valid RSS passes with exit code 0", () => {
  const res = runGate({
    extraArgs: ["--require-rss", "--embedded-rss-kb", "120000", "--e2e-rss-kb", "180000"],
  });
  assert.equal(res.status, 0, `expected exit 0, got ${res.status}:\n${res.stdout}\n${res.stderr}`);
  assert.match(res.stdout, /\*\*Qualification Gate: PASS\*\*/);
  assert.match(res.stdout, /Embedded suite peak RSS.*PASS/);
  assert.match(res.stdout, /E2E suite peak RSS.*PASS/);
  assert.match(res.stdout, /W12 Sustained Compaction & GC stalls.*PASS/);
  assert.match(res.stdout, /W12 Sustained Compaction & GC gc_sweeps.*PASS/);
  assert.match(res.stdout, /W12 Sustained Compaction & GC recorder_mem_bytes.*PASS/);
});

test("2. --require-rss with missing or 'n/a' RSS fails closed with exit code 1", () => {
  const missingBoth = runGate({
    extraArgs: ["--require-rss"],
  });
  assert.equal(missingBoth.status, 1, "expected exit 1 when --require-rss has no RSS flags");
  assert.match(missingBoth.stdout, /Embedded suite peak RSS.*MISSING.*FAIL/);
  assert.match(missingBoth.stdout, /E2E suite peak RSS.*MISSING.*FAIL/);

  const naValue = runGate({
    extraArgs: ["--require-rss", "--embedded-rss-kb", "n/a", "--e2e-rss-kb", "100000"],
  });
  assert.equal(naValue.status, 1, "expected exit 1 when --embedded-rss-kb is n/a");
  assert.match(naValue.stdout, /Embedded suite peak RSS.*UNAVAILABLE \(n\/a\).*FAIL/);

  const naWithoutRequireFlag = runGate({
    extraArgs: ["--embedded-rss-kb", "n/a", "--e2e-rss-kb", "100000"],
  });
  assert.equal(
    naWithoutRequireFlag.status,
    1,
    "expected exit 1 even without --require-rss when --embedded-rss-kb n/a is passed"
  );
  assert.match(naWithoutRequireFlag.stdout, /Embedded suite peak RSS.*FAIL/);

  const zeroValue = runGate({
    extraArgs: ["--require-rss", "--embedded-rss-kb", "0", "--e2e-rss-kb", "100000"],
  });
  assert.equal(zeroValue.status, 1, "expected exit 1 when RSS is <= 0");
  assert.match(zeroValue.stdout, /Embedded suite peak RSS.*FAIL/);
});

test("3. Exceeded RSS (600000 KB > 512 MiB) fails with exit code 1", () => {
  const res = runGate({
    extraArgs: ["--require-rss", "--embedded-rss-kb", "600000", "--e2e-rss-kb", "150000"],
  });
  assert.equal(res.status, 1, "expected exit 1 when RSS exceeds 512 MiB ceiling");
  assert.match(res.stdout, /Embedded suite peak RSS.*585\.9 MiB.*<= 512 MiB.*FAIL/);
  assert.match(res.stdout, /\*\*Qualification Gate: FAIL\*\*/);
});

test("4. W12 stalls, gc_sweeps, and recorder_mem_bytes breaches fail with exit code 1", () => {
  // stalls: 1 > max_stalls: 0
  const embStalls = makeValidEmbedded();
  embStalls.workloads.find((w) => w.id === 12).stalls = 1;
  const resStalls = runGate({
    embedded: embStalls,
    extraArgs: ["--require-rss", "--embedded-rss-kb", "100000", "--e2e-rss-kb", "100000"],
  });
  assert.equal(resStalls.status, 1, "expected exit 1 when W12 stalls > 0");
  assert.match(resStalls.stdout, /W12 Sustained Compaction & GC stalls.*\| 1 \| <= 0 \| FAIL/);

  // gc_sweeps: 0 < min_gc_sweeps: 10
  const embGc = makeValidEmbedded();
  embGc.workloads.find((w) => w.id === 12).gc_sweeps = 0;
  const resGc = runGate({
    embedded: embGc,
    extraArgs: ["--require-rss", "--embedded-rss-kb", "100000", "--e2e-rss-kb", "100000"],
  });
  assert.equal(resGc.status, 1, "expected exit 1 when W12 gc_sweeps < min_gc_sweeps");
  assert.match(resGc.stdout, /W12 Sustained Compaction & GC gc_sweeps.*\| 0 \| >= 10 \| FAIL/);

  // recorder_mem_bytes: 999999 > max_recorder_mem_bytes: 65536
  const embMem = makeValidEmbedded();
  embMem.workloads.find((w) => w.id === 12).recorder_mem_bytes = 999999;
  const resMem = runGate({
    embedded: embMem,
    extraArgs: ["--require-rss", "--embedded-rss-kb", "100000", "--e2e-rss-kb", "100000"],
  });
  assert.equal(resMem.status, 1, "expected exit 1 when W12 recorder_mem_bytes exceeds budget");
  assert.match(resMem.stdout, /W12 Sustained Compaction & GC recorder_mem_bytes.*999,999 B.*FAIL/);

  // Missing W12 stalls metric must fail explicitly (never silently skip)
  const embMissing = makeValidEmbedded();
  const w12Missing = embMissing.workloads.find((w) => w.id === 12);
  delete w12Missing.stalls;
  w12Missing.detail = "duration=5s, compactions=250, gc_sweeps=80, ratio=1.15x, recorder_mem_bytes=33840";
  const resMissing = runGate({
    embedded: embMissing,
    extraArgs: ["--require-rss", "--embedded-rss-kb", "100000", "--e2e-rss-kb", "100000"],
  });
  assert.equal(resMissing.status, 1, "expected exit 1 when W12 stalls metric is missing");
  assert.match(resMissing.stdout, /W12 Sustained Compaction & GC stalls.*MISSING.*FAIL/);
});

test("5. Throughput regression below floor or p99 regression above ceiling fails with exit code 1", () => {
  // Throughput below floor on E2
  const e2eLowTput = makeValidE2e();
  e2eLowTput.e2e_benchmarks.find((b) => b.id === 2).ops_per_sec = 10000;
  const resTput = runGate({
    e2e: e2eLowTput,
    extraArgs: ["--require-rss", "--embedded-rss-kb", "100000", "--e2e-rss-kb", "100000"],
  });
  assert.equal(resTput.status, 1, "expected exit 1 on E2 throughput regression");
  assert.match(resTput.stdout, /E2 Point-Get \(8 clients\) throughput.*FAIL/);

  // p99 above ceiling on E7 (> 1500 us)
  const e2eHighP99 = makeValidE2e();
  e2eHighP99.e2e_benchmarks.find((b) => b.id === 7).p99_us = 2500;
  const resP99 = runGate({
    e2e: e2eHighP99,
    extraArgs: ["--require-rss", "--embedded-rss-kb", "100000", "--e2e-rss-kb", "100000"],
  });
  assert.equal(resP99.status, 1, "expected exit 1 on E7 p99 regression");
  assert.match(resP99.stdout, /E7 Realtime WS Fan-Out \(17 clients\) p99.*FAIL/);

  // post_ack_skew_p99_us above ceiling on E7 (> 500 us)
  const e2eHighSkew = makeValidE2e();
  e2eHighSkew.e2e_benchmarks.find((b) => b.id === 7).detail =
    "1 writer -> 16 active WS subscribers x 120 commits (+5 warmup) = 1920 end-to-end deltas, post_ack_skew_p99_us=950.0";
  const resSkew = runGate({
    e2e: e2eHighSkew,
    extraArgs: ["--require-rss", "--embedded-rss-kb", "100000", "--e2e-rss-kb", "100000"],
  });
  assert.equal(resSkew.status, 1, "expected exit 1 on E7 post_ack_skew_p99_us regression");
  assert.match(resSkew.stdout, /E7 Realtime WS Fan-Out \(17 clients\) post-ack skew p99.*FAIL/);

  // Missing required benchmark entry fails explicitly
  const e2eMissingBench = makeValidE2e();
  e2eMissingBench.e2e_benchmarks = e2eMissingBench.e2e_benchmarks.filter((b) => b.id !== 8);
  const resMissing = runGate({
    e2e: e2eMissingBench,
    extraArgs: ["--require-rss", "--embedded-rss-kb", "100000", "--e2e-rss-kb", "100000"],
  });
  assert.equal(resMissing.status, 1, "expected exit 1 when a required benchmark is missing");
  assert.match(resMissing.stdout, /E8 Auth JWT \+ RLS \(8 clients\).*MISSING.*FAIL/);
});
