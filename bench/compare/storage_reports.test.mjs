import assert from "node:assert/strict";
import test from "node:test";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { deployments, reportNote, verifyTable } from "./verify_deployments.mjs";
import { barrierTotals } from "./file_barriers.mjs";
import { barrierSummary } from "./verify_storage_set.mjs";

function sample(policy, primary, fallback = 0, failed = 0) {
  return { file_sync: policy + " (fsync fallback)", file_barriers: { primary, fallback, failed } };
}

test("the guide counts successful fallbacks and names the selected file barrier", () => {
  const mixed = [sample("fdatasync", 800, 3), sample("fdatasync", 202, 1)];
  assert.equal(barrierSummary(mixed),
    "Of 1,006 file barriers, 1,002 used `fdatasync`, 4 fell back to `fsync` and 0 failed.");
  assert.equal(barrierSummary([sample("F_FULLFSYNC", 21)]),
    "Of 21 file barriers, 21 used `F_FULLFSYNC`, 0 fell back to `fsync` and 0 failed.");
});

test("invalid, mixed or failed WAL observations cannot generate a table", () => {
  for (const rows of [
    [], [sample("unknown", 1)], [sample("fdatasync", 0)],
    [sample("fdatasync", 1), sample("F_FULLFSYNC", 1)],
    [sample("fdatasync", 1, 0, 1)], [sample("fdatasync", 1, -1)],
    [sample("F_FULLFSYNC", Number.MAX_SAFE_INTEGER, 2)],
  ]) assert.throws(() => barrierSummary(rows));
});

test("every published runner rejects a report naming a different Git tree", t => {
  const build = fileURLToPath(new URL("../../build", import.meta.url));
  mkdirSync(build, { recursive: true });
  const dir = mkdtempSync(join(build, "report-check-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const runners = {
    "index-catchup": "run_index_catchup", "raft-apply": "run_raft_apply", "idle-reconnect": "run_idle_reconnect",
    "gateway-48": "check_gateway_load", "index-partitions": "run_index_partitions", verification: "verify_release",
    "storage-maintenance": "run_storage_maintenance", "range-coverage": "run_range_coverage", "wal-rollover": "run_wal_rollover",
  };
  for (const [stem, driver] of Object.entries(runners)) {
    const report = JSON.parse(readFileSync(new URL(`../results/${stem}.json`, import.meta.url)));
    report.build.tree = "0".repeat(40);
    const copy = join(dir, stem + ".json");
    writeFileSync(copy, JSON.stringify(report));
    const runner = fileURLToPath(new URL(`${driver}.mjs`, import.meta.url));
    const flag = driver === "check_gateway_load" ? [] : ["--verify"];
    const result = spawnSync(process.execPath, [runner, ...flag, copy, "--historical"], { encoding: "utf8" });
    assert.equal(result.status, 1);
    assert.match(result.stderr, /recorded source tree/);
  }
});

test("deployment tables reject mixed binaries, missing counters and changed values", () => {
  const read = stem => JSON.parse(readFileSync(new URL("../results/" + stem + ".json", import.meta.url)));
  const index = read("index-partitions");
  const gateways = ["gateway-48", "gateway-96", "gateway-raft-prebuilt", "gateway-raft-maintenance"].map(read);
  const tables = deployments(index, gateways);
  for (const [name, rendered] of Object.entries(tables)) {
    const changed = rendered.replace(/(\| (?:Active only|\[Standalone\]\(\.\.\/bench\/results\/gateway-48\.json\)) \| )\d+/, (_, prefix) => prefix + "9999");
    assert.notEqual(rendered, changed);
    assert.throws(() => verifyTable(name, rendered, changed), /table or source mismatch/);
    const wrongSource = rendered.replace(/Measured at `[a-f0-9]{12}`/, "Measured at `000000000000`");
    assert.throws(() => verifyTable(name, rendered, wrongSource), /table or source mismatch/);
  }
  const original = gateways[0].binary_sha256;
  gateways[0].binary_sha256 = "0".repeat(64);
  assert.throws(() => deployments(index, gateways));
  gateways[0].binary_sha256 = original;
  gateways[0].format = 2;
  delete gateways[0].file_barriers;
  assert.throws(() => deployments(index, gateways));
});

test("deployment notes distinguish configuration, file fallback and WAL accounting", () => {
  const report = { source: { commit: "a".repeat(40) }, platform: ["darwin", "arm64", "25"],
    cpu: "M5", node: "26", storage: {}, durability: "F_FULLFSYNC" };
  assert.match(reportNote(report), /did not record barrier counts/);
  const before = { wal_separate_watermark: 0, file_fullfsync_total: 9, file_fdatasync_total: 0,
    file_fsync_fallback_total: 2, file_barrier_failures_total: 0, wal_segment_syncs_total: 7,
    wal_watermark_syncs_total: 0 };
  const after = { ...before, file_fullfsync_total: 20, file_fsync_fallback_total: 5, wal_segment_syncs_total: 19 };
  const text = reportNote(report, [{ before, after }], 12);
  assert.match(text, /11 `F_FULLFSYNC` calls, 0 `fdatasync` calls, 3 `fsync` fallbacks/);
  assert.match(text, /12 segment syncs and 0 separate watermark syncs/);
  for (const bad of [{ file_fullfsync_total: 8 }, { file_barrier_failures_total: 1 },
    { file_fsync_fallback_total: undefined }, { wal_separate_watermark: 1 }, { wal_segment_syncs_total: 10 },
    { file_fdatasync_total: 1 }, { wal_watermark_syncs_total: 1 }]) {
    assert.throws(() => barrierTotals([{ before, after: { ...after, ...bad } }], "darwin", 12));
  }
});

test("publication trials require a complete scan, interleaved writes and bounded lock samples", t => {
  const build = fileURLToPath(new URL("../../build", import.meta.url));
  mkdirSync(build, { recursive: true });
  const dir = mkdtempSync(join(build, "handoff-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const original = JSON.parse(readFileSync(new URL("../results/index-catchup.json", import.meta.url)));
  const runner = fileURLToPath(new URL("run_index_catchup.mjs", import.meta.url));
  const input = join(dir, "catchup.json");
  const verify = report => {
    writeFileSync(input, JSON.stringify(report));
    return spawnSync(process.execPath, [runner, "--verify", input, "--historical"], { encoding: "utf8" });
  };
  assert.equal(original.format, 2);
  const control = verify(original);
  assert.equal(control.status, 0, control.stderr);
  for (const change of [
    report => report.handoffs.pop(),
    report => report.handoffs[0].interleaved--,
    report => report.handoffs[1].scanned++,
    report => report.handoffs[1].verified_indexes--,
    report => report.handoffs[2].gate.samples--,
    report => { report.handoffs[0].gate.p95_ns = report.handoffs[0].gate.max_ns + 1; },
    report => { report.handoffs[2].defer_ns = report.handoffs[2].gate.max_ns + 1; },
    report => { report.handoffs[3].prepare_ns = report.handoffs[3].elapsed_ns; },
  ]) {
    const changed = structuredClone(original);
    change(changed);
    const result = verify(changed);
    assert.equal(result.status, 1, String(change));
    assert.match(result.stderr, /AssertionError/);
    assert.doesNotMatch(result.stderr, /recorded (?:Git inputs|source tree)/);
  }
});
