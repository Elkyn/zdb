#!/usr/bin/env node
// Capture a complete, replayable validation record. Offline verification
// parses stored output and never executes commands from a supplied file.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { binaryInfo, sha256, sourceId, verifyBuild, verifySource } from "./source_id.mjs";
import { checkWorkloadLog } from "./check_workloads.mjs";

const root = fileURLToPath(new URL("../..", import.meta.url)).replace(/\/$/, "");
const server = "build/bin/hemefox";
const bench = "build/bin/hemefox-bench";
const sdk = "sdks/typescript";
const sdkEnv = { HEMEFOX_SERVER_BIN: "$ROOT/" + server };
const commands = (tests, legacy = false) => [
  ["blood", ".", { BLOOD_NO_VERDICT_CACHE: "1" }, "blood", "test", "--release", "--timeout", "600", "--slowest", "10"],
  ["bindings", ".", {}, "bash", "scripts/build.sh", "bindings"],
  ["ts-version", sdk, {}, "node_modules/.bin/tsc", "--version"],
  ["ts-check", sdk, {}, "node_modules/.bin/tsc", "--noEmit"],
  ["ts-test", sdk, sdkEnv, "node", "--test", "--test-reporter=tap", "--test-timeout=60000", ...tests],
  ["inline", ".", {}, bench, "--smoke", "--all", "--json", "--server-bin=" + server],
  ["separate", ".", {}, bench, "--smoke", "--all", "--json", "--server-bin=" + server, "--durable-watermark"],
  ...legacy ? [] : [7, 8].flatMap(id => ["inline", "separate"].map((mode, index) =>
    ["delivery-" + id + "-" + mode, ".", {}, bench, "--smoke", "--authorized-delivery", "--json",
      "--workload=" + id, ...(index ? ["--durable-watermark"] : [])])),
  ...Array.from({ length: 5 }, (_, n) => ["resync-" + (n + 1), ".", sdkEnv,
    "node", "bench/compare/run_gateway_load.mjs", "--check-resync"]),
];

function bindingFiles(os) {
  assert(["darwin", "linux"].includes(os));
  return ["build/include/zdb.h", "build/lib/libzdb.a", "build/lib/libzdb." + (os === "darwin" ? "dylib" : "so"),
    "build/lib/libzdb_napi.a", "build/lib/zdb_napi.node", "build/bin/zdb_wasm.wasm"];
}

function bindingHashes() {
  return Object.fromEntries(bindingFiles(process.platform).map(name => [name, sha256(readFileSync(name))]));
}

function verify(report, legacy = false) {
  if (!legacy) assert.equal(report.format, 2, "Missing delivery verification");
  const { source, build, started, finished, steps, tests } = report;
  assert(tests.length && tests.every(name => /^test\/[^/]+\.test\.ts$/.test(name)));
  assert.deepEqual(tests, [...new Set(tests)].sort());
  for (const tool of ["hemefox", "hemefox-bench"]) {
    verifyBuild({ source, build, started, binary_sha256: build.binaries[tool] }, tool);
  }
  assert.deepEqual(steps.map(s => [s.name, s.cwd, s.env, ...s.command]), commands(tests, legacy));
  let previous = Date.parse(started);
  for (const step of steps) {
    assert(previous <= Date.parse(step.started) && Date.parse(step.started) <= Date.parse(step.finished));
    previous = Date.parse(step.finished);
    assert.equal(step.status, 0);
    assert.equal(step.signal, null);
    assert.equal(sha256(step.stdout), step.stdout_sha256);
    assert.equal(sha256(step.stderr), step.stderr_sha256);
  }
  assert(previous <= Date.parse(finished));
  const get = name => steps.find(s => s.name === name);
  const both = name => get(name).stdout + "\n" + get(name).stderr;
  const release = both("blood").match(/\bpicked=(\d+) executed=(\d+) passed=(\d+) failed=0 skipped=0 refused=0\b/);
  assert(release && +release[1] > 0 && release[1] === release[2] && release[1] === release[3]);
  const checks = both("bindings");
  const names = bindingFiles(build.platform);
  assert.deepEqual(Object.keys(report.bindings), names);
  for (const name of names) assert.match(report.bindings[name], /^[0-9a-f]{64}$/);
  for (const kind of ["static", "dynamic"]) {
    assert(checks.includes("Embedded " + kind + " C directory ownership and reopen checks passed"));
  }
  assert(checks.includes("Embedded Node directory ownership and restore checks passed"));
  const providers = [...checks.matchAll(/Embedded CRC32C self-test passed \(provider=([012])\)/g)].map(r => +r[1]);
  assert.equal(providers.length, 2);
  const selected = checks.match(/CRC provider (arm_crc|sse42|main)\b/)?.[1];
  assert(selected);
  assert.deepEqual(providers, Array(2).fill({ arm_crc: 1, sse42: 2, main: 0 }[selected]));
  assert.match(both("ts-version"), /Version \d+\.\d+/);
  const ts = both("ts-test");
  const total = ts.match(/^# tests (\d+)$/m);
  assert(total && +total[1] >= tests.length);
  assert.equal(ts.match(/^# pass (\d+)$/m)?.[1], total[1]);
  for (const metric of ["fail", "cancelled", "skipped", "todo"]) {
    assert.equal(ts.match(new RegExp("^# " + metric + " (\\d+)$", "m"))?.[1], "0");
  }
  assert([...ts.matchAll(/^ok \d+ - /gm)].length >= +total[1]);
  for (const [index, name] of ["inline", "separate"].entries()) {
    checkWorkloadLog(get(name).stdout, name, index, true, true, { legacy, authorized: false });
    if (!legacy) for (const workload of [7, 8]) {
      const file = "delivery-" + workload + "-" + name;
      checkWorkloadLog(get(file).stdout, file, index, true, false, { workload, authorized: true });
    }
  }
  for (let i = 1; i <= 5; i++) {
    const obs = JSON.parse(get("resync-" + i).stdout);
    assert.equal(obs.resync, 3);
    assert.equal(obs.terminal_events, 1);
    assert.equal(obs.replacement_value, "after");
    assert.deepEqual(obs.stale_policy_resync, ["gateway", "direct"]);
    assert.equal(obs.security_version_delta, 1);
    assert.equal(obs.invalid_boundary_status, 400);
  }
  console.log("Verified", source.commit, "Blood", release[1], "TypeScript", total[1],
    "workloads 18+8 in both modes, resync 5/5", legacy ? "" : "delivery 4/4");
}

function capture() {
  process.chdir(root);
  const source = sourceId();
  const started = new Date().toISOString();
  const { build } = binaryInfo(server, "hemefox", source);
  const verifyFiles = () => {
    assert.deepEqual(sourceId(), source);
    for (const file of [server, bench]) {
      const name = file.split("/").at(-1);
      const binary = binaryInfo(file, name, source);
      verifyBuild({ source, started, ...binary }, name);
      assert.deepEqual(binary.build, build);
    }
  };
  verifyFiles();
  const tests = readdirSync(join(sdk, "test")).filter(n => n.endsWith(".test.ts")).sort().map(n => "test/" + n);
  const output = join(root, "build/evidence");
  mkdirSync(output, { recursive: true });
  const scratch = mkdtempSync(join(output, "checks-"));
  const report = { format: 2, source, build, started, node: process.version, tests, steps: [] };
  const clean = text => text.replaceAll(scratch, "$TMPDIR").replaceAll(root, "$ROOT");
  try {
    for (const [name, cwd, env, ...command] of commands(tests)) {
      const overrides = Object.fromEntries(Object.entries(env).map(([k, v]) => [k, v.replace("$ROOT", root)]));
      const step = { name, cwd, env, command, started: new Date().toISOString() };
      console.error(name, command[0], command[1]);
      const result = spawnSync(command[0], command.slice(1), {
        encoding: "utf8", cwd: resolve(cwd), timeout: 3600000, maxBuffer: 64 * 1024 * 1024,
        env: { ...process.env, ...overrides, NO_COLOR: "1", TMPDIR: scratch },
      });
      if (result.error) throw result.error;
      const { status, signal } = result;
      const stdout = clean(result.stdout);
      const stderr = clean(result.stderr);
      report.steps.push({ ...step, finished: new Date().toISOString(), status, signal, stdout, stderr,
        stdout_sha256: sha256(stdout), stderr_sha256: sha256(stderr) });
      if (status !== 0 || signal) {
        writeFileSync(join(output, "failed.json"), JSON.stringify(report, null, 2) + "\n");
        throw Error([name, status, signal, stdout.slice(-4000), stderr.slice(-4000)].join("\n"));
      }
      if (name === "bindings") report.bindings = bindingHashes();
    }
    verifyFiles();
    assert.deepEqual(bindingHashes(), report.bindings);
    report.finished = new Date().toISOString();
    writeFileSync(join(output, "verification.json"), JSON.stringify(report, null, 2) + "\n");
    verify(report);
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
}

const args = process.argv.slice(2);
const historical = args.at(-1) === "--historical";
if (historical) {
  args.pop();
  assert(args[0] === "--verify", "Use --historical with a recorded build and --verify");
}
if (args.length === 0) capture();
else {
  assert(args.length === 2 && args[0] === "--verify", "usage: verify_release.mjs [--verify verification.json [--historical]]");
  const report = JSON.parse(readFileSync(args[1], "utf8"));
  verifySource(report, { historical });
  verify(report, historical && report.format == null);
}
