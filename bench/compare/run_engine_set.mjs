#!/usr/bin/env node
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { localReference, verifyReference } from "./build_reference.mjs";
import { fileHash } from "./comparison.mjs";
import { checkEngine, schedule, summarize, tables } from "./engine_reports.mjs";
import { quietHost, serialized } from "./pair_host.mjs";
import { binaryInfo, sourceId, verifyBuild, verifySource } from "./source_id.mjs";

const root = fileURLToPath(new URL("../..", import.meta.url));
const here = join(root, "bench/compare");
const hemefox = join(root, "build/bin/hemefox");
const zig = join(root, "build/reference/zdb-server");
const read = path => JSON.parse(readFileSync(path));
const hashes = () => ({ hemefox: fileHash(hemefox), zig: fileHash(zig) });

// Start a fresh Node process for each engine. No inherited service URLs.
// The same driver can run on a VM carrying only the built servers and clients.
export function collect(cold = true) {
  const started = new Date().toISOString();
  const drivers = read(join(here, "package.json")).dependencies;
  for (const [name, version] of Object.entries(drivers)) {
    assert.equal(read(join(here, "node_modules", name, "package.json")).version, version);
  }
  const env = { ...process.env };
  for (const name of Object.keys(env)) {
    if (/^(PG[A-Z_]|REDIS_|HEMEFOX_TOKEN|ZDB_TOKEN)/.test(name)) delete env[name];
  }
  const binaries = hashes();
  const steps = schedule(cold);
  const samples = steps.map((step, i) => {
    const { suite, engine } = step;
    const program = suite === "cold-disk" ? "run_cold_disk_compare.mjs" : "run_node_compare.mjs";
    const before = quietHost();
    const run = JSON.parse(execFileSync(process.execPath, [join(here, program), "--engines", engine, "--json-only"],
      { cwd: root, env, encoding: "utf8", stdio: ["ignore", "pipe", "inherit"], timeout: 1200000 }));
    checkEngine(run, step, binaries);
    console.error(`${i+1}/${steps.length} ${engine} ${suite} complete`);
    return { ...step, before, run };
  });
  assert.deepEqual(hashes(), binaries);
  return { format: 1, started, completed: new Date().toISOString(), drivers, binaries, samples,
    summary: summarize(samples, binaries, cold) };
}

function measure() {
  const source = sourceId();
  const release = binaryInfo(hemefox, "hemefox", source);
  verifyBuild({ source, ...release, started: new Date().toISOString() }, "hemefox");
  const reference = localReference();
  const report = collect();
  assert.deepEqual(sourceId(), source);
  const result = { source, ...release, reference, ...report };
  verify(result, false);
  return result;
}

export function verifySet(report, cold) {
  assert.equal(report.format, 1);
  for (const name of ["pg", "ioredis", "rocksdb-native"]) assert.match(report.drivers[name], /^\d+\.\d+\.\d+$/);
  for (const name of ["hemefox", "zig"]) assert.match(report.binaries[name], /^[a-f0-9]{64}$/);
  assert.deepEqual(summarize(report.samples, report.binaries, cold), report.summary);
  assert(Date.parse(report.started) <= Date.parse(report.samples[0].run.started));
  assert(Date.parse(report.samples.at(-1).run.completed) <= Date.parse(report.completed));
}

function verify(report, historical) {
  verifySource(report, { historical });
  verifyBuild(report, "hemefox");
  verifyReference(report.reference);
  const lock = JSON.parse(execFileSync("git", ["show", report.source.commit + ":bench/compare/package-lock.json"],
    { cwd: root, encoding: "utf8" }));
  assert.deepEqual(report.drivers, lock.packages[""].dependencies);
  assert.equal(report.binary_sha256, report.binaries.hemefox);
  assert.equal(report.reference.binaries["zdb-server"], report.binaries.zig);
  assert(Date.parse(report.reference.completed) <= Date.parse(report.started));
  verifySet(report, true);
  const host = report.samples[0].run.host;
  assert.equal(host.platform, report.build.platform);
  assert.equal(host.arch, report.build.arch);
  assert.equal(host.platform, report.reference.os);
  assert.equal(host.arch, report.reference.arch);
}

export function renderSection(text, title, content) {
  const marker = "### " + title + "\n\n";
  const at = text.indexOf(marker);
  assert(at > 0 && at === text.lastIndexOf(marker), title);
  const start = at + marker.length;
  const end = text.indexOf("\n## ", start);
  assert(end > at);
  return text.slice(0, start) + content + text.slice(end);
}

export function localTable(report) {
  const host = report.samples[0].run.host;
  const versions = report.summary.filter(r => r.info.version).map(r => r.info.label + " " + r.info.version);
  return [
    "Hemefox `" + report.source.commit.slice(0, 12) + "` and Zig `8d57d98` ran alongside " + versions.join(", ") +
      ". The client used Node.js " + host.node + " on " + host.cpu + " (" + host.logical_cpus + " logical CPUs, " +
      Math.round(host.memory_bytes / 2 ** 30) + " GiB RAM), " + (host.platform === "darwin" ? "Darwin" : "Linux") + " " +
      host.release + " " + host.arch + ", " + host.storage.filesystem + " " + host.storage.medium +
      ". [All samples](../bench/results/engines.json) include durations, counts, driver versions and sync settings.",
    "", tables(report.summary),
  ].join("\n");
}

function main([mode, file, option, ...rest]) {
  if (!mode) return console.log(JSON.stringify(serialized(measure), null, 2));
  assert(["--verify", "--verify-tables", "--update-tables"].includes(mode) && file &&
    (!option || option === "--historical") && !rest.length);
  const report = read(file);
  verify(report, option === "--historical");
  if (mode !== "--verify") {
    const path = join(root, "docs/BENCHMARKS.md");
    const text = readFileSync(path, "utf8");
    const result = renderSection(text, "Local results", localTable(report));
    if (mode === "--update-tables") { assert(!option); writeFileSync(path, result); }
    else assert.equal(result, text, "Local comparison table mismatch");
  }
  console.log("Verified 36 warm runs and four restart runs at", report.source.commit);
}

if (import.meta.main) main(process.argv.slice(2));
