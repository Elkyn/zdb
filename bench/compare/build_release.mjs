#!/usr/bin/env node
// Build both executables from the same archived Git object, outside the checkout's compiler cache.
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { arch, platform } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { inputDigest, sha256, sourceId } from "./source_id.mjs";

const root = fileURLToPath(new URL("../..", import.meta.url));
const output = join(root, "build/bin");
const exec = (cwd, tool, args) => execFileSync(tool, args,
  { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "inherit"] }).trim();
const source = sourceId();
assert.equal(source.dirty, false, "Record a clean commit before building measurements");
const tree = exec(root, "git", ["rev-parse", source.commit + "^{tree}"]);
const compiler = exec(root, "blood", ["--version"]);
assert.match(compiler, /^blood 0\.0\.28\b/);
mkdirSync(output, { recursive: true });
const stage = mkdtempSync(join(root, "build/measure-"));
const archive = join(stage, "input.tar");
try {
  const started = new Date().toISOString();
  exec(root, "git", ["archive", "--format=tar", "-o", archive, source.commit]);
  exec(stage, "tar", ["-xf", archive]);
  const archive_sha256 = sha256(readFileSync(archive));
  rmSync(archive);
  assert.equal(inputDigest(stage), source.inputs_sha256);
  const log = exec(stage, "bash", ["scripts/build.sh", "tools"]);
  const build = {
    format: 2, source, tree, archive_sha256, compiler, platform: platform(), arch: arch(),
    command: "bash scripts/build.sh tools", blood_cpu: process.env.BLOOD_CPU ?? null,
    started, completed: new Date().toISOString(), log: log.split("\n"), binaries: {}, checks: {},
  };
  const binaries = ["hemefox", "hemefox-bench"];
  const built = name => join(stage, "build/bin", name);
  for (const name of binaries) {
    const digest = sha256(readFileSync(built(name)));
    const check = spawnSync(built(name), ["--verify-crc"], { cwd: stage, encoding: "utf8", timeout: 60000 });
    if (check.error) throw check.error;
    assert.equal(check.status, 0, check.stderr);
    assert.match(check.stderr, /CRC-32C, WAL and SST format verification passed/);
    assert.equal(sha256(readFileSync(built(name))), digest);
    build.binaries[name] = digest;
    build.checks[name] = { args: ["--verify-crc"], sha256: digest, status: check.status,
      stdout: check.stdout.trim(), stderr: check.stderr.trim() };
    build.log.push(name + " --verify-crc", check.stderr.trim());
  }
  build.completed = new Date().toISOString();
  assert.equal(inputDigest(stage), source.inputs_sha256);
  assert.deepEqual(sourceId(), source);
  const manifest = "measured-build.json";
  writeFileSync(built(manifest), JSON.stringify(build, null, 2) + "\n");
  for (const name of [...binaries, manifest]) renameSync(built(name), join(output, name));
  console.log(log);
  console.log("Recorded", source.commit, "in build/bin/" + manifest);
} finally {
  rmSync(stage, { recursive: true, force: true });
}
