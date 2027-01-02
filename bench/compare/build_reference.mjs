#!/usr/bin/env node
// Archive into a private directory. Never build in the reference checkout.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { sha256 } from "./source_id.mjs";

const root = fileURLToPath(new URL("../..", import.meta.url));
export const referenceDir = join(root, "build/reference");
export const referenceCommit = "8d57d98003d3258ef5b1e3b6be8667a2cbb7325b";
const tree = "63f65b1681c57c309f599158c1b2d77065138b10";
const original = "4032d1b2d1fb44b6684ca0bb000581ef901a51ee61013b4a7830548f6cc0bc78";
const delivery = "236f4ec6305039f35036e34c32879f31e0c9709ecb750c527c2b3925c1379642";
const patch = fileURLToPath(new URL("zig_delivery.patch", import.meta.url));
const normalBuild = ["build", "bench-build", "server", "-Doptimize=ReleaseFast"];
const deliveryBuild = ["build", "bench-build", "-Doptimize=ReleaseFast"];
const files = ["zdb-server", "zdb-bench", "zdb-delivery"];
const checksum = file => sha256(readFileSync(file));
const manifest = join(referenceDir, "measured-build.json");

export function verifyReference(r) {
  assert.equal(r.commit, referenceCommit);
  assert.equal(r.tree, tree);
  assert.match(r.archive_sha256, /^[a-f0-9]{64}$/);
  assert.equal(r.compiler, "0.17.1");
  assert.equal(r.original_sha256, original);
  assert.equal(r.delivery_sha256, delivery);
  assert.equal(r.patch_sha256, checksum(patch));
  assert.deepEqual(r.commands, [normalBuild, deliveryBuild]);
  assert(Date.parse(r.started) <= Date.parse(r.completed));
  for (const name of files) assert.match(r.binaries[name], /^[0-9a-f]{64}$/);
  assert.notEqual(r.binaries["zdb-bench"], r.binaries["zdb-delivery"]);
}

export function localReference() {
  const r = JSON.parse(readFileSync(manifest, "utf8"));
  verifyReference(r);
  assert.equal(r.os, process.platform);
  assert.equal(r.arch, process.arch);
  for (const name of files) assert.equal(checksum(join(referenceDir, name)), r.binaries[name], name);
  return r;
}

function build() {
  assert.equal(process.argv.length, 2, "usage: node bench/compare/build_reference.mjs");
  const repo = resolve(process.env.ZIG_REFERENCE_REPO ?? root);
  mkdirSync(referenceDir, { recursive: true });
  const dir = mkdtempSync(join(root, "build/reference-src-"));
  const env = { ...process.env, ZIG_GLOBAL_CACHE_DIR: join(root, "build/zig-global-cache"),
    ZIG_LOCAL_CACHE_DIR: join(dir, ".zig-cache"), TMPDIR: dir };
  const exec = (tool, args, opts = {}) => execFileSync(tool, args, {
    cwd: dir, encoding: "utf8", stdio: ["ignore", "pipe", "inherit"], env, ...opts,
  }).trim();
  const git = args => exec("git", ["--no-optional-locks", "-C", repo, ...args]);
  try {
    const started = new Date().toISOString();
    const compiler = exec("zig", ["version"]);
    assert.equal(compiler, "0.17.1", "The comparison uses Zig 0.17.1");
    assert.equal(git(["rev-parse", referenceCommit + "^{tree}"]), tree);
    const archive = join(dir, "reference.tar");
    git(["-C", git(["rev-parse", "--show-toplevel"]), "archive", "--format=tar", "-o", archive, referenceCommit]);
    const archive_sha256 = checksum(archive);
    exec("tar", ["-xf", archive]);
    rmSync(archive);
    const harness = join(dir, "bench/workloads.zig");
    const original_sha256 = checksum(harness);
    assert.equal(original_sha256, original);
    const output = name => join(dir, "zig-out/bin", name);
    exec("zig", normalBuild);
    // Keep the exact original executables. Only the second benchmark
    // driver changes. Its patch is confined to workloads 7 and 8.
    renameSync(output("zdb-bench"), join(dir, "zdb-bench"));
    renameSync(output("zdb-server"), join(dir, "zdb-server"));
    const diff = readFileSync(patch, "utf8");
    assert.deepEqual(diff.match(/^(?:---|\+\+\+) .*$/gm),
      ["--- a/bench/workloads.zig", "+++ b/bench/workloads.zig"]);
    exec("patch", ["-p1", "-F0", "-i", patch]);
    const delivery_sha256 = checksum(harness);
    assert.equal(delivery_sha256, delivery);
    exec("zig", deliveryBuild);
    renameSync(output("zdb-bench"), join(dir, "zdb-delivery"));
    const result = { commit: referenceCommit, tree, compiler, commands: [normalBuild, deliveryBuild],
      original_sha256, delivery_sha256, patch_sha256: sha256(diff), archive_sha256,
      started, completed: new Date().toISOString(), os: process.platform, arch: process.arch,
      binaries: Object.fromEntries(files.map(name => [name, checksum(join(dir, name))])) };
    verifyReference(result);
    writeFileSync(join(dir, "measured-build.json"), JSON.stringify(result, null, 2) + "\n");
    for (const name of [...files, "measured-build.json"]) renameSync(join(dir, name), join(referenceDir, name));
    assert.deepEqual(localReference(), result);
    console.log("Built and verified reference", referenceCommit, "and the authenticated delivery driver");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

if (import.meta.main) build();
