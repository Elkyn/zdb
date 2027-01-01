// Identify the checkout separately from the SHA-256 of the executable.
// A custom HEMEFOX_*_BIN may come from another build directory.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { join } from "node:path";

const root = fileURLToPath(new URL("../..", import.meta.url));
export const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');

export function inputDigest(root) {
  const files = ["workspace.blood", "package.lock", "scripts/build.sh", "scripts/setup_blood.sh",
    ".github/workflows/ci.yml", "ffi/include/zdb.h", "tests/embedded.c", "tests/embedded.mjs",
    "examples/kanban-realtime/server.mjs", "sdks/typescript/package.json", "sdks/typescript/tsconfig.json", "sdks/typescript/tsconfig.build.json"];
  for (const pkg of ["core", "core_posix", "cmd", "server", "bench", "ffi", "sim", "tests"]) {
    for (const name of readdirSync(join(root, pkg), { recursive: true })) {
      if (name.endsWith(".blood") || (pkg === "bench" && name.startsWith("compare/") &&
          name.endsWith(".mjs") && !name.includes("/node_modules/"))) files.push(join(pkg, name));
    }
  }
  for (const directory of ["sdks/typescript/src", "sdks/typescript/test", "cli"]) {
    for (const name of readdirSync(join(root, directory), { recursive: true })) {
      if (name.split("/").includes("node_modules")) continue;
      if (/\.(ts|mjs|json)$/.test(name)) files.push(join(directory, name));
    }
  }
  const hash = createHash("sha256");
  for (const path of files.sort()) {
    const body = readFileSync(join(root, path));
    hash.update(path).update("\0").update(String(body.length)).update("\0").update(body);
  }
  return hash.digest("hex");
}

export function sourceId() {
  const inputs_sha256 = inputDigest(root);
  const git = args => execFileSync("git", ["--no-optional-locks", ...args], {
    cwd: root, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"],
  }).trim();
  try {
    return { commit: git(["rev-parse", "HEAD"]), dirty: git(["status", "--porcelain"]).length > 0, inputs_sha256 };
  } catch {
    return { commit: null, dirty: null, inputs_sha256 };
  }
}

// Check both the executable and the checkout. A custom binary may have
// been built elsewhere, in which case the diagnostic run has no build record.
export function binaryInfo(path, name, source) {
  const binary_sha256 = sha256(readFileSync(path));
  const manifest = join(root, "build/bin/measured-build.json");
  if (existsSync(manifest)) {
    const build = JSON.parse(readFileSync(manifest, "utf8"));
    if (!source.dirty && build.source.commit === source.commit &&
        build.source.inputs_sha256 === source.inputs_sha256 && build.binaries[name] === binary_sha256) {
      return { binary_sha256, build };
    }
  }
  return { binary_sha256, build: null };
}

export function verifyBuild(report, name) {
  const { source, build, binary_sha256 } = report;
  assert(build, "No recorded build. Run node bench/compare/build_release.mjs from a clean commit.");
  assert.equal(source.dirty, false);
  assert.match(source.commit, /^[a-f0-9]{40}$/);
  assert.match(source.inputs_sha256, /^[a-f0-9]{64}$/);
  assert.deepEqual(build.source, source);
  assert.match(build.tree, /^[a-f0-9]{40}$/);
  assert.match(build.archive_sha256, /^[a-f0-9]{64}$/);
  assert.match(build.compiler, /^blood 0\.0\.28\b/);
  assert.equal(build.command, "bash scripts/build.sh tools");
  assert.ok(Date.parse(build.started) <= Date.parse(build.completed));
  assert.ok(Date.parse(build.completed) <= Date.parse(report.started ?? report.storage.observed_at));
  assert.equal(build.format, 2, "Rebuild to capture checksum verification output");
  for (const tool of ["hemefox", "hemefox-bench"]) {
    assert.match(build.binaries[tool], /^[a-f0-9]{64}$/);
    const check = build.checks[tool];
    assert.deepEqual(check.args, ["--verify-crc"]);
    assert.equal(check.sha256, build.binaries[tool]);
    assert.equal(check.status, 0);
    assert.match(check.stderr, /CRC-32C, WAL and SST format verification passed/);
  }
  assert.equal(build.binaries[name], binary_sha256);
}
