// Identify the checkout separately from the SHA-256 of the executable.
// A custom HEMEFOX_*_BIN may come from another build directory.
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { readFileSync, readdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { join } from "node:path";

const root = fileURLToPath(new URL("../..", import.meta.url));
export function sourceId() {
  const files = ["workspace.blood", "package.lock", "scripts/build.sh"];
  for (const pkg of ["core", "core_posix", "cmd", "server", "bench"]) {
    for (const name of readdirSync(join(root, pkg), { recursive: true })) {
      if (name.endsWith(".blood") || (pkg === "bench" && name.startsWith("compare/") &&
          name.endsWith(".mjs") && !name.includes("/node_modules/"))) files.push(join(pkg, name));
    }
  }
  for (const name of readdirSync(join(root, "sdks/typescript/src"), { recursive: true })) {
    if (name.endsWith(".ts")) files.push(join("sdks/typescript/src", name));
  }
  const hash = createHash("sha256");
  for (const path of files.sort()) {
    const body = readFileSync(join(root, path));
    hash.update(path).update("\0").update(String(body.length)).update("\0").update(body);
  }
  const inputs_sha256 = hash.digest("hex");
  const git = args => execFileSync("git", ["--no-optional-locks", ...args], {
    cwd: root, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"],
  }).trim();
  try {
    return { commit: git(["rev-parse", "HEAD"]), dirty: git(["status", "--porcelain"]).length > 0, inputs_sha256 };
  } catch {
    return { commit: null, dirty: null, inputs_sha256 };
  }
}
