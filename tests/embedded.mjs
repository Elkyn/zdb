// SPDX-License-Identifier: Apache-2.0
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { createRequire } from "node:module";
import { resolve } from "node:path";

const bindings = createRequire(import.meta.url)("../build/lib/zdb_napi.node");
const temp = mkdtempSync(resolve("build/embedded-"));
try {
  const dir = resolve(temp, "data");
  const first = bindings.open(dir);
  try {
    assert.throws(() => bindings.open(dir), { code: "ZDB_DIRECTORY_BUSY" });
  } finally {
    bindings.close(first);
  }
  mkdirSync(dir + ".restore_prev.interrupted");
  assert.throws(() => bindings.open(dir), { code: "ZDB_INTERRUPTED_RESTORE" });
  console.log("Embedded Node directory ownership and restore checks passed");
} finally {
  rmSync(temp, { recursive: true, force: true });
}
