// SPDX-License-Identifier: Apache-2.0
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { createRequire } from "node:module";
import { resolve } from "node:path";

const bindings = createRequire(import.meta.url)("../build/lib/zdb_napi.node");
const temp = mkdtempSync(resolve("build/embedded-"));
try {
  const dir = resolve(temp, "data");
  for (const invalid of [
    false, {}, [], 7, "", "null", '{"allow_anonymous":"false"}',
    '{"sync_wal":0}', '{"jwt_hs256_secret":false}', '{"jwt_hs256_secret":"  "}',
    '{"jwt_issuer":"issuer"}', '{"jwt_audience":null}', '{"max_payload_bytes":true}',
    '{"allowAnonymous":false}', '{"sync_wal":false,"sync_wal":true}',
  ]) {
    assert.throws(() => bindings.open(dir, invalid), { code: "ZDB_INVALID_ARGUMENT" });
  }
  for (const config of [null, undefined, "{}", JSON.stringify({
    allow_anonymous: false, sync_wal: true, jwt_hs256_secret: "a".repeat(32),
    jwt_issuer: "issuer", jwt_audience: "audience", max_payload_bytes: 4096,
  })]) {
    bindings.close(bindings.open(dir, config));
  }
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
