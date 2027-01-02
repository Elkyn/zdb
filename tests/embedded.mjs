// SPDX-License-Identifier: Apache-2.0
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { createRequire } from "node:module";
import { resolve } from "node:path";

const bindings = createRequire(import.meta.url)("../build/lib/zdb_napi.node");
const temp = mkdtempSync(resolve("build/embedded-"));
try {
  const dir = resolve(temp, "data");
  assert.throws(() => bindings.open("tests/embedded.c"), { code: "ZDB_INVALID_ARGUMENT" });
  for (const invalid of [
    '{"jwt_hs256_secret":"short"}', '{"max_payload_bytes":16777217}',
    "{}" + " ".repeat(65535),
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
  const secured = bindings.open(dir, '{"allow_anonymous":false}');
  try {
    const auth = Buffer.from('{"uid":"reader","authenticated":true}');
    const denied = bindings.pullChanges(secured, "tenant", 0);
    const allowed = bindings.pullChanges(secured, "tenant", 0n, auth);
    assert.ok(Buffer.isBuffer(allowed) && allowed.length > 16);
    assert.notDeepEqual(allowed, denied);
  } finally {
    bindings.close(secured);
  }
  const first = bindings.open(dir);
  try {
    const invalidArgument = { code: "ZDB_INVALID_ARGUMENT" };
    for (const bad of [{ uid: "reader" }, false, 2, "é".repeat(32769), Buffer.alloc(65537)]) {
      assert.throws(() => bindings.get(first, "/orgs/a", bad), invalidArgument);
      assert.throws(() => bindings.pullChanges(first, "tenant", 0, bad), invalidArgument);
      for (const run of [bindings.mutate, bindings.query, bindings.explain]) {
        assert.throws(() => run(first, Buffer.alloc(0), bad), invalidArgument);
      }
    }
    for (const bad of [-1, 1.5, NaN, Infinity, -Infinity, 2 ** 53, -1n, 1n << 64n]) {
      assert.throws(() => bindings.pullChanges(first, "tenant", bad), invalidArgument);
      assert.throws(() => bindings.pullChanges(first, "tenant", 0, null, bad), invalidArgument);
      assert.throws(() => bindings.bucketFnv1a("name", bad), invalidArgument);
    }
    assert.throws(() => bindings.bucketFnv1a("id", 2 ** 32), invalidArgument);
    assert.equal(bindings.bucketFnv1a("foobar", 65537), Number(0x85944171f73967e8n % 65537n));
    const huge = Buffer.alloc(16777217);
    for (const run of [bindings.mutate, bindings.query, bindings.explain, bindings.registerIndex]) {
      assert.throws(() => run(first, huge), invalidArgument);
    }
    assert.throws(() => bindings.registerPolicy(first, "/orgs", " ".repeat(65537)), invalidArgument);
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
