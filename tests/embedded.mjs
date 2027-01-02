// SPDX-License-Identifier: Apache-2.0
import { execFileSync } from "node:child_process";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { createRequire } from "node:module";
import { resolve } from "node:path";

const bindings = createRequire(import.meta.url)("../build/lib/zdb_napi.node");
// Exercise the public framing without requiring a TypeScript compiler or
// any generated SDK files in the native binding build.
function u32(value) {
  const bytes = Buffer.alloc(4);
  bytes.writeUInt32LE(value);
  return bytes;
}
function string(bytes) {
  const data = Buffer.from(bytes);
  return Buffer.concat([u32(data.length), data]);
}
function tx(id, partition, count, bytes, owner) {
  const header = Buffer.from([0x44, 0x5a, 1, 7, 0, 0, 0, 0]);
  const value = Buffer.concat([Buffer.from([10]), u32(2), string("data"), Buffer.from([7]),
    string(Buffer.alloc(bytes, 0x55)), string("owner"), Buffer.from([6]), string(owner)]);
  const payload = [string("test"), string(String(id)), Buffer.alloc(8), string(partition), u32(0), u32(0), u32(count)];
  for (let i = 0; i < count; i++) {
    payload.push(Buffer.from([0]), string("/" + partition + "/" + id + "_" + i), Buffer.from([0]), value, Buffer.alloc(16));
  }
  const body = Buffer.concat(payload);
  return Buffer.concat([header, u32(id), u32(body.length), body]);
}

function checkFrameAndIndexLimits(dir) {
  const h = bindings.open(dir, '{"allow_anonymous":true}');
  try {
    const valid = tx(17, "items", 1, 4, "reader");
    for (const malformed of [
      valid.subarray(0, valid.length - 1), Buffer.concat([valid, Buffer.of(0)]), Buffer.concat([valid, valid]),
    ]) {
      const reply = bindings.mutate(h, malformed);
      assert.equal(reply[3], 255);
      assert.equal(reply.readUInt32LE(8), 17);
      assert.equal(reply.readUInt16LE(16), 20);
    }
    assert.equal(bindings.pullChanges(h, "items", 0).readUInt32LE(48), 0);
    assert.equal(bindings.mutate(h, valid)[3], 8);
    assert.equal(bindings.pullChanges(h, "items", 0).readUInt32LE(48), 1);

    const vector = {
      id: 83, name: "neighbors", collection_pattern: "/vectors", kind: "vector",
      state: "ready", fields: [{ name: "embedding" }], dimensions: 3,
    };
    for (const extra of [{ m: 3 }, { m: 65 }, { ef_construction: 15 }, { ef_construction: 513 }]) {
      assert.throws(() => bindings.registerIndex(h, JSON.stringify({ ...vector, ...extra })), {
        code: "INVALID_ARGUMENT",
      });
    }
    for (const bounds of [
      { m: 4, ef_construction: 16 },
      { id: 84, name: "neighbors_wide", m: 64, ef_construction: 512 },
    ]) {
      assert.equal(bindings.registerIndex(h, JSON.stringify({ ...vector, ...bounds })), 0);
    }
  } finally {
    bindings.close(h);
  }
}

function checkPaging(dir) {
  const h = bindings.open(dir, '{"allow_anonymous":true}');
  const auth = '{"uid":"reader","authenticated":true}';
  try {
    const commit = (id, ...args) => {
      const reply = bindings.mutate(h, tx(id, ...args));
      assert.equal(reply[3], 8, "transaction reply " + reply.subarray(0, 128).toString("hex"));
    };
    commit(1, "notes", 21, 204800, "reader");
    const first = bindings.pullChanges(h, "notes", 0);
    assert.equal(first[3], 15);
    const epoch = first.readBigUInt64LE(16);
    assert.deepEqual(bindings.pullChanges(h, "notes", (1n << 64n) - 1n, null, 7, epoch), first);
    const stale = bindings.pullChanges(h, "notes", 0n, null, undefined, epoch + 1n);
    assert.equal(stale.readUInt16LE(16), 15);
    assert.equal(first.readUInt32LE(48), 20);
    assert.equal(first.at(-5), 1);
    assert.equal(first.readUInt32LE(first.length - 4), 19);
    const tail = bindings.pullChanges(h, "notes", first.readBigUInt64LE(24), undefined, 19);
    assert.equal(tail.readUInt32LE(48), 1);
    assert.equal(tail.at(-5), 0);
    const versioned = bindings.pullChanges(h, "notes", first.readBigUInt64LE(24), undefined, 19, epoch, 1);
    assert.deepEqual(versioned.subarray(16, -9), tail.subarray(16));
    assert.equal(versioned.at(-9), 2);
    assert.equal(versioned.readBigUInt64LE(versioned.length - 8), 1n);
    assert.throws(() => bindings.pullChanges(h, "notes", 0, null, null, epoch, 2));
    assert.equal(tail.readUInt32LE(tail.length - 4), 0xffffffff);
    assert.equal(bindings.registerPolicy(h, "/hidden/$id",
      JSON.stringify({can_list: "record.owner == auth.uid"})), 0);
    const empty = bindings.pullChanges(h, "hidden", 0, auth, undefined);
    assert.equal(empty.length, 58);
    assert.equal(empty.at(-1), 1);
    assert.equal(empty.readBigUInt64LE(24), 0n);
    assert.equal(empty.readUInt32LE(empty.length - 5), 0xffffffff);
    assert.deepEqual(bindings.pullChanges(h, "hidden", (1n << 64n) - 1n, auth, 7, epoch), empty);
    for (let i = 2; i <= 5; i++) commit(i, "hidden", 17, 245760, "other");
    commit(6, "hidden", 1, 65536, "reader");
    const masked = bindings.pullChanges(h, "hidden", 0n, auth, null);
    assert.deepEqual(masked, empty);
    assert.deepEqual(bindings.pullChanges(h, "hidden", 0n, auth, null, epoch, 1), masked);
    const next = bindings.pullChanges(h, "hidden", 4n, auth);
    assert.equal(next.readUInt32LE(48), 1);
    assert.equal(next.readBigUInt64LE(24), 5n);
  } finally {
    bindings.close(h);
  }
  for (const client of process.argv.slice(2)) execFileSync(client, ["--paging", dir], { stdio: "inherit" });
}

const temp = mkdtempSync(resolve("build/embedded-"));
try {
  checkFrameAndIndexLimits(resolve(temp, "limits"));
  checkPaging(resolve(temp, "paging"));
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
    const validated = bindings.validateAuth(secured, auth);
    assert.equal(validated[3], 2);
    assert.equal(validated[16], 1);
    assert.equal(bindings.validateAuth(secured, '{"uid":"reader","authenticated":false}').readUInt16LE(16), 13);
    const denied = bindings.pullChanges(secured, "tenant", 0);
    for (const authenticated of [1, "false", null, {}, []]) {
      const malformed = JSON.stringify({ uid: "reader", authenticated });
      assert.deepEqual(bindings.pullChanges(secured, "tenant", 0, malformed), denied);
    }
    const allowed = bindings.pullChanges(secured, "tenant", 0n, auth);
    assert.ok(Buffer.isBuffer(allowed) && allowed.length > 16);
    assert.notDeepEqual(allowed, denied);
  } finally {
    bindings.close(secured);
  }
  const first = bindings.open(dir);
  try {
    const invalidArgument = { code: "ZDB_INVALID_ARGUMENT" };
    for (const bad of [0, -1, 3.5, NaN, Infinity, 2 ** 32, 1n << 32n, "1", null, undefined]) {
      assert.throws(() => bindings.dropIndexPage(first, bad), invalidArgument);
    }
    assert.equal(bindings.dropIndexPage(first, 42), false);
    for (const invalid of ["", "p".repeat(257), "é".repeat(129)]) {
      assert.throws(() => bindings.pullChanges(first, invalid, 0), invalidArgument);
    }
    assert.ok(Buffer.isBuffer(bindings.pullChanges(first, "é".repeat(128), 0)));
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
      assert.throws(() => bindings.pullChanges(first, "tenant", 0, null, null, bad), invalidArgument);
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
  assert.throws(() => bindings.dropIndexPage(first, 17), { code: "ZDB_CLOSED" });
  const indexedDir = dir + "-indexed";
  const spec = JSON.stringify({
    id: 17, name: "by_owner", collection_pattern: "/items", kind: "scalar",
    state: "ready", fields: [{ name: "owner" }],
  });
  const start = bindings.open(indexedDir, '{"allow_anonymous":true}');
  try {
    const def = JSON.parse(spec);
    for (const bad of [
      spec.replace('"id":17', '"id":17,"id":17'),
      spec.replace('"name":"owner"', '"name":"owner","name":"other"'),
      ...[{ tyop: "desc" }, { collection_group: null }, { kind: null }, { state: null },
          { dimensions: 3 }, { geo_curve: "hilbert64" }, { fields: [{ name: "owner", dir: "desc" }] },
          { fields: Array.from({ length: 17 }, (_, i) => ({ name: "field" + i })) },
      ].map(extra => JSON.stringify({ ...def, ...extra })),
    ]) assert.throws(() => bindings.registerIndex(start, bad), { code: "INVALID_ARGUMENT" });
    for (const bad of [
      '{"can_get":"true","can_get":"false"}', '{"can_get":"true","can_lst":"false"}',
      '{"memberships":[{"org_id":"a","uid":"bob","role":"r","rol":"r"}]}',
      '{"memberships":[{"org_id":"a","uid":"bob","uid":"joe","role":"r"}]}',
    ]) assert.throws(() => bindings.registerPolicy(start, "/items/$id", bad), { code: "INVALID_ARGUMENT" });
    assert.equal(bindings.registerIndex(start, spec), 0);
    for (let i = 1; i <= 6; i++) {
      assert.equal(bindings.mutate(start, tx(i, "items", 100, 4, "reader"))[3], 8);
    }
    assert.equal(bindings.dropIndexPage(start, 17), true);
  } finally {
    bindings.close(start);
  }
  const finish = bindings.open(indexedDir, '{"allow_anonymous":true}');
  try {
    assert.equal(bindings.dropIndexPage(finish, 17), false);
    assert.equal(bindings.dropIndexPage(finish, 17), false);
    assert.throws(() => bindings.registerIndex(finish, spec), { code: "INVALID_ARGUMENT" });
  } finally {
    bindings.close(finish);
  }
  mkdirSync(dir + ".restore_prev.interrupted");
  assert.throws(() => bindings.open(dir), { code: "ZDB_INTERRUPTED_RESTORE" });
  console.log("Embedded Node directory ownership and restore checks passed");
} finally {
  rmSync(temp, { recursive: true, force: true });
}
