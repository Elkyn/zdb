import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";

const primary = id => Buffer.from("doc/" + id);
const prefix = (status, score) => "idx/" + status + "/" + String(score).padStart(16, "0") + "/";
const decode = bytes => JSON.parse(bytes.toString());

export async function rocksdb(_opts, dir, defer) {
  const { default: RocksDB } = await import("rocksdb-native");
  const path = join(dir, "rocks");
  const db = new RocksDB(path, { sync: true, blockCache: new RocksDB.LRUCache(32 * 1024 * 1024) });
  await db.ready();
  defer(() => db.close());
  const version = readFileSync(join(path, "LOG"), "utf8").match(/RocksDB version:\s*([\d.]+)/i)?.[1];
  // Only inserts are measured. Store each secondary entry and document
  // atomically. The index carries the primary key, not a second document.
  function add(batch, d) {
    const key = primary(d.doc_id);
    batch.tryPut(key, Buffer.from(JSON.stringify(d)));
    batch.tryPut(Buffer.from(prefix(d.status, d.score) + d.doc_id), key);
  }
  const batch = c => c.write({ sync: true, autoDestroy: true });
  return {
    info: { engine: "rocksdb", label: "RocksDB", version: version ?? "see binding build",
      driver: "rocksdb-native", transport: "embedded, asynchronous sessions",
      durability: "WAL, WriteBatch sync=true", index: "secondary keys, reverse iterator + batch read" },
    async seed(f) {
      for (let first = 0; first < f.records; first += 500) {
        const group = batch(db);
        for (let i = first; i < Math.min(first + 500, f.records); i++) add(group, f.row(i));
        await group.flush();
      }
    },
    async connect() {
      const c = db.session();
      return {
        close: () => c.close(),
        async get(id) { return decode(await c.get(primary(id))); },
        async put(d) {
          assert(d.seq === undefined, "This adapter only supports inserts");
          const group = batch(c);
          add(group, d);
          await group.flush();
        },
        async range(lo, hi) {
          const keys = [];
          for await (const { value } of c.iterator({
            gte: Buffer.from(prefix("open", lo)), lt: Buffer.from(prefix("open", hi + 1)),
            limit: 20, capacity: 20, reverse: true,
          })) keys.push(value);
          assert.equal(keys.length, 20);
          const read = c.read({ capacity: 20, autoDestroy: true });
          const rows = keys.map(k => read.get(k));
          const [docs] = await Promise.all([Promise.all(rows), read.flush()]);
          return docs.map(decode);
        },
      };
    },
  };
}
