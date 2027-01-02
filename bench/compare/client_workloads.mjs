import assert from "node:assert/strict";
import { connected, measure, now, summary } from "./comparison.mjs";
import { checkPoint, checkRange, hot } from "./fixtures.mjs";

export function counts(smoke, n) {
  return smoke ? {
    warmup_gets: 50, warmup_ranges: 10, point_get_1c: 200, point_get_nc: 50 * n,
    range_1c: 50, range_nc: 20 * n, write_1c: 30, write_nc: 10 * n, events: 25,
  } : {
    warmup_gets: 200, warmup_ranges: 30, point_get_1c: 1000, point_get_nc: 500 * n,
    range_1c: 300, range_nc: 150 * n, write_1c: 200, write_nc: 100 * n, events: 100,
  };
}

export async function seed(db, f, clients) {
  const start = now();
  if (db.seed) await db.seed(f);
  else await connected(db, clients, "seed", async pool => {
    await pool[0].index();
    await measure(pool, f.records, (client, i) => client.put(f.row(i)));
  });
  return Number(now() - start) / 1e9;
}

export async function verifyPlan(db, f) {
  await connected(db, 1, "plan", async ([client]) => {
    if (client.plan) db.info.index = await client.plan(f.width);
  });
  assert(db.info.index, "Missing index details");
}

function cases(n, size, make) {
  return Array.from({ length: n }, (_, i) => make(i % size, Math.floor(i / size), i));
}

export function points(pool, n, f) {
  const expected = cases(n, pool.length, f.point);
  return measure(pool, n, (c, i) => c.get(expected[i].doc_id), (v, i) => checkPoint(v, expected[i]));
}

export function ranges(pool, n, f) {
  const specs = cases(n, pool.length, f.range);
  return measure(pool, n, (c, i) => c.range(specs[i].lo, specs[i].hi), (v, i) => checkRange(v, specs[i]));
}

// Timestamp each received payload, including commit processing, transport
// and decoding. Wait for every distinct listener and the writer's reply.
export async function fanout(db, subscribers, writes) {
  return connected(db, subscribers + 1, "fanout", async ([writer, ...readers]) => {
    await writer.put(hot(-1));
    const unsubscribe = [], latencies = [];
    let current, failure;
    function receive(id, doc) {
      const received = now();
      try {
        assert(current && Number(doc?.seq) === current.doc.seq, "Unexpected sequence or resync");
        assert(current.waiting.delete(id), "Duplicate delivery");
        checkPoint(doc, current.doc);
        latencies.push(Number(received - current.start));
        if (!current.waiting.size) current.done();
      } catch (e) { failure = e; current?.fail(e); }
    }
    try {
      for (const [id, reader] of readers.entries()) {
        unsubscribe.push(await reader.watch(doc => receive(id, doc)));
      }
      const begin = now();
      for (let seq = 0; seq < writes; seq++) {
        if (failure) throw failure;
        const doc = hot(seq);
        const { promise, resolve, reject } = Promise.withResolvers();
        const timer = setTimeout(() => reject(new Error("Delivery timeout for sequence " + seq)), 30000);
        current = { doc, done: resolve, fail: reject, waiting: new Set(readers.keys()), start: now() };
        try { await Promise.all([promise, writer.put(doc)]); }
        finally { clearTimeout(timer); }
      }
      const elapsed = now() - begin;
      assert.equal(latencies.length, subscribers * writes);
      return { ...summary(latencies, elapsed), subscribers, writes, metric_unit: "deliveries/s" };
    } finally {
      await Promise.all(unsubscribe.map(stop => stop()));
      if (failure) throw failure;
    }
  });
}

export async function workload(db, f, opts) {
  const { clients, subscribers, smoke } = opts;
  const size = counts(smoke, clients);
  const seed_s = await seed(db, f, clients);
  await verifyPlan(db, f);
  const workloads = {};
  const inserts = size.write_1c + size.write_nc;
  await connected(db, clients, "work", async pool => {
    const one = pool.slice(0, 1);
    await points(pool, size.warmup_gets, f);
    await ranges(pool, size.warmup_ranges, f);
    workloads.point_get_1c = await points(one, size.point_get_1c, f);
    workloads.point_get_nc = await points(pool, size.point_get_nc, f);
    workloads.range_1c = await ranges(one, size.range_1c, f);
    workloads.range_nc = await ranges(pool, size.range_nc, f);
    const rows = Array.from({ length: inserts }, (_, i) => f.row(f.records + i));
    workloads.write_1c = await measure(one, size.write_1c, (c, i) => c.put(rows[i]));
    workloads.write_nc = await measure(pool, size.write_nc, (c, i) => c.put(rows[size.write_1c + i]));
    await measure(pool, inserts, (c, i) => c.get(rows[i].doc_id), (v, i) => checkPoint(v, rows[i]));
  });
  if (db.realtime) workloads.realtime_fanout = await fanout(db, subscribers, size.events);
  return { info: db.info, seed_s, inserts_read_back: inserts, workloads };
}
