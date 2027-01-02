import assert from "node:assert/strict";
import test from "node:test";
import { counts, fanout } from "./client_workloads.mjs";
import { measure, options, summary } from "./comparison.mjs";
import { checkEngine, engines, schedule } from "./engine_reports.mjs";
import { checkPoint, checkRange, fixture } from "./fixtures.mjs";

test("six balanced orders and two alternating restart pairs", () => {
  const steps = schedule();
  assert.equal(steps.length, 40);
  for (let i = 0; i < 6; i++) {
    assert.deepEqual(steps.slice(0, 36).filter((_, n) => n % 6 === i)
      .map(s => s.engine).sort(), [...engines].sort());
  }
  for (let i = 0; i < 36; i += 12) {
    const names = steps.slice(i, i + 6).map(s => s.engine);
    assert.equal(new Set(names).size, 6);
    assert.deepEqual(names, steps.slice(i + 6, i + 12).map(s => s.engine).reverse());
  }
  assert.deepEqual(steps.slice(36).map(s => s.engine), ["hemefox", "zig", "zig", "hemefox"]);
});

test("each fixture checks the complete document and exact descending top 20", () => {
  for (const [size, cold] of [[1000, false], [10000, false], [100000, true]]) {
    const f = fixture(size, cold);
    const spec = f.range(7, 17, 279);
    const same = fixture(size, cold).range(7, 17, 279);
    checkRange(spec.expected, same);
    assert.throws(() => checkRange(spec.expected.slice(1), spec));
    assert.throws(() => checkRange([...spec.expected].reverse(), spec));
    assert.throws(() => checkPoint({ ...spec.expected[4], score: -1 }, spec.expected[4]));
    assert(spec.expected.every((r, i) => r.status === "open" && r.score >= spec.lo && r.score <= spec.hi &&
      (i === 0 || r.score < spec.expected[i-1].score)));
    if (cold) assert.equal(f.row(0).blob.length, 2048);
  }
});

test("closed-loop timings keep all replies and propagate a worker failure", async () => {
  const seen = [0, 0, 0];
  const timing = await measure([0, 1, 2], 11, async k => seen[k]++);
  assert.deepEqual(seen, [4, 4, 3]);
  assert.equal(timing.ops, 11);
  assert.equal(timing.ops_per_sec, 11e9 / timing.elapsed_ns);
  assert.equal(summary([8, 7, 5, 9, 1], 20n).p50_ms, 7e-6);
  await assert.rejects(measure([0, 1], 4, async (_, i) => { if (i === 2) throw new Error("lost"); }), /lost/);
});

test("a duplicate cannot replace a missing delivery in a fan-out", async () => {
  const listeners = [];
  const db = { connect: async () => ({
    close() {},
    watch(f) { listeners.push(f); return () => {}; },
    put(d) { if (d.seq === 0) { listeners[0](d); listeners[0](d); } },
  }) };
  await assert.rejects(fanout(db, 2, 1), /Duplicate delivery/);
});

test("external targets cannot be shared between engines or mislabelled as a restart", () => {
  assert.throws(() => options(["--url", "ws://example", "--engines", "hemefox,zig"]));
  assert.throws(() => options(["--phase", "read"], true));
  assert.throws(() => options(["--data-dir", "dir", "--engines", "zig,hemefox"], true));
  assert.throws(() => options(["--records", "100x"]));
});

test("reports require the observed rate, checked writes and full SQLite settings", () => {
  const spec = counts(false, 16);
  const { warmup_gets, warmup_ranges, events, ...sizes } = spec;
  const workloads = Object.fromEntries(Object.entries(sizes)
    .map(([key, n]) => [key, summary(new Array(n).fill(3), 1000000n)]));
  const info = { engine: "sqlite", version: "3.54.0", index: "by_status_score", durability: "WAL, synchronous=FULL, fullfsync=ON" };
  const row = { info, seed_s: 1, workloads, inserts_read_back: 1800 };
  const report = { format: 2, suite: "node-compare", smoke: false, records: 10000, window: 500,
    clients: 16, subscribers: 16, counts: spec, results: [row] };
  const verify = () => checkEngine(report, { engine: "sqlite", suite: report.suite }, {});
  verify();
  workloads.write_1c.ops_per_sec++;
  assert.throws(verify);
  workloads.write_1c.ops_per_sec--;
  row.inserts_read_back--;
  assert.throws(verify);
  row.inserts_read_back++;
  info.durability = "NORMAL";
  assert.throws(verify);
});
