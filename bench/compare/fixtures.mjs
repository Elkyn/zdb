import assert from "node:assert/strict";
import { createHash } from "node:crypto";

const statuses = ["open", "pending", "closed"];

// A permutation gives unique scores for every seeded record. Both suites
// measure ranges before adding any rows with the same score.
export function fixture(records, cold = false) {
  const space = Math.max(cold ? 100000 : 10000, 10 ** Math.ceil(Math.log10(records)));
  const score = i => (i * 7919) % space;
  const id = i => (cold ? "c_" : "d_") + String(i).padStart(cold ? 6 : 5, "0");
  const row = i => {
    const common = { doc_id: id(i), status: statuses[i % 3], score: score(i) };
    if (!cold) return { ...common, owner: "u_" + String(i % 100).padStart(2, "0"),
      title: `Benchmark document item #${String(i).padStart(5, "0")} with realistic payload text for indexing` };
    const blob = createHash("shake256", { outputLength: 1536 }).update("hemefox-cold-v1/" + i).digest("base64");
    return { ...common, owner: "u_" + String(i % 200).padStart(3, "0"), blob };
  };
  const open = [];
  for (let i = 0; i < records; i += 3) open.push(i);
  open.sort((a, b) => score(b) - score(a));
  const width = records < 300 ? space - 1 : Math.min(space - 1,
    Math.max(cold ? 1500 : 500, Math.ceil(250 * space / records)));

  function range(tid, j, index) {
    const lo = (cold ? index * 2657 + 131 : tid * 137 + j * 53) % (space - width);
    const hi = lo + width;
    let left = 0, right = open.length;
    while (left < right) {
      const mid = Math.floor((left + right) / 2);
      if (score(open[mid]) > hi) left = mid + 1;
      else right = mid;
    }
    const expected = open.slice(left, left + 20).filter(i => score(i) >= lo).map(row);
    assert.equal(expected.length, 20, "Too few matching rows in the requested fixture");
    return { lo, hi, expected };
  }
  function point(tid, j, index) {
    const i = (cold ? index * 7919 + 104729 : tid * 997 + j * 131) % records;
    return row(i);
  }
  return { records, space, width, id, row, range, point };
}

export function checkPoint(value, expected) {
  if (value?.doc_id !== expected.doc_id || value?.status !== expected.status ||
      Number(value?.score) !== expected.score || value?.owner !== expected.owner ||
      value?.title !== expected.title || value?.blob !== expected.blob) {
    throw new Error("Incorrect document for " + expected.doc_id);
  }
}

export function checkRange(rows, spec) {
  assert.equal(rows.length, 20, "Expected 20 documents");
  for (let k = 0; k < rows.length; k++) checkPoint(rows[k], spec.expected[k]);
}

export function hot(seq) {
  return { doc_id: "hot", seq, status: "open", score: seq < 0 ? 5000 : (seq * 97) % 10000,
    owner: "u_00", title: "rt-event-" + seq };
}
