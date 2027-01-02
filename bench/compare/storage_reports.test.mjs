import assert from "node:assert/strict";
import test from "node:test";
import { barrierSummary } from "./verify_storage_set.mjs";

function sample(policy, primary, fallback = 0, failed = 0) {
  return { file_sync: policy + " (fsync fallback)", file_barriers: { primary, fallback, failed } };
}

test("the guide counts successful fallbacks and names the selected file barrier", () => {
  const mixed = [sample("fdatasync", 800, 3), sample("fdatasync", 202, 1)];
  assert.equal(barrierSummary(mixed),
    "Of 1,006 file barriers, 1,002 used `fdatasync`, 4 fell back to `fsync` and 0 failed.");
  assert.equal(barrierSummary([sample("F_FULLFSYNC", 21)]),
    "Of 21 file barriers, 21 used `F_FULLFSYNC`, 0 fell back to `fsync` and 0 failed.");
});

test("invalid, mixed or failed WAL observations cannot generate a table", () => {
  for (const rows of [
    [], [sample("unknown", 1)], [sample("fdatasync", 0)],
    [sample("fdatasync", 1), sample("F_FULLFSYNC", 1)],
    [sample("fdatasync", 1, 0, 1)], [sample("fdatasync", 1, -1)],
    [sample("F_FULLFSYNC", Number.MAX_SAFE_INTEGER, 2)],
  ]) assert.throws(() => barrierSummary(rows));
});
