// Read these counters before and after the measured interval, outside
// request timers. One pair belongs to one storage process, never a gateway.
import assert from "node:assert/strict";

const counters = [
  "file_fullfsync_total", "file_fdatasync_total", "file_fsync_fallback_total", "file_barrier_failures_total",
  "wal_segment_syncs_total", "wal_watermark_syncs_total",
];

export function fileCounters(snapshot) {
  assert.equal(snapshot.wal_separate_watermark, 0, "expected an inline WAL watermark");
  const out = { wal_separate_watermark: snapshot.wal_separate_watermark };
  for (const key of counters) {
    const x = snapshot[key];
    assert(Number.isSafeInteger(x) && x >= 0, "missing or invalid " + key);
    out[key] = x;
  }
  assert.equal(out.wal_watermark_syncs_total, 0, "unexpected separate watermark barrier");
  assert.equal(out.file_barrier_failures_total, 0, "file barrier failed");
  return out;
}

export function barrierWindow(before, after) {
  return { before: fileCounters(before), after: fileCounters(after) };
}

export function barrierTotals(windows, platform, minimumWrites) {
  assert(platform === "darwin" || platform === "linux");
  assert(Number.isSafeInteger(minimumWrites) && minimumWrites > 0);
  const totals = { fullfsync: 0, fdatasync: 0, fallback: 0, failed: 0, segments: 0, watermarks: 0 };
  for (const { before, after } of windows) {
    fileCounters(before);
    fileCounters(after);
    const delta = counters.map(k => after[k] - before[k]);
    assert(delta.every(n => n >= 0), "storage counters moved backwards");
    const [fullfsync, fdatasync, fallback, failed, segments, watermarks] = delta;
    assert.equal(platform === "darwin" ? fdatasync : fullfsync, 0, "wrong file barrier for this OS");
    assert(fullfsync + fdatasync + fallback > 0, "no observed file barriers on core");
    for (const [key, n] of Object.entries({ fullfsync, fdatasync, fallback, failed, segments, watermarks })) {
      totals[key] += n;
      assert(Number.isSafeInteger(totals[key]));
    }
  }
  assert(totals.segments >= minimumWrites, "not enough WAL segment syncs");
  assert(totals.fullfsync + totals.fdatasync + totals.fallback >= minimumWrites, "not enough file barriers");
  return totals;
}
