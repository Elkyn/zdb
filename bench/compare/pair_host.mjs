import assert from "node:assert/strict";
import { cpus } from "node:os";
import { mkdirSync, rmdirSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const build = fileURLToPath(new URL("../../build", import.meta.url));
const lock = join(build, "paired-measurement.lock");
const minimumIdle = 90;

export function serialized(run) {
  mkdirSync(build, { recursive: true });
  mkdirSync(lock);
  try { return run(); }
  finally { rmdirSync(lock); }
}

function counters() {
  let idle = 0;
  let total = 0;
  for (const { times } of cpus()) {
    idle += times.idle;
    for (const n of Object.values(times)) total += n;
  }
  return { idle, total };
}

// Wait only before launching a process. Every completed run is retained.
// Stop the experiment if the machine stays busy for a minute.
export function quietHost() {
  const observations = [];
  const wait = new Int32Array(new SharedArrayBuffer(4));
  let previous = counters();
  for (let n = 0; n < 60; n++) {
    Atomics.wait(wait, 0, 0, 1000);
    const next = counters();
    const idle = next.idle - previous.idle;
    const total = next.total - previous.total;
    assert(total > 0 && idle >= 0 && idle <= total);
    observations.push({ idle, total });
    if (100 * idle >= minimumIdle * total) return observations;
    previous = next;
  }
  throw new Error("CPU stayed busy. No benchmark process was launched for this sample.");
}

export function verifyQuiet(observations) {
  assert(Array.isArray(observations) && observations.length > 0 && observations.length <= 60);
  for (const [i, { idle, total }] of observations.entries()) {
    assert(Number.isSafeInteger(idle) && Number.isSafeInteger(total) && total > 0 && idle >= 0 && idle <= total);
    assert.equal(100 * idle >= minimumIdle * total, i === observations.length - 1);
  }
}

export function median(series) {
  const sorted = [...series].sort((a, b) => a - b);
  const middle = Math.floor(sorted.length / 2);
  return sorted.length % 2 ? sorted[middle] : (sorted[middle - 1] + sorted[middle]) / 2;
}
