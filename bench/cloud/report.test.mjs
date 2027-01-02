import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { checkInventory } from "./report.mjs";
import { verifyVm } from "./vm.mjs";

const data = name => JSON.parse(readFileSync(new URL("../results/" + name + ".json", import.meta.url)));

test("all six guest rotations and twelve WebSocket runs agree with the summaries", () => {
  const guest = data("gcp");
  verifyVm(guest);
  const { summary } = guest.websocket;
  summary[1].paired_ratio += 0.1;
  assert.throws(() => verifyVm(guest));
  Object.assign(guest.websocket, data("gcp").websocket);
  guest.websocket.samples.splice(0, 1);
  assert.throws(() => verifyVm(guest));
});

test("the inventory includes every deployment and the original service set", () => {
  const published = data("gcp-inventory");
  checkInventory(published);
  for (const change of [
    run => run.inventory.kinds.services.after.count++,
    run => run.routes_after.push(run.routes_during[0]),
    run => run.setup_attempts[0].inventory.kinds.disks.after.count++,
    run => run.inventory.temporary_resources.pop(),
    run => run.disposable_project.billing_enabled = true,
  ]) {
    const run = structuredClone(published);
    change(run);
    assert.throws(() => checkInventory(run));
  }
});
