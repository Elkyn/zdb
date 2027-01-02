#!/usr/bin/env node
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { join } from "node:path";
import { fileHash } from "../compare/comparison.mjs";
import { tables } from "../compare/engine_reports.mjs";
import { renderSection } from "../compare/run_engine_set.mjs";
import { verifyVm } from "./vm.mjs";

const root = fileURLToPath(new URL("../..", import.meta.url));
const read = file => JSON.parse(readFileSync(file));
const results = join(root, "bench/results");
const data = join(results, "gcp.json");
const digest = /^[a-f0-9]{64}$/;

export function checkInventory(proof) {
  checkGuest(proof);
  assert.match(proof.guest_sha256, digest);
  assert.equal(proof.build.zig, "0.17.1");
  assert.match(proof.build.clang, /clang version 19\./);
  assert.match(proof.build.blood, /^blood 0\.0\.28/);
  const unique = new Set([proof.inventory.prefix]);
  for (const setup of proof.setup_attempts) {
    assert(!unique.has(setup.inventory.prefix));
    unique.add(setup.inventory.prefix);
    checkGuest(setup);
    assert.equal(setup.guest_sha256, null);
    assert(setup.stopped_before_timing);
    assert(Date.parse(setup.inventory.after_utc[1]) < Date.parse(proof.inventory.before_utc[0]));
    for (const kind of Object.keys(proof.inventory.kinds)) {
      assert.deepEqual(setup.inventory.kinds[kind].before, proof.inventory.kinds[kind].before);
    }
  }
  const project = proof.disposable_project;
  assert.equal(project.billing_enabled, false);
  assert.equal(project.lifecycle, "DELETE_REQUESTED");
  assert.equal(project.link.reason, "IAM_PERMISSION_DENIED");
  assert.equal(project.link.permission, "billing.resourceAssociations.create");
  assert(!project.enabled_services.includes("firestore.googleapis.com"));
  assert(!project.enabled_services.includes("firebasedatabase.googleapis.com"));
  assert(proof.preflight_matches_original_inventory);
}

function checkGuest(proof) {
  const { vm, inventory } = proof;
  assert.equal(proof.format, 1);
  assert.match(proof.source, /^[a-f0-9]{40}$/);
  for (const key of ["hemefox", "reference"]) assert.match(proof.archive_sha256[key], digest);
  assert.equal(vm.service_accounts, 0);
  assert.equal(vm.auto_delete, true);
  assert.equal(vm.machine_type, "n2-standard-4");
  assert.equal(vm.disk_gib, 50);
  assert.equal(vm.disk_type, "pd-ssd");
  assert.equal(inventory.equal, true);
  assert.equal(inventory.prefix_matches_before + inventory.prefix_matches_after, 0);
  assert.deepEqual(inventory.rtdb_api_enabled, [false, false]);
  const temp = ["disks", "firewalls", "instances", "networks", "subnets"];
  const kinds = [...temp, "addresses", "buckets", "firestore", "forwarding", "groups", "images",
    "routers", "service_accounts", "services", "snapshots", "templates"];
  assert.deepEqual(Object.keys(inventory.kinds).sort(), kinds.sort());
  for (const [kind, item] of Object.entries(inventory.kinds)) {
    assert.deepEqual(item.after, item.before);
    assert.deepEqual(item.added, []);
    assert.deepEqual(item.removed, []);
    if (item.before.status) {
      assert.equal(item.before.status, "SERVICE_DISABLED");
      assert(["service_accounts", "firestore"].includes(kind));
    } else {
      assert.match(item.before.sha256, digest);
      assert.match(item.during.sha256, digest);
    }
    if (temp.includes(kind)) assert.equal(item.during.count, item.before.count + 1);
    else assert.deepEqual(item.during, item.before);
  }
  assert.deepEqual(inventory.temporary_resources.map(t => t.kind).sort(), temp);
  assert.equal(inventory.kinds.firestore.before.status, "SERVICE_DISABLED");
  for (const x of inventory.temporary_resources) {
    assert(x.name.startsWith(inventory.prefix + "-"));
    assert(Date.parse(x.verified_absent_utc) > Date.parse(x.observed_utc));
    if (x.kind === "instances") assert.equal(x.id, vm.vm_id);
    if (x.kind === "disks") assert.equal(x.id, vm.disk_id);
  }
  assert.equal(proof.routes_after.length, 0);
  assert.equal(proof.routes_during.length, 2);
  assert(proof.routes_during.every(id => /^\d+$/.test(id)));
}

const fmt = n => n.toLocaleString("en-US", { maximumFractionDigits: 1 });
const cell = x => "| " + x.join(" | ") + " |";
const titles = ["Get, 1 client", "Get, 8 clients", "Write, 1 client", "Write, 16 clients",
  "Indexed top 20", "Cursor page", "Subscriber delivery", "JWT, write and query"];

export function render(guest, proof) {
  const { vm, inventory } = proof;
  const samples = guest.engines.samples.concat(guest.websocket.samples);
  const idle = Math.min(...samples.map(({ before }) => {
    const { idle, total } = before.at(-1);
    return 100 * idle / total;
  }));
  const host = guest.engines.samples[0].run.host;
  const versions = guest.engines.summary.filter(r => r.info.version).map(r => r.info.label + " " + r.info.version);
  return [
    "One `" + vm.machine_type + "` VM in `" + vm.zone + "` ran the client and servers on " + vm.cpu_platform +
      " (" + host.logical_cpus + " vCPUs, " + Math.round(host.memory_bytes / 2**30) + " GiB visible RAM), Linux " +
      host.release + " x86-64, `" + vm.image + "`, " + host.storage.filesystem + " on a " + vm.disk_gib +
      " GiB `" + vm.disk_type + "` boot disk. Hemefox `" + proof.source.slice(0, 12) +
      "` and Zig `8d57d98` used native Linux release builds. The client ran Node.js " + host.node +
      ". The other engines were " + versions.join(", ") + ". " +
      "The lowest CPU idle reading in the second before a process launch was " + idle.toFixed(1) + "%.", "",
    tables(guest.engines.summary),
    "The following WebSocket rates use six alternating pairs and the same Hemefox client executable. " +
      "Each rate ratio divides the Hemefox rate by the Zig rate in one pair. The last two columns show the median " +
      "and range of the six ratios. Both E8 servers rejected a cross-organization read before timing.", "",
    "| ID | Operation | Hemefox/s | Zig/s | Hemefox p99 µs | Zig p99 µs | Rate ratio | Range |",
    "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ...guest.websocket.summary.map((r, i) => cell([r.id, titles[i], fmt(r.hemefox.ops_per_sec), fmt(r.zig.ops_per_sec),
      fmt(r.hemefox.p99_us), fmt(r.zig.p99_us), r.paired_ratio.toFixed(3),
      r.min_ratio.toFixed(3) + "–" + r.max_ratio.toFixed(3)])), "",
    "The [raw measurements](../bench/results/gcp.json) include all 36 engine runs and 12 WebSocket runs. " +
      "The [resource inventory](../bench/results/gcp-inventory.json) lists the VM, disk, firewall rule, subnet, " +
      "network and two associated routes for each deployment. " +
      "It covers two setup attempts that stopped before timing and the measured deployment. " +
      "The final inventory matched the starting inventory. See [the VM runbook](../bench/cloud/README.md) " +
      "for the commands and scope of the checks.", "",
  ].join("\n");
}

if (import.meta.main) {
  const proof = read(join(results, "gcp-inventory.json"));
  const guest = read(data);
  checkInventory(proof);
  assert.equal(proof.guest_sha256, fileHash(data));
  execFileSync("git", ["merge-base", "--is-ancestor", proof.source, "HEAD"], { cwd: root });
  const lock = JSON.parse(execFileSync("git", ["show", proof.source + ":bench/compare/package-lock.json"], { cwd: root }));
  assert.deepEqual(guest.engines.drivers, lock.packages[""].dependencies);
  verifyVm(guest);
  assert(Date.parse(proof.inventory.during_utc[1]) <= Date.parse(guest.engines.started));
  assert(Date.parse(guest.websocket.completed) <= Date.parse(proof.inventory.after_utc[0]));
  const manual = join(root, "docs/BENCHMARKS.md");
  const text = readFileSync(manual, "utf8");
  const content = renderSection(text, "Cloud VM results", render(guest, proof));
  if (process.argv[2] === "--update-tables") writeFileSync(manual, content);
  else assert.equal(content, text, "GCP table mismatch");
  console.log("Verified the Linux benchmark, cloud inventory and tables");
}
