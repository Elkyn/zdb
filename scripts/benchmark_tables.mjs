// Short tables for the README and site. The detailed report and raw data
// are verified separately by each benchmark driver.
import assert from "node:assert/strict";
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const root = new URL("../", import.meta.url);
const result = name => JSON.parse(readFileSync(new URL("bench/results/" + name + ".json", root)));
const fmt = value => value.toLocaleString("en-US", { maximumFractionDigits: 1 });
const escape = text => String(text).replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");
const pairHeaders = ["Workload", "Hemefox/s", "Zig/s", "Pair ratio", "Range"];
const driverHeaders = ["Database", "Get/s", "Top 20/s", "Insert/s", "Deliveries/s"];
const host = {
  mac: "Apple M5 Max, 18 logical CPUs, 48 GiB RAM, macOS on APFS SSD. Hemefox and Zig requested F_FULLFSYNC.",
  gcp: "Compute Engine us-central1-a, n2-standard-4, Intel Cascade Lake, 4 vCPUs, 16 GiB RAM, Debian 12 on a 50 GiB SSD persistent disk. Hemefox and Zig requested fdatasync.",
};
const paired = "Six alternating pairs. Rates are medians. Ratios divide Hemefox by Zig within each pair and show the median and the full range.";
const delivery = "W7 and W8 count writes with 4,096 authenticated subscriptions and checked deliveries. Both drivers use one shared query for W7. W13 recall was 89.5% for both engines.";
const clients = "Six runs per engine with 10,000 documents, 16 clients and local development access. Fan-out counts deliveries to 16 subscribers. SQLite and RocksDB run in process and have no subscription adapter.";
const sockets = "One client executable drove both servers over loopback without TLS. E7 includes commit time. E8 counts JWT refresh, authorized write and authorized query separately.";

function pairRow(label, r) {
  const ratio = r.median_paired_rate_ratio ?? r.paired_ratio;
  return [label, fmt(r.hemefox.ops_per_sec), fmt(r.zig.ops_per_sec), ratio.toFixed(3),
    r.min_paired_rate_ratio !== undefined
      ? r.min_paired_rate_ratio.toFixed(3) + "–" + r.max_paired_rate_ratio.toFixed(3)
      : r.min_ratio.toFixed(3) + "–" + r.max_ratio.toFixed(3)];
}

function drivers(set) {
  const metrics = ["point_get_nc", "range_nc", "write_nc", "realtime_fanout"];
  return set.summary.filter(row => row.suite === "node-compare").map(({ info, rates }) =>
    [info.label, ...metrics.map(name => rates[name] ? fmt(rates[name].ops_per_sec) : "—")]);
}

function tables() {
  const local = result("paired").summary;
  const authorized = result("delivery").summary;
  const cloud = result("gcp");
  const embedded = local.filter(r => r.id.startsWith("W")).map(r => {
    const auth = authorized.find(d => "W" + d.id === r.id);
    const label = auth ? (auth.id === 7 ? "Mixed subscriptions" : "Broadcast") : r.label;
    return pairRow(r.id + " · " + label, auth ?? r);
  });
  const ws = local.filter(r => r.id.startsWith("E"));
  const socketTable = rows => rows.map(r => {
    const label = ws.find(x => x.id === r.id).label.replace("²", "");
    return pairRow(r.id + " · " + label, r);
  });
  const items = [
    ["local", "Mac · Six engines", driverHeaders, drivers(result("engines")), host.mac, clients],
    ["vm", "GCP · Six engines", driverHeaders, drivers(cloud.engines), host.gcp, clients],
    ["embedded", "Mac · Embedded", pairHeaders, embedded, host.mac, paired + " " + delivery],
    ["ws", "Mac · WebSocket", pairHeaders, socketTable(ws), host.mac, paired + " " + sockets],
    ["vm-ws", "GCP · WebSocket", pairHeaders, socketTable(cloud.websocket.summary), host.gcp, paired + " " + sockets],
  ];
  assert.deepEqual(items.map(x => x[3].length), [6, 6, 18, 8, 8]);
  return items;
}

function markdown(items) {
  const row = cells => "| " + cells.join(" | ") + " |";
  return items.map(([, title, headers, rows, machine, notes]) => [
    "<details>", "<summary>" + title + "</summary>", "",
    machine + " " + notes, "",
    row(headers), row(headers.map((_, i) => i ? "---:" : "---")),
    ...rows.map(row), "", "</details>",
  ].join("\n")).join("\n\n");
}

function html(items) {
  const tabs = items.map(([key, title], i) =>
    `<button type="button" role="tab" class="tab${i ? "" : " active"}" data-tab="${key}">${title}</button>`);
  const sections = items.map(([key, title, headers, rows, machine, notes], i) => {
    const th = headers.map(label => `<th scope="col">${label}</th>`).join("");
    const body = rows.map(([first, ...rest]) =>
      `<tr><th scope="row">${escape(first)}</th>${rest.map(v => "<td>" + escape(v) + "</td>").join("")}</tr>`);
    return `<div class="panel${i ? "" : " active"}" data-panel="${key}">
<p class="machine">${escape(machine)}</p>
<div class="table-wrap" role="region" tabindex="0" aria-label="${title}">
<table aria-label="${title}"><thead><tr>${th}</tr></thead>
<tbody>
${body.join("\n")}
</tbody></table>
</div>
<p class="table-note">${escape(notes)}</p>
</div>`;
  });
  return `<div class="bench-tables" data-tab-group>
<div class="tabs" role="tablist" aria-label="Benchmark results">
${tabs.join("\n")}
</div>
${sections.join("\n")}
</div>`;
}

export function updateTables(write = false) {
  const items = tables();
  const changed = [];
  for (const file of ["README.md", "bench/compare/README.md", "docs/index.html", "docs/docs.html"]) {
    const path = fileURLToPath(new URL(file, root));
    const source = readFileSync(path, "utf8");
    const open = "<!-- benchmark-tables -->", close = "<!-- /benchmark-tables -->";
    const start = source.indexOf(open), end = source.indexOf(close);
    assert(start >= 0 && end > start && start === source.lastIndexOf(open) && end === source.lastIndexOf(close), file);
    const content = file.endsWith(".html") ? html(items) : markdown(items);
    const next = source.slice(0, start + open.length) + "\n" + content + "\n" + source.slice(end);
    if (source === next) continue;
    changed.push(file);
    if (write) writeFileSync(path, next);
  }
  return changed;
}
