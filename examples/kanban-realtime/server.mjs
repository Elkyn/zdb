#!/usr/bin/env node
/**
 * 1-command launcher for the ZDB Realtime Offline-First Kanban Demo.
 * Starts `zdb-server`, applies `zdb.json` via `cli/zdb.mjs`, seeds demo tasks, and serves the app on :3000.
 */
import { spawn, execFileSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "../..");
const serverBin = path.join(repoRoot, "zig-out/bin/zdb-server");
const cliBin = path.join(repoRoot, "cli/zdb.mjs");
const dataDir = path.join(__dirname, ".zdb_kanban_data");
const zdbPort = Number(process.env.ZDB_PORT || 7654);
const webPort = Number(process.env.WEB_PORT || 3000);

if (!fs.existsSync(serverBin)) {
  console.error(`Missing ${serverBin}. Build it first with: zig build server`);
  process.exit(1);
}

const zdbProc = spawn(serverBin, [
  "--mode=single-node",
  `--listen=127.0.0.1:${zdbPort}`,
  `--data-dir=${dataDir}`,
  "--allow-anonymous-dev",
], { stdio: "inherit" });

process.on("SIGINT", () => { zdbProc.kill("SIGTERM"); process.exit(0); });
process.on("SIGTERM", () => { zdbProc.kill("SIGTERM"); process.exit(0); });

async function waitReady() {
  for (let i = 0; i < 60; i++) {
    try {
      const r = await fetch(`http://127.0.0.1:${zdbPort}/readyz`);
      if (r.ok) return;
    } catch {}
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error("zdb-server did not start in time");
}

await waitReady();

// Apply declarative zdb.json (custom boundary + secondary index)
execFileSync(process.execPath, [cliBin, "apply", "-f", path.join(__dirname, "zdb.json"), "--url", `http://127.0.0.1:${zdbPort}`], {
  stdio: "inherit",
});

// Seed initial tasks if workspace is empty
const q = await fetch(`http://127.0.0.1:${zdbPort}/admin/query`, {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ collection: "/workspaces/demo/tasks", limit: 5 }),
}).then((r) => r.json());

if (!q.items || q.items.length === 0) {
  const seeds = [
    { id: "task-1", title: "Bench Top-20 RLS in 212 µs", status: "done", priority: 1 },
    { id: "task-2", title: "Test 3-VM Raft failover on GCP", status: "done", priority: 2 },
    { id: "task-3", title: "Toggle Offline Mode & move cards!", status: "doing", priority: 3 },
    { id: "task-4", title: "Open ZDB Studio at /studio", status: "todo", priority: 4 },
  ];
  for (const s of seeds) {
    await fetch(`http://127.0.0.1:${zdbPort}/admin/mutate`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        path: `/workspaces/demo/tasks/${s.id}`,
        op: "set",
        payload: { title: s.title, status: s.status, priority: s.priority },
      }),
    });
  }
}

const indexHtml = fs.readFileSync(path.join(__dirname, "index.html"), "utf8");
const appJs = fs.readFileSync(path.join(__dirname, "app.js"), "utf8");
const CSP_HEADER =
  "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'";

// Serve SPA + reverse-proxy /admin/*, /readyz, /metrics, /studio directly to zdb-server
const webSrv = http.createServer(async (req, res) => {
  const url = req.url || "/";
  if (url === "/" || url === "/index.html") {
    res.writeHead(200, {
      "Content-Type": "text/html; charset=utf-8",
      "Content-Security-Policy": CSP_HEADER,
      "X-Content-Type-Options": "nosniff",
    });
    res.end(indexHtml);
    return;
  }
  if (url === "/app.js") {
    res.writeHead(200, {
      "Content-Type": "application/javascript; charset=utf-8",
      "Content-Security-Policy": CSP_HEADER,
      "X-Content-Type-Options": "nosniff",
    });
    res.end(appJs);
    return;
  }
  const chunks = [];
  for await (const c of req) chunks.push(c);
  const body = chunks.length ? Buffer.concat(chunks) : undefined;
  const upstream = await fetch(`http://127.0.0.1:${zdbPort}${url}`, {
    method: req.method,
    headers: { "Content-Type": req.headers["content-type"] || "application/json" },
    body: req.method === "GET" || req.method === "HEAD" ? undefined : body,
  });
  const buf = Buffer.from(await upstream.arrayBuffer());
  res.writeHead(upstream.status, { "Content-Type": upstream.headers.get("content-type") || "application/json" });
  res.end(buf);
});

webSrv.listen(webPort, "127.0.0.1", () => {
  console.log(`\n⚡ ZDB Kanban Demo running at: http://127.0.0.1:${webPort}`);
  console.log(`⚡ ZDB Studio embedded at:     http://127.0.0.1:${webPort}/studio\n`);
});
