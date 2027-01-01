#!/usr/bin/env node
/**
 * Zero-build launcher for the ZDB Realtime Offline-First Kanban Demo.
 *
 * - Spawns `zdb-server --dev` automatically (or attaches to an existing ZDB server via `ZDB_URL` / `--zdb-url`).
 * - Provisions indexes & seeds starter cards using the real `@zdb/sdk` (`ZdbClient`) over native binary WebSocket.
 * - Serves the SPA + on-the-fly type-stripped `@zdb/sdk` ES modules (`node:module` `stripTypeScriptTypes`).
 * - Proxies `/ws` WebSocket upgrades and `/studio`, `/readyz`, `/metrics` directly to `zdb-server`.
 */
import { spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import { stripTypeScriptTypes } from "node:module";
import net from "node:net";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { ZdbClient } from "../../sdks/typescript/src/client.ts";
import { ensureKanbanIndexes, seedKanbanBoard } from "./kanban-db.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "../..");
const sdkSrcRoot = path.join(repoRoot, "sdks/typescript/src");

function parseArg(flag) {
  const idx = process.argv.indexOf(flag);
  if (idx !== -1 && idx + 1 < process.argv.length) return process.argv[idx + 1];
  const prefix = `${flag}=`;
  const hit = process.argv.find((a) => a.startsWith(prefix));
  return hit ? hit.slice(prefix.length) : undefined;
}

const externalZdbUrl = parseArg("--zdb-url") || process.env.ZDB_URL || "";
const zdbPort = Number(parseArg("--zdb-port") || process.env.ZDB_PORT || 7654);
const webPort = Number(parseArg("--port") || process.env.WEB_PORT || 3000);
const dataDir = path.resolve(parseArg("--data-dir") || process.env.ZDB_DATA_DIR || path.join(__dirname, ".zdb_kanban_data"));
const serverBin = process.env.ZDB_BIN || path.join(repoRoot, "zig-out/bin/zdb-server");

export const MAX_PROXY_BODY_BYTES = 1024 * 1024; // 1 MiB

const CSP_HEADER =
  "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self' ws: wss:; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'";

function sendStatic(res, status, contentType, body, extraHeaders = undefined) {
  res.writeHead(status, {
    "Content-Type": contentType,
    "Content-Security-Policy": CSP_HEADER,
    "X-Content-Type-Options": "nosniff",
    "Cache-Control": "no-store",
    ...extraHeaders,
  });
  res.end(body);
}

class PayloadTooLargeError extends Error {
  constructor() {
    super("Payload Too Large");
    this.name = "PayloadTooLargeError";
  }
}

export function readBoundedProxyBody(req, maxBytes = MAX_PROXY_BODY_BYTES) {
  const rawCl = req.headers["content-length"];
  if (rawCl !== undefined) {
    const first = Array.isArray(rawCl) ? rawCl[0] : rawCl;
    const declared = Number(first);
    if (!Number.isFinite(declared) || declared < 0 || declared > maxBytes) {
      return Promise.reject(new PayloadTooLargeError());
    }
  }

  return new Promise((resolve, reject) => {
    const chunks = [];
    let totalBytes = 0;
    let settled = false;

    const cleanup = () => {
      req.off("data", onData);
      req.off("end", onEnd);
      req.off("error", onError);
    };

    const onData = (chunk) => {
      if (settled) return;
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      totalBytes += buf.length;
      if (totalBytes > maxBytes) {
        settled = true;
        chunks.length = 0;
        cleanup();
        req.pause();
        reject(new PayloadTooLargeError());
        return;
      }
      chunks.push(buf);
    };

    const onEnd = () => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(chunks.length ? Buffer.concat(chunks, totalBytes) : undefined);
    };

    const onError = (err) => {
      if (settled) return;
      settled = true;
      chunks.length = 0;
      cleanup();
      reject(err);
    };

    req.on("data", onData);
    req.on("end", onEnd);
    req.on("error", onError);
  });
}

export async function proxyToUpstream(req, res, reqUrl, targetOrigin, maxBytes = MAX_PROXY_BODY_BYTES) {
  let body;
  try {
    body = await readBoundedProxyBody(req, maxBytes);
  } catch (err) {
    if (err instanceof PayloadTooLargeError) {
      res.writeHead(413, {
        "Content-Type": "text/plain; charset=utf-8",
        "Content-Security-Policy": CSP_HEADER,
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "no-store",
        Connection: "close",
      });
      // No more body buffers. A reset with unread request data can
      // discard the 413 before the client sees it. Allow a bounded
      // graceful close even when the client stops writing mid-body.
      const socket = req.socket;
      const deadline = setTimeout(() => socket.destroy(), 1000);
      deadline.unref();
      socket.once("close", () => clearTimeout(deadline));
      req.resume();
      res.end("Payload Too Large");
      return;
    }
    throw err;
  }

  const fwdHeaders = {};
  if (req.headers["content-type"]) fwdHeaders["Content-Type"] = String(req.headers["content-type"]);
  if (req.headers["authorization"]) fwdHeaders["Authorization"] = String(req.headers["authorization"]);
  if (req.headers["x-zdb-studio"]) fwdHeaders["X-ZDB-Studio"] = String(req.headers["x-zdb-studio"]);
  const upstream = await fetch(`${targetOrigin}${reqUrl.pathname}${reqUrl.search}`, {
    method: req.method,
    headers: Object.keys(fwdHeaders).length > 0 ? fwdHeaders : undefined,
    body: req.method === "GET" || req.method === "HEAD" ? undefined : body,
  });
  const buf = Buffer.from(await upstream.arrayBuffer());
  const respHeaders = {
    "Content-Type": upstream.headers.get("content-type") || "application/octet-stream",
  };
  const upstreamCsp = upstream.headers.get("content-security-policy");
  if (upstreamCsp) respHeaders["Content-Security-Policy"] = upstreamCsp;
  const upstreamNoSniff = upstream.headers.get("x-content-type-options");
  if (upstreamNoSniff) respHeaders["X-Content-Type-Options"] = upstreamNoSniff;
  res.writeHead(upstream.status, respHeaders);
  res.end(buf);
}

async function startKanbanServer() {
  let zdbOrigin;
  let zdbHost;
  let zdbTargetPort;
  let zdbProc = null;

  if (externalZdbUrl) {
    const parsed = new URL(externalZdbUrl);
    zdbOrigin = parsed.origin;
    zdbHost = parsed.hostname;
    zdbTargetPort = Number(parsed.port || (parsed.protocol === "https:" ? 443 : 80));
  } else {
    if (!fs.existsSync(serverBin)) {
      console.error(`Missing ${serverBin}. Build it first with: zig build server`);
      console.error(`Or connect to a running server with: ZDB_URL=http://127.0.0.1:7654 node examples/kanban-realtime/server.mjs`);
      process.exit(1);
    }
    zdbHost = "127.0.0.1";
    zdbTargetPort = zdbPort;
    zdbOrigin = `http://${zdbHost}:${zdbTargetPort}`;
    zdbProc = spawn(
      serverBin,
      [
        "--dev",
        `--listen=${zdbHost}:${zdbTargetPort}`,
        `--data-dir=${dataDir}`,
      ],
      { stdio: "inherit" },
    );
    zdbProc.on("exit", (code, signal) => {
      if (signal !== "SIGTERM" && signal !== "SIGINT" && code !== 0 && code !== null) {
        console.error(`zdb-server exited unexpectedly (code=${code}, signal=${signal})`);
      }
    });
  }

  const zdbWsUrl = `${zdbOrigin.replace(/^http/, "ws")}/ws`;

  async function waitReady() {
    for (let i = 0; i < 80; i++) {
      try {
        const r = await fetch(`${zdbOrigin}/readyz`);
        if (r.ok) return;
      } catch {
        // retry until ready
      }
      await new Promise((r) => setTimeout(r, 100));
    }
    throw new Error(`zdb-server at ${zdbOrigin} did not become ready in time`);
  }

  await waitReady();

  // Bootstrap indexes & initial demo cards using the real @zdb/sdk over native WebSocket
  const bootstrapClient = new ZdbClient({ url: zdbWsUrl, clientId: "kanban-bootstrap" });
  await bootstrapClient.connect();
  try {
    const indexes = await ensureKanbanIndexes(bootstrapClient);
    const seeded = await seedKanbanBoard(bootstrapClient);
    console.log(
      `⚡ @zdb/sdk connected (${zdbWsUrl}) · ${indexes.length} index(es) ready` +
        (seeded > 0 ? ` · seeded ${seeded} starter cards` : ""),
    );
  } finally {
    await bootstrapClient.close();
  }

  // Pre-strip TypeScript modules on the fly for zero-build browser ESM imports
  const strippedCache = new Map();

  function loadStrippedTs(absPath, rewriteSdkImports = false) {
    const stat = fs.statSync(absPath);
    const cached = strippedCache.get(absPath);
    if (cached && cached.mtimeMs === stat.mtimeMs) {
      return cached.code;
    }
    let source = fs.readFileSync(absPath, "utf8");
    if (rewriteSdkImports) {
      source = source.replaceAll("../../sdks/typescript/src/", "/sdk/");
    }
    const stripped = stripTypeScriptTypes(source, { mode: "strip" });
    strippedCache.set(absPath, { mtimeMs: stat.mtimeMs, code: stripped });
    return stripped;
  }

  function isAllowedLoopbackHost(hostHeader) {
    if (typeof hostHeader !== "string" || hostHeader.length === 0) return false;
    const normalized = hostHeader.trim().toLowerCase();
    if (
      normalized === `127.0.0.1:${webPort}` ||
      normalized === `localhost:${webPort}` ||
      normalized === `[::1]:${webPort}`
    ) {
      return true;
    }
    if (webPort === 80 && (normalized === "127.0.0.1" || normalized === "localhost" || normalized === "[::1]")) {
      return true;
    }
    return false;
  }

  function isAllowedLoopbackOrigin(originHeader) {
    if (typeof originHeader !== "string" || originHeader.length === 0) return false;
    let parsed;
    try {
      parsed = new URL(originHeader);
    } catch {
      return false;
    }
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return false;
    const host = parsed.hostname.toLowerCase();
    if (host !== "127.0.0.1" && host !== "localhost" && host !== "::1" && host !== "[::1]") {
      return false;
    }
    const originPort = Number(parsed.port || (parsed.protocol === "https:" ? 443 : 80));
    return originPort === webPort;
  }

  const webSrv = http.createServer(async (req, res) => {
    try {
      // Reject non-loopback Host headers on all HTTP requests to defeat DNS rebinding.
      if (!isAllowedLoopbackHost(req.headers.host)) {
        sendStatic(res, 403, "text/plain; charset=utf-8", "Forbidden: non-loopback Host");
        return;
      }

      const reqUrl = new URL(req.url || "/", `http://${req.headers.host}`);
      const pathname = reqUrl.pathname;

      if (pathname === "/" || pathname === "/index.html") {
        sendStatic(res, 200, "text/html; charset=utf-8", fs.readFileSync(path.join(__dirname, "index.html"), "utf8"));
        return;
      }

      if (pathname === "/app.js") {
        sendStatic(res, 200, "application/javascript; charset=utf-8", fs.readFileSync(path.join(__dirname, "app.js"), "utf8"));
        return;
      }

      if (pathname === "/kanban-db.ts") {
        const js = loadStrippedTs(path.join(__dirname, "kanban-db.ts"), true);
        sendStatic(res, 200, "application/javascript; charset=utf-8", js);
        return;
      }

      if (pathname.startsWith("/sdk/")) {
        const rel = pathname.slice("/sdk/".length);
        const resolved = path.resolve(sdkSrcRoot, rel);
        if (
          !resolved.startsWith(sdkSrcRoot + path.sep) ||
          !resolved.endsWith(".ts") ||
          path.basename(resolved) === "node_napi.ts" ||
          !fs.existsSync(resolved)
        ) {
          sendStatic(res, 404, "text/plain; charset=utf-8", "Not Found");
          return;
        }
        const js = loadStrippedTs(resolved, false);
        sendStatic(res, 200, "application/javascript; charset=utf-8", js);
        return;
      }

      // Reverse-proxy ZDB Studio & health/metrics endpoints to zdb-server
      if (
        pathname === "/studio" ||
        pathname === "/studio.js" ||
        pathname === "/studio.css" ||
        pathname.startsWith("/studio/") ||
        pathname === "/readyz" ||
        pathname === "/healthz" ||
        pathname === "/metrics" ||
        pathname.startsWith("/admin/")
      ) {
        if (pathname.startsWith("/admin/") && req.headers.origin !== undefined) {
          if (!isAllowedLoopbackOrigin(String(req.headers.origin))) {
            sendStatic(res, 403, "text/plain; charset=utf-8", "Forbidden: non-loopback Origin");
            return;
          }
        }
        await proxyToUpstream(req, res, reqUrl, zdbOrigin, MAX_PROXY_BODY_BYTES);
        return;
      }

      sendStatic(res, 404, "text/plain; charset=utf-8", "Not Found");
    } catch (err) {
      console.error("HTTP handler error:", err);
      if (!res.headersSent) {
        res.writeHead(502, { "Content-Type": "text/plain; charset=utf-8" });
        res.end("Bad Gateway");
      }
    }
  });

  // Native TCP WebSocket upgrade proxy for /ws -> zdb-server:/ws
  webSrv.on("upgrade", (req, clientSocket, head) => {
    if (
      !isAllowedLoopbackHost(req.headers.host) ||
      (req.headers.origin !== undefined && !isAllowedLoopbackOrigin(String(req.headers.origin)))
    ) {
      clientSocket.write("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n");
      clientSocket.destroy();
      return;
    }
    const reqUrl = new URL(req.url || "/", `http://${req.headers.host}`);
    if (reqUrl.pathname !== "/ws") {
      clientSocket.write("HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n");
      clientSocket.destroy();
      return;
    }

    const upstreamSocket = net.connect(zdbTargetPort, zdbHost, () => {
      const rawHeaders = [`GET ${reqUrl.pathname}${reqUrl.search} HTTP/1.1`];
      for (let i = 0; i < req.rawHeaders.length; i += 2) {
        const name = req.rawHeaders[i];
        const value = req.rawHeaders[i + 1];
        if (name.toLowerCase() === "host") {
          rawHeaders.push(`Host: ${zdbHost}:${zdbTargetPort}`);
        } else {
          rawHeaders.push(`${name}: ${value}`);
        }
      }
      upstreamSocket.write(`${rawHeaders.join("\r\n")}\r\n\r\n`);
      if (head && head.length > 0) {
        upstreamSocket.write(head);
      }
      upstreamSocket.pipe(clientSocket);
      clientSocket.pipe(upstreamSocket);
    });

    const tearDown = () => {
      if (!clientSocket.destroyed) clientSocket.destroy();
      if (!upstreamSocket.destroyed) upstreamSocket.destroy();
    };
    upstreamSocket.on("error", tearDown);
    clientSocket.on("error", tearDown);
    upstreamSocket.on("close", () => {
      if (!clientSocket.destroyed) clientSocket.end();
    });
    clientSocket.on("close", () => {
      if (!upstreamSocket.destroyed) upstreamSocket.end();
    });
  });

  function shutdown() {
    webSrv.close();
    if (zdbProc && !zdbProc.killed) {
      zdbProc.kill("SIGTERM");
    }
    process.exit(0);
  }

  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);

  webSrv.listen(webPort, "127.0.0.1", () => {
    console.log(`\n⚡ ZDB Realtime Kanban running at: http://127.0.0.1:${webPort}`);
    console.log(`⚡ Native WebSocket endpoint:      ws://127.0.0.1:${webPort}/ws  ->  ${zdbWsUrl}`);
    console.log(`⚡ Embedded ZDB Studio:            http://127.0.0.1:${webPort}/studio\n`);
  });
}

const isMain = Boolean(process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url));
if (isMain) {
  await startKanbanServer();
}
