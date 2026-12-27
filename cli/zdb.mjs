#!/usr/bin/env node
/**
 * ZDB Declarative CLI (`zdb apply`, `zdb schema`, `zdb query`, `zdb health`, `zdb compact`).
 * Zero external dependencies — Node 18+ built-in `fetch` + binary wire encoder for AdminIndexReq.
 */
import fs from "node:fs";
import path from "node:path";

const args = process.argv.slice(2);
const cmd = args[0] || "help";

function hasFlag(name) {
  const prefixes = name.length === 1 ? [`-${name}`, `--${name}`] : [`--${name}`];
  for (let i = 1; i < args.length; i++) {
    for (const p of prefixes) {
      if (args[i] === p || args[i].startsWith(`${p}=`)) return true;
    }
  }
  return false;
}

function getFlag(name, fallback = "") {
  const prefixes = name.length === 1 ? [`-${name}`, `--${name}`] : [`--${name}`];
  for (let i = 1; i < args.length; i++) {
    for (const p of prefixes) {
      if (args[i] === p && i + 1 < args.length) return args[i + 1];
      if (args[i].startsWith(`${p}=`)) return args[i].slice(p.length + 1);
    }
  }
  return fallback;
}

const baseUrl = (getFlag("url", process.env.ZDB_URL || "http://127.0.0.1:7654")).replace(/\/+$/, "");
let token = "";

function redactSecrets(text) {
  let out = String(text ?? "");
  if (token) {
    out = out.split(token).join("[REDACTED_TOKEN]");
  }
  out = out.replace(/Bearer\s+[A-Za-z0-9._~+/=-]+/gi, "Bearer [REDACTED_TOKEN]");
  out = out.replace(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, "[REDACTED_JWT]");
  return out;
}

function resolveToken() {
  const hasLegacyTokenFlag = hasFlag("token");
  if (hasLegacyTokenFlag) {
    process.stderr.write(
      "Warning: --token exposes bearer credentials in process arguments and shell history and is deprecated. " +
        "Use ZDB_TOKEN, --token-file <path>, or --token-stdin instead.\n",
    );
  }

  const tokenFile = getFlag("token-file", "");
  if (tokenFile) {
    const resolvedFile = path.resolve(tokenFile);
    let raw;
    try {
      raw = fs.readFileSync(resolvedFile, "utf8");
    } catch (err) {
      throw new Error(`Failed to read token file "${resolvedFile}": ${err.code || err.message}`);
    }
    const trimmed = raw.trim();
    if (!trimmed) {
      throw new Error(`Token file "${resolvedFile}" is empty`);
    }
    token = trimmed;
    return token;
  }

  if (hasFlag("token-stdin")) {
    const raw = fs.readFileSync(0, "utf8");
    const trimmed = raw.trim();
    if (!trimmed) {
      throw new Error("No token provided on stdin (--token-stdin)");
    }
    token = trimmed;
    return token;
  }

  if (process.env.ZDB_TOKEN) {
    token = process.env.ZDB_TOKEN.trim();
    return token;
  }

  if (hasLegacyTokenFlag) {
    token = getFlag("token", "").trim();
    return token;
  }

  token = "";
  return token;
}

function authHeaders(contentType = "application/json") {
  const h = {};
  if (contentType) h["Content-Type"] = contentType;
  if (token) h["Authorization"] = `Bearer ${token}`;
  return h;
}

function writeBytes(chunks, str) {
  const b = Buffer.from(str, "utf8");
  const len = Buffer.alloc(4);
  len.writeUInt32LE(b.length, 0);
  chunks.push(len, b);
}

function encodeAdminAddIndexFrame(idx, reqId = 1) {
  const chunks = [];
  chunks.push(Buffer.from([0])); // action = add
  const idBuf = Buffer.alloc(4);
  idBuf.writeUInt32LE(idx.id, 0);
  chunks.push(idBuf);
  writeBytes(chunks, idx.name);
  writeBytes(chunks, idx.collection_pattern);
  const kindMap = { scalar: 0, composite: 1, array_contains: 2, fulltext: 3 };
  const stateMap = { building: 0, ready: 1, dropping: 2 };
  const dirMap = { asc: 0, desc: 1 };
  const rawState = idx.state || "ready";
  if (!(rawState in stateMap)) {
    throw new Error(`Invalid index state "${rawState}" for index ${idx.name}; expected building|ready|dropping`);
  }
  chunks.push(Buffer.from([kindMap[idx.kind || "scalar"] ?? 0, stateMap[rawState]]));
  const maxArr = Buffer.alloc(4);
  maxArr.writeUInt32LE(idx.max_array_index_elements || 64, 0);
  chunks.push(maxArr);
  const fields = idx.fields || [];
  const fcount = Buffer.alloc(4);
  fcount.writeUInt32LE(fields.length, 0);
  chunks.push(fcount);
  for (const f of fields) {
    writeBytes(chunks, f.name);
    chunks.push(Buffer.from([dirMap[f.direction || "asc"] ?? 0]));
  }
  const payload = Buffer.concat(chunks);
  const hdr = Buffer.alloc(16);
  hdr.writeUInt16LE(0x5A44, 0); // magic
  hdr.writeUInt8(1, 2); // version
  hdr.writeUInt8(18, 3); // MsgType.admin_index_req
  hdr.writeUInt16LE(0, 4); // flags
  hdr.writeUInt16LE(0, 6); // reserved
  hdr.writeUInt32LE(reqId, 8);
  hdr.writeUInt32LE(payload.length, 12);
  return Buffer.concat([hdr, payload]);
}

async function cmdApply() {
  const filePath = getFlag("file", getFlag("f", "zdb.json"));
  const resolved = path.resolve(filePath);
  const cfg = JSON.parse(fs.readFileSync(resolved, "utf8"));
  console.log(`Applying ZDB declarative config: ${resolved} -> ${baseUrl}`);

  // 1. Dynamic Boundaries
  for (const b of cfg.boundaries || []) {
    const r = await fetch(`${baseUrl}/admin/boundaries`, {
      method: "POST",
      headers: authHeaders(),
      body: JSON.stringify(b),
    });
    const txt = await r.text();
    if (!r.ok) throw new Error(`Boundary ${b.pattern} failed (${r.status}): ${txt}`);
    console.log(`  [boundary]   ${b.pattern} -> OK`);
  }

  // 2. Secondary Indexes (via binary AdminIndexReq on /v1/rpc)
  let reqId = 100;
  for (const idx of cfg.indexes || []) {
    const frame = encodeAdminAddIndexFrame(idx, reqId++);
    const r = await fetch(`${baseUrl}/v1/rpc`, {
      method: "POST",
      headers: authHeaders("application/octet-stream"),
      body: frame,
    });
    const buf = Buffer.from(await r.arrayBuffer());
    if (!r.ok || buf.length < 16) throw new Error(`Index ${idx.name} failed (${r.status})`);
    const magic = buf.readUInt16LE(0);
    if (magic !== 0x5A44) throw new Error(`Index ${idx.name}: invalid wire magic 0x${magic.toString(16)}`);
    const msgType = buf.readUInt8(3);
    const respReqId = buf.readUInt32LE(8);
    if (respReqId !== reqId - 1) throw new Error(`Index ${idx.name}: mismatched request_id ${respReqId}`);
    if (msgType === 19) {
      console.log(`  [index]      #${idx.id} ${idx.name} (${idx.collection_pattern}) -> OK`);
    } else if (msgType === 255) {
      const code = buf.length >= 18 ? buf.readUInt16LE(16) : -1;
      let errMsg = "";
      if (buf.length >= 22) {
        const mlen = buf.readUInt32LE(18);
        if (buf.length >= 22 + mlen) {
          errMsg = buf.subarray(22, 22 + mlen).toString("utf8");
        }
      }
      throw new Error(`Index #${idx.id} ${idx.name} rejected by server (code=${code}): ${errMsg || "unknown error"}`);
    } else {
      throw new Error(`Index #${idx.id} ${idx.name}: unexpected response msgType=${msgType}`);
    }
  }

  // 3. RLS Policies
  for (const pol of cfg.rls || []) {
    const r = await fetch(`${baseUrl}/admin/rls`, {
      method: "POST",
      headers: authHeaders(),
      body: JSON.stringify(pol),
    });
    const txt = await r.text();
    if (!r.ok) throw new Error(`RLS ${pol.pattern} failed (${r.status}): ${txt}`);
    console.log(`  [rls]        ${pol.pattern} -> ${txt}`);
  }

  // 4. Memberships
  for (const m of cfg.memberships || []) {
    const r = await fetch(`${baseUrl}/admin/memberships`, {
      method: "POST",
      headers: authHeaders(),
      body: JSON.stringify(m),
    });
    const txt = await r.text();
    if (!r.ok) throw new Error(`Membership ${m.org_id}/${m.uid} failed (${r.status}): ${txt}`);
    console.log(`  [membership] ${m.org_id}/${m.uid} (${m.role || "member"}) -> ${txt}`);
  }

  console.log("Done.");
}

async function cmdSchema() {
  const r = await fetch(`${baseUrl}/admin/schema`, { headers: authHeaders(null) });
  if (!r.ok) throw new Error(`GET /admin/schema failed (${r.status}): ${await r.text()}`);
  console.log(JSON.stringify(await r.json(), null, 2));
}

async function cmdHealth() {
  const [hr, rdr] = await Promise.all([
    fetch(`${baseUrl}/healthz`),
    fetch(`${baseUrl}/readyz`),
  ]);
  if (!hr.ok || !rdr.ok) throw new Error(`Health check failed (healthz=${hr.status}, readyz=${rdr.status})`);
  const [h, rd] = await Promise.all([hr.json(), rdr.json()]);
  console.log(JSON.stringify({ healthz: h, readyz: rd }, null, 2));
}

async function cmdQuery() {
  const collection = args[1];
  if (!collection) throw new Error("Usage: zdb query <collection> [--order field:desc] [--limit N]");
  const orderFlag = getFlag("order", "");
  const order_by = orderFlag
    ? orderFlag.split(",").map((s) => {
        const [field, dir] = s.split(":");
        return { field, direction: dir === "desc" ? "desc" : "asc" };
      })
    : [];
  const limit = parseInt(getFlag("limit", "50"), 10);
  const r = await fetch(`${baseUrl}/admin/query`, {
    method: "POST",
    headers: authHeaders(),
    body: JSON.stringify({ collection, order_by, limit }),
  });
  if (!r.ok) throw new Error(`POST /admin/query failed (${r.status}): ${await r.text()}`);
  console.log(JSON.stringify(await r.json(), null, 2));
}

async function cmdCompact() {
  const r = await fetch(`${baseUrl}/admin/raft/compact`, {
    method: "POST",
    headers: authHeaders(),
  });
  if (!r.ok) throw new Error(`POST /admin/raft/compact failed (${r.status}): ${await r.text()}`);
  console.log(JSON.stringify(await r.json(), null, 2));
}

async function main() {
  if (cmd === "help" || cmd === "--help" || cmd === "-h") {
    console.log(`ZDB CLI
Usage:
  zdb apply -f zdb.json [--url http://127.0.0.1:7654] [--token-file <path> | --token-stdin]
  zdb schema            [--url ...] [--token-file <path> | --token-stdin]
  zdb health            [--url ...]
  zdb query <col>       [--order field:desc] [--limit 50] [--token-file <path> | --token-stdin]
  zdb compact           [--url ...] [--token-file <path> | --token-stdin]

Authentication:
  ZDB_TOKEN=<jwt>       Bearer token via environment variable (recommended)
  --token-file <path>   Read bearer token from a protected file
  --token-stdin         Read bearer token from standard input`);
    return;
  }

  resolveToken();

  if (cmd === "apply") await cmdApply();
  else if (cmd === "schema") await cmdSchema();
  else if (cmd === "health") await cmdHealth();
  else if (cmd === "query") await cmdQuery();
  else if (cmd === "compact") await cmdCompact();
  else {
    console.log(`ZDB CLI
Usage:
  zdb apply -f zdb.json [--url http://127.0.0.1:7654] [--token-file <path> | --token-stdin]
  zdb schema            [--url ...] [--token-file <path> | --token-stdin]
  zdb health            [--url ...]
  zdb query <col>       [--order field:desc] [--limit 50] [--token-file <path> | --token-stdin]
  zdb compact           [--url ...] [--token-file <path> | --token-stdin]

Authentication:
  ZDB_TOKEN=<jwt>       Bearer token via environment variable (recommended)
  --token-file <path>   Read bearer token from a protected file
  --token-stdin         Read bearer token from standard input`);
  }
}

main().catch((err) => {
  console.error(redactSecrets(err?.message || err));
  process.exit(1);
});
