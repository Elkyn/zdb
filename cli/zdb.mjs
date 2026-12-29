#!/usr/bin/env node
/**
 * ZDB Declarative CLI (`zdb dev`, `zdb dev-token`, `zdb plan`, `zdb apply`, `zdb index`, `zdb schema`, `zdb query`, `zdb health`, `zdb compact`, `zdb restore`).
 * Zero external dependencies — Node 22+ built-in `fetch`, `crypto`, `child_process`, and binary wire codec for AdminIndexReq.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { spawn, spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const args = process.argv.slice(2);
const cmd = args[0] || "help";

const INDEX_KIND_TO_CODE = { scalar: 0, composite: 1, array_contains: 2, fulltext: 3, vector: 4 };
const CODE_TO_INDEX_KIND = ["scalar", "composite", "array_contains", "fulltext", "vector"];
const VECTOR_METRIC_TO_CODE = { cosine: 0, l2: 1, dot: 2 };
const VALID_VECTOR_METRICS = new Set(["cosine", "l2", "dot"]);
const INDEX_STATE_TO_CODE = { building: 0, ready: 1, dropping: 2 };
const CODE_TO_INDEX_STATE = ["building", "ready", "dropping"];
const DIR_TO_CODE = { asc: 0, desc: 1 };
const CODE_TO_DIR = ["asc", "desc"];

function parseStrictInt(raw, flagName, min, max) {
  const s = String(raw ?? "").trim();
  if (!/^-?\d+$/.test(s)) {
    throw new Error(`Invalid ${flagName} "${raw}"; expected integer ${min}..${max}`);
  }
  const n = Number.parseInt(s, 10);
  if (!Number.isSafeInteger(n) || n < min || n > max) {
    throw new Error(`Invalid ${flagName} "${raw}"; expected integer ${min}..${max}`);
  }
  return n;
}

function parseVectorMetric(raw, flagName = "--metric") {
  const m = String(raw || "cosine").trim().toLowerCase();
  if (!VALID_VECTOR_METRICS.has(m)) {
    throw new Error(`Invalid ${flagName} "${raw}"; expected cosine|l2|dot`);
  }
  return m;
}

function hasFlag(name, argv = args) {
  const prefixes = name.length === 1 ? [`-${name}`, `--${name}`] : [`--${name}`];
  for (let i = 1; i < argv.length; i++) {
    for (const p of prefixes) {
      if (argv[i] === p || argv[i].startsWith(`${p}=`)) return true;
    }
  }
  return false;
}

function getFlag(name, fallback = "", argv = args) {
  const prefixes = name.length === 1 ? [`-${name}`, `--${name}`] : [`--${name}`];
  for (let i = 1; i < argv.length; i++) {
    for (const p of prefixes) {
      if (argv[i] === p && i + 1 < argv.length) return argv[i + 1];
      if (argv[i].startsWith(`${p}=`)) return argv[i].slice(p.length + 1);
    }
  }
  return fallback;
}

function collectPositionals(argv, startIndex, valueFlags) {
  const pos = [];
  for (let i = startIndex; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith("-")) {
      if (a.includes("=")) continue;
      const key = a.replace(/^-+/, "");
      if (valueFlags.has(key) && i + 1 < argv.length) {
        i++;
      }
      continue;
    }
    pos.push(a);
  }
  return pos;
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

function encodeAdminIndexFrame(action, idx, reqId = 1) {
  const chunks = [];
  chunks.push(Buffer.from([action]));
  const idBuf = Buffer.alloc(4);
  idBuf.writeUInt32LE(idx.id || 0, 0);
  chunks.push(idBuf);
  writeBytes(chunks, idx.name || "");
  writeBytes(chunks, idx.collection_pattern || "");
  const rawKind = idx.kind || "scalar";
  if (!(rawKind in INDEX_KIND_TO_CODE)) {
    throw new Error(`Invalid index kind "${rawKind}"; expected scalar|composite|array_contains|fulltext|vector`);
  }
  const rawState = idx.state || "ready";
  if (!(rawState in INDEX_STATE_TO_CODE)) {
    throw new Error(`Invalid index state "${rawState}"; expected building|ready|dropping`);
  }
  chunks.push(Buffer.from([INDEX_KIND_TO_CODE[rawKind], INDEX_STATE_TO_CODE[rawState]]));
  const maxArr = Buffer.alloc(4);
  maxArr.writeUInt32LE(idx.max_array_index_elements || 64, 0);
  chunks.push(maxArr);
  const fields = idx.fields || [];
  const fcount = Buffer.alloc(4);
  fcount.writeUInt32LE(fields.length, 0);
  chunks.push(fcount);
  for (const f of fields) {
    writeBytes(chunks, f.name);
    chunks.push(Buffer.from([DIR_TO_CODE[f.direction || "asc"] ?? 0]));
  }
  if (rawKind === "vector") {
    const dims = parseStrictInt(idx.dimensions ?? idx.dims ?? idx.vector_dims, "dimensions", 1, 4096);
    const metric = parseVectorMetric(idx.metric ?? idx.vector_metric ?? "cosine", "metric");
    const m =
      idx.m !== undefined || idx.vector_m !== undefined
        ? parseStrictInt(idx.m ?? idx.vector_m, "m", 4, 64)
        : 16;
    const efC =
      idx.ef_construction !== undefined || idx.vector_ef_construction !== undefined
        ? parseStrictInt(idx.ef_construction ?? idx.vector_ef_construction, "ef_construction", 16, 512)
        : 100;
    const vbuf = Buffer.alloc(9);
    vbuf.writeUInt32LE(dims, 0);
    vbuf.writeUInt8(VECTOR_METRIC_TO_CODE[metric], 4);
    vbuf.writeUInt16LE(m, 5);
    vbuf.writeUInt16LE(efC, 7);
    chunks.push(vbuf);
  }
  const payload = Buffer.concat(chunks);
  const hdr = Buffer.alloc(16);
  hdr.writeUInt16LE(0x5a44, 0); // magic
  hdr.writeUInt8(1, 2); // version
  hdr.writeUInt8(18, 3); // MsgType.admin_index_req
  hdr.writeUInt16LE(0, 4); // flags
  hdr.writeUInt16LE(0, 6); // reserved
  hdr.writeUInt32LE(reqId, 8);
  hdr.writeUInt32LE(payload.length, 12);
  return Buffer.concat([hdr, payload]);
}

function encodeAdminAddIndexFrame(idx, reqId = 1) {
  return encodeAdminIndexFrame(0, idx, reqId);
}

function decodeAdminIndexResp(buf, expectedReqId) {
  if (buf.length < 16) throw new Error("Truncated wire frame response");
  const magic = buf.readUInt16LE(0);
  if (magic !== 0x5a44) throw new Error(`Invalid wire magic 0x${magic.toString(16)}`);
  const msgType = buf.readUInt8(3);
  const respReqId = buf.readUInt32LE(8);
  if (respReqId !== expectedReqId) {
    throw new Error(`Mismatched request_id ${respReqId} (expected ${expectedReqId})`);
  }
  if (msgType === 255) {
    const code = buf.length >= 18 ? buf.readUInt16LE(16) : -1;
    let errMsg = "";
    if (buf.length >= 22) {
      const mlen = buf.readUInt32LE(18);
      if (buf.length >= 22 + mlen) {
        errMsg = buf.subarray(22, 22 + mlen).toString("utf8");
      }
    }
    throw new Error(`Server rejected request (code=${code}): ${errMsg || "unknown error"}`);
  }
  if (msgType !== 19) {
    throw new Error(`Unexpected response msgType=${msgType}`);
  }
  let pos = 16;
  if (pos + 5 > buf.length) throw new Error("Malformed AdminIndexResp payload");
  const ok = buf.readUInt8(pos) !== 0;
  pos += 1;
  const count = buf.readUInt32LE(pos);
  pos += 4;
  const indexes = [];
  for (let i = 0; i < count; i++) {
    const id = buf.readUInt32LE(pos);
    pos += 4;
    const nameLen = buf.readUInt32LE(pos);
    pos += 4;
    const name = buf.subarray(pos, pos + nameLen).toString("utf8");
    pos += nameLen;
    const patLen = buf.readUInt32LE(pos);
    pos += 4;
    const collection_pattern = buf.subarray(pos, pos + patLen).toString("utf8");
    pos += patLen;
    const kind = CODE_TO_INDEX_KIND[buf.readUInt8(pos++)] || "unknown";
    const state = CODE_TO_INDEX_STATE[buf.readUInt8(pos++)] || "unknown";
    const fcount = buf.readUInt32LE(pos);
    pos += 4;
    const fields = [];
    for (let j = 0; j < fcount; j++) {
      const flen = buf.readUInt32LE(pos);
      pos += 4;
      const fname = buf.subarray(pos, pos + flen).toString("utf8");
      pos += flen;
      const direction = CODE_TO_DIR[buf.readUInt8(pos++)] || "asc";
      fields.push({ name: fname, direction });
    }
    indexes.push({ id, name, collection_pattern, kind, state, fields });
  }
  return { ok, indexes };
}

async function sendAdminIndexReq(action, idx, reqId = 1) {
  const frame = encodeAdminIndexFrame(action, idx, reqId);
  const r = await fetch(`${baseUrl}/v1/rpc`, {
    method: "POST",
    headers: authHeaders("application/octet-stream"),
    body: frame,
  });
  const buf = Buffer.from(await r.arrayBuffer());
  if (!r.ok && buf.length < 16) {
    throw new Error(`POST /v1/rpc failed (${r.status})`);
  }
  return decodeAdminIndexResp(buf, reqId);
}

function resolveServerBinary() {
  const explicit = getFlag("server-bin", process.env.ZDB_SERVER_BIN || "");
  if (explicit) return path.resolve(explicit);

  const candidates = [
    path.resolve(__dirname, "..", "zig-out", "bin", "zdb-server"),
    path.resolve(process.cwd(), "zig-out", "bin", "zdb-server"),
  ];
  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  return "zdb-server";
}

function sanitizeIdentifier(str) {
  return str
    .replace(/[^a-zA-Z0-9]+/g, "_")
    .replace(/^_+|_+$/g, "")
    .toLowerCase();
}

function cmdDevToken() {
  if (hasFlag("help") || hasFlag("h")) {
    console.log(
      "Usage: zdb dev-token [--sub <uid>] [--role <role>] [--admin] [--iss <issuer>] [--aud <audience>] [--ttl <sec>] [--secret <secret>] [--claims <json>] [--json]",
    );
    return;
  }

  const sub = getFlag("sub", "alice");
  const role = getFlag("role", "admin");
  const isAdmin = hasFlag("admin");
  const iss = getFlag("iss", process.env.ZDB_JWT_ISSUER || "https://auth.zdb.local/");
  const aud = getFlag("aud", process.env.ZDB_JWT_AUDIENCE || "zdb-api");
  const ttlRaw = getFlag("ttl", "3600");
  const ttl = parseInt(ttlRaw, 10);
  if (!Number.isFinite(ttl) || ttl <= 0) {
    throw new Error(`Invalid --ttl "${ttlRaw}"; expected a positive integer (seconds)`);
  }
  const secret = getFlag(
    "secret",
    process.env.ZDB_JWT_HS256_SECRET || "zdb-local-dev-jwt-secret-change-in-prod-32b",
  );
  if (!secret) {
    throw new Error("JWT signing secret cannot be empty");
  }

  let extraClaims = {};
  const claimsRaw = getFlag("claims", "");
  if (claimsRaw) {
    let parsed;
    try {
      parsed = JSON.parse(claimsRaw);
    } catch (err) {
      throw new Error(`Invalid --claims JSON: ${err.message}`);
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new Error("--claims must be a JSON object");
    }
    extraClaims = parsed;
  }

  const now = Math.floor(Date.now() / 1000);
  const header = { alg: "HS256", typ: "JWT" };
  const payload = {
    sub,
    ...(role ? { role } : {}),
    ...(isAdmin ? { admin: true } : {}),
    iss,
    aud,
    iat: now,
    exp: now + ttl,
    ...extraClaims,
  };

  const b64url = (obj) => Buffer.from(JSON.stringify(obj), "utf8").toString("base64url");
  const signingInput = `${b64url(header)}.${b64url(payload)}`;
  const signature = crypto.createHmac("sha256", secret).update(signingInput).digest("base64url");
  const jwt = `${signingInput}.${signature}`;

  if (hasFlag("json")) {
    console.log(JSON.stringify({ token: jwt, header, payload }, null, 2));
  } else {
    console.log(jwt);
  }
}

function normalizeIndexFields(fields) {
  return (fields || []).map((f) => ({
    name: String(f?.name || ""),
    direction: String(f?.direction || "asc").toLowerCase() === "desc" ? "desc" : "asc",
  }));
}

function formatIndexFields(fields) {
  const norm = normalizeIndexFields(fields);
  return norm.length > 0 ? norm.map((f) => `${f.name}:${f.direction}`).join(", ") : "(fulltext)";
}

function indexFieldsEqual(a, b) {
  const na = normalizeIndexFields(a);
  const nb = normalizeIndexFields(b);
  if (na.length !== nb.length) return false;
  for (let i = 0; i < na.length; i++) {
    if (na[i].name !== nb[i].name || na[i].direction !== nb[i].direction) return false;
  }
  return true;
}

async function cmdPlan() {
  if (hasFlag("help") || hasFlag("h")) {
    console.log(
      "Usage: zdb plan [-f zdb.json] [--url http://127.0.0.1:7654] [--token-file <path> | --token-stdin] [--json]",
    );
    return;
  }

  const filePath = getFlag("file", getFlag("f", "zdb.json"));
  const resolved = path.resolve(filePath);
  const cfg = JSON.parse(fs.readFileSync(resolved, "utf8"));

  const r = await fetch(`${baseUrl}/admin/schema`, { headers: authHeaders(null) });
  if (!r.ok) throw new Error(`GET /admin/schema failed (${r.status}): ${await r.text()}`);
  const schema = await r.json();

  const liveBoundaries = Array.isArray(schema.boundaries) ? schema.boundaries : [];
  let liveIndexes = Array.isArray(schema.indexes) ? schema.indexes : null;
  if (liveIndexes === null) {
    try {
      const idxRes = await sendAdminIndexReq(3, {}, 201);
      liveIndexes = Array.isArray(idxRes.indexes) ? idxRes.indexes : [];
    } catch {
      liveIndexes = [];
    }
  }

  // 1. Diff Boundaries
  const boundaryDiffs = [];
  for (const b of cfg.boundaries || []) {
    const live = liveBoundaries.find((lb) => lb.pattern === b.pattern) || null;
    if (!live) {
      boundaryDiffs.push({
        action: "create",
        pattern: b.pattern,
        desired: b,
        live: null,
        changes: [],
      });
      continue;
    }
    const changes = [];
    if (b.partition_source !== undefined && (live.partition_source ?? "") !== b.partition_source) {
      changes.push(`partition_source: "${live.partition_source ?? ""}" -> "${b.partition_source}"`);
    }
    if (
      b.partition_is_literal !== undefined &&
      Boolean(live.partition_is_literal) !== Boolean(b.partition_is_literal)
    ) {
      changes.push(
        `partition_is_literal: ${Boolean(live.partition_is_literal)} -> ${Boolean(b.partition_is_literal)}`,
      );
    }
    if (b.bucket_count !== undefined && Number(live.bucket_count ?? 0) !== Number(b.bucket_count)) {
      changes.push(`bucket_count: ${Number(live.bucket_count ?? 0)} -> ${Number(b.bucket_count)}`);
    }
    boundaryDiffs.push({
      action: changes.length === 0 ? "unchanged" : "update",
      pattern: b.pattern,
      desired: b,
      live,
      changes,
    });
  }

  // 2. Diff Indexes
  const indexDiffs = [];
  for (const idx of cfg.indexes || []) {
    const live =
      liveIndexes.find((li) => idx.name && li.name === idx.name) ||
      liveIndexes.find((li) => Number(idx.id) > 0 && Number(li.id) === Number(idx.id)) ||
      null;
    if (!live) {
      indexDiffs.push({
        action: "create",
        id: idx.id ?? 0,
        name: idx.name || "",
        collection_pattern: idx.collection_pattern || "",
        desired: idx,
        live: null,
        changes: [],
      });
      continue;
    }
    const changes = [];
    if ((idx.collection_pattern || "") !== (live.collection_pattern || "")) {
      changes.push(`collection_pattern: "${live.collection_pattern || ""}" -> "${idx.collection_pattern || ""}"`);
    }
    const desiredKind = idx.kind || (normalizeIndexFields(idx.fields).length > 1 ? "composite" : "scalar");
    const liveKind = live.kind || "scalar";
    if (desiredKind !== liveKind) {
      changes.push(`kind: "${liveKind}" -> "${desiredKind}"`);
    }
    if (!indexFieldsEqual(idx.fields, live.fields)) {
      changes.push(`fields: [${formatIndexFields(live.fields)}] -> [${formatIndexFields(idx.fields)}]`);
    }
    if (desiredKind === "vector" && liveKind === "vector") {
      const desiredDims = Number(idx.dimensions ?? idx.dims ?? 0);
      const liveDims = Number(live.dimensions ?? 0);
      if (desiredDims > 0 && liveDims > 0 && desiredDims !== liveDims) {
        changes.push(`dimensions: ${liveDims} -> ${desiredDims}`);
      }
      const desiredMetric = String(idx.metric || "cosine").toLowerCase();
      const liveMetric = String(live.metric || "cosine").toLowerCase();
      if (desiredMetric !== liveMetric) {
        changes.push(`metric: "${liveMetric}" -> "${desiredMetric}"`);
      }
    }
    if (idx.name && live.name && idx.name !== live.name) {
      changes.push(`name: "${live.name}" -> "${idx.name}"`);
    }
    indexDiffs.push({
      action: changes.length === 0 ? "unchanged" : "update",
      id: live.id ?? idx.id ?? 0,
      name: idx.name || live.name || "",
      collection_pattern: idx.collection_pattern || live.collection_pattern || "",
      desired: idx,
      live,
      changes,
    });
  }

  // 3. RLS Policies (upserted on apply)
  const rlsOps = ["can_get", "can_list", "can_create", "can_update", "can_delete"];
  const rlsPlan = (cfg.rls || []).map((pol) => ({
    action: "upsert",
    pattern: pol.pattern || "",
    operations: rlsOps.filter((k) => pol[k] !== undefined && pol[k] !== ""),
    desired: pol,
  }));

  // 4. Memberships (upserted on apply)
  const membershipPlan = (cfg.memberships || []).map((m) => ({
    action: "upsert",
    org_id: m.org_id || "",
    uid: m.uid || "",
    role: m.role || "member",
    desired: m,
  }));

  const countBy = (arr, act) => arr.filter((x) => x.action === act).length;
  const createCount = countBy(boundaryDiffs, "create") + countBy(indexDiffs, "create");
  const updateCount = countBy(boundaryDiffs, "update") + countBy(indexDiffs, "update");
  const unchangedCount = countBy(boundaryDiffs, "unchanged") + countBy(indexDiffs, "unchanged");
  const upsertCount = rlsPlan.length + membershipPlan.length;

  const planResult = {
    file: resolved,
    url: baseUrl,
    security_version: schema.security_version ?? null,
    boundaries: boundaryDiffs,
    indexes: indexDiffs,
    rls: rlsPlan,
    memberships: membershipPlan,
    summary: {
      create: createCount,
      update: updateCount,
      unchanged: unchangedCount,
      upsert: upsertCount,
      has_changes: createCount + updateCount + upsertCount > 0,
    },
  };

  if (hasFlag("json")) {
    console.log(JSON.stringify(planResult, null, 2));
    return;
  }

  const symbol = (act) => (act === "create" ? "+ create   " : act === "update" ? "~ update   " : "= unchanged");

  console.log(`ZDB Declarative Plan (dry-run, zero mutations): ${resolved} -> ${baseUrl}`);

  if (boundaryDiffs.length > 0) {
    console.log("\nBoundaries:");
    for (const b of boundaryDiffs) {
      const detail =
        b.action === "update"
          ? ` (${b.changes.join("; ")})`
          : ` (partition: ${b.desired.partition_source ?? "default"})`;
      console.log(`  ${symbol(b.action)}  ${b.pattern}${detail}`);
    }
  }

  if (indexDiffs.length > 0) {
    console.log("\nSecondary Indexes:");
    for (const ix of indexDiffs) {
      const label = ix.id ? `#${ix.id} ${ix.name}` : ix.name || "(unnamed)";
      const kind = ix.desired.kind || (normalizeIndexFields(ix.desired.fields).length > 1 ? "composite" : "scalar");
      const kindLabel =
        kind === "vector"
          ? `vector(${ix.desired.dimensions ?? ix.desired.dims ?? "?"}, ${ix.desired.metric || "cosine"})`
          : kind;
      const detail =
        ix.action === "update"
          ? ` (${ix.changes.join("; ")})`
          : ` on ${ix.collection_pattern} [${kindLabel}: ${formatIndexFields(ix.desired.fields)}]`;
      console.log(`  ${symbol(ix.action)}  ${label}${detail}`);
    }
  }

  if (rlsPlan.length > 0) {
    console.log("\nRLS Policies (will upsert on apply):");
    for (const pol of rlsPlan) {
      console.log(`  ~ upsert     ${pol.pattern} (${pol.operations.join(", ") || "no ops"})`);
    }
  }

  if (membershipPlan.length > 0) {
    console.log("\nMemberships (will upsert on apply):");
    for (const m of membershipPlan) {
      console.log(`  ~ upsert     ${m.org_id}/${m.uid} (role: ${m.role})`);
    }
  }

  console.log(
    `\nPlan Summary: +${createCount} create, ~${updateCount} update, =${unchangedCount} unchanged, ~${upsertCount} upsert.`,
  );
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
    decodeAdminIndexResp(buf, reqId - 1);
    console.log(`  [index]      #${idx.id} ${idx.name} (${idx.collection_pattern}) -> OK`);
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

async function cmdIndex() {
  const sub = args[1] || "";
  if (sub === "list" || sub === "ls") {
    const res = await sendAdminIndexReq(3, {}, 201);
    if (hasFlag("json")) {
      console.log(JSON.stringify(res.indexes, null, 2));
      return;
    }
    if (res.indexes.length === 0) {
      console.log("No secondary indexes registered.");
      return;
    }
    console.log("ID\tSTATE\t\tKIND\t\tNAME\t\tCOLLECTION\t\tFIELDS");
    for (const idx of res.indexes) {
      const fstr = idx.fields.map((f) => `${f.name}:${f.direction}`).join(", ") || "(fulltext)";
      console.log(`${idx.id}\t${idx.state}\t\t${idx.kind}\t\t${idx.name}\t\t${idx.collection_pattern}\t\t${fstr}`);
    }
    return;
  }

  if (sub === "create" || sub === "add") {
    const valueFlags = new Set([
      "kind",
      "name",
      "id",
      "state",
      "url",
      "token",
      "token-file",
      "max-array-elements",
      "wait-timeout-ms",
      "dims",
      "dimensions",
      "metric",
      "m",
      "ef-construction",
    ]);
    const positionals = collectPositionals(args, 2, valueFlags);
    const collection = positionals[0];
    const fieldSpecs = positionals.slice(1);
    const explicitKind = getFlag("kind", "");

    if (!collection || (fieldSpecs.length === 0 && explicitKind !== "fulltext")) {
      throw new Error(
        "Usage: zdb index create <collection> <field[:asc|desc]...> [--kind scalar|composite|array_contains|fulltext|vector] [--dims <N>] [--metric cosine|l2|dot] [--m <4..64>] [--ef-construction <16..512>] [--name <name>] [--id <num>] [--online|--sync] [--wait] [--state building|ready]",
      );
    }

    const fields = fieldSpecs.map((spec) => {
      const [fname, dir] = spec.split(":");
      return { name: fname, direction: dir === "desc" ? "desc" : "asc" };
    });

    const kind = explicitKind || (fields.length > 1 ? "composite" : "scalar");
    if (!(kind in INDEX_KIND_TO_CODE)) {
      throw new Error(`Invalid index kind "${kind}"; expected scalar|composite|array_contains|fulltext|vector`);
    }
    const hasOnline = hasFlag("online");
    const hasSync = hasFlag("sync");
    const explicitState = getFlag("state", "");
    if (hasOnline && hasSync) {
      throw new Error("Cannot pass both --online and --sync");
    }
    const state = explicitState || (hasSync ? "ready" : "building");
    if (!(state in INDEX_STATE_TO_CODE)) {
      throw new Error(`Invalid index state "${state}"; expected building|ready|dropping`);
    }
    const maxArr = parseInt(getFlag("max-array-elements", "64"), 10);

    // Always send id = 0 unless explicitly specified so the server allocates IDs atomically.
    const rawIdFlag = getFlag("id", "");
    let id = 0;
    if (rawIdFlag !== "") {
      id = parseInt(rawIdFlag, 10);
      if (!Number.isFinite(id) || id < 0) {
        throw new Error(`Invalid --id "${rawIdFlag}"; expected non-negative integer (0 for server auto-allocation)`);
      }
    }

    const defaultName = `idx_${sanitizeIdentifier(collection)}_${fields.map((f) => sanitizeIdentifier(f.name)).join("_") || kind}`;
    const name = getFlag("name", defaultName);

    if (kind === "vector") {
      if (fields.length !== 1) {
        throw new Error("Vector index requires exactly 1 field (e.g. embedding)");
      }
      const rawDims = getFlag("dims", getFlag("dimensions", ""));
      if (!rawDims) {
        throw new Error("Vector index requires --dims <1..4096>");
      }
      const dimensions = parseStrictInt(rawDims, "--dims", 1, 4096);
      const metric = parseVectorMetric(getFlag("metric", "cosine"), "--metric");
      const rawM = getFlag("m", "");
      const vectorM = rawM !== "" ? parseStrictInt(rawM, "--m", 4, 64) : 16;
      const rawEfC = getFlag("ef-construction", "");
      const vectorEfConstruction = rawEfC !== "" ? parseStrictInt(rawEfC, "--ef-construction", 16, 512) : 100;

      const payload = {
        action: "create",
        ...(id > 0 ? { id } : {}),
        name,
        collection_pattern: collection,
        kind: "vector",
        state,
        fields,
        dimensions,
        metric,
        m: vectorM,
        ef_construction: vectorEfConstruction,
      };

      const r = await fetch(`${baseUrl}/admin/index`, {
        method: "POST",
        headers: authHeaders(),
        body: JSON.stringify(payload),
      });
      const txt = await r.text();
      if (!r.ok) throw new Error(`POST /admin/index failed (${r.status}): ${txt}`);
      let res = JSON.parse(txt);

      const findCreated = (indexes) =>
        (indexes || []).find(
          (x) => (res.id > 0 && x.id === res.id) || (name && x.name === name) || (id > 0 && x.id === id),
        );
      let created = findCreated(res.indexes);

      if (hasFlag("wait") && created && created.state === "building") {
        const timeoutMs = parseInt(getFlag("wait-timeout-ms", "30000"), 10);
        const deadline = Date.now() + (Number.isFinite(timeoutMs) && timeoutMs > 0 ? timeoutMs : 30000);
        while (created && created.state === "building") {
          if (Date.now() >= deadline) {
            throw new Error(`Timed out waiting for index #${created.id} "${created.name}" to become ready`);
          }
          await new Promise((resolve) => setTimeout(resolve, 100));
          const sr = await fetch(`${baseUrl}/admin/schema`, { headers: authHeaders(null) });
          if (!sr.ok) throw new Error(`GET /admin/schema failed (${sr.status}): ${await sr.text()}`);
          const schema = await sr.json();
          res = { ...res, indexes: Array.isArray(schema.indexes) ? schema.indexes : res.indexes };
          created = findCreated(res.indexes);
        }
      }

      const finalId = created?.id ?? res.id ?? id;
      const finalState = created?.state ?? state;
      if (hasFlag("json")) {
        console.log(JSON.stringify(res, null, 2));
      } else {
        console.log(
          `Created index #${finalId} "${name}" (vector dims=${dimensions} metric=${metric}, ${finalState}) on ${collection}`,
        );
      }
      return;
    }

    let res = await sendAdminIndexReq(
      0,
      {
        id,
        name,
        collection_pattern: collection,
        kind,
        state,
        max_array_index_elements: maxArr,
        fields,
      },
      203,
    );

    const findCreated = (indexes) =>
      indexes.find((x) => (name && x.name === name) || (id > 0 && x.id === id));
    let created = findCreated(res.indexes);

    if (hasFlag("wait") && created && created.state === "building") {
      const timeoutMs = parseInt(getFlag("wait-timeout-ms", "30000"), 10);
      const deadline = Date.now() + (Number.isFinite(timeoutMs) && timeoutMs > 0 ? timeoutMs : 30000);
      let pollReqId = 300;
      while (created && created.state === "building") {
        if (Date.now() >= deadline) {
          throw new Error(`Timed out waiting for index #${created.id} "${created.name}" to become ready`);
        }
        await new Promise((r) => setTimeout(r, 100));
        res = await sendAdminIndexReq(3, {}, pollReqId++);
        created = findCreated(res.indexes);
      }
    }

    const finalId = created?.id ?? id;
    const finalState = created?.state ?? state;
    if (hasFlag("json")) {
      console.log(JSON.stringify(res, null, 2));
    } else {
      console.log(`Created index #${finalId} "${name}" (${kind}, ${finalState}) on ${collection}`);
    }
    return;
  }

  if (sub === "drop" || sub === "delete" || sub === "rm") {
    const valueFlags = new Set(["url", "token", "token-file"]);
    const positionals = collectPositionals(args, 2, valueFlags);
    const id = parseInt(positionals[0] || "", 10);
    if (!Number.isFinite(id) || id <= 0) {
      throw new Error("Usage: zdb index drop <id>");
    }
    const res = await sendAdminIndexReq(2, { id }, 204);
    if (hasFlag("json")) {
      console.log(JSON.stringify(res, null, 2));
    } else {
      console.log(`Dropped index #${id}. Remaining indexes: ${res.indexes.length}`);
    }
    return;
  }

  throw new Error(
    `Unknown index subcommand "${sub}". Usage:\n` +
      `  zdb index create <collection> <fields...> [--kind scalar|composite|array_contains|fulltext|vector] [--dims <N>] [--metric cosine|l2|dot] [--m <4..64>] [--ef-construction <16..512>] [--name ...]\n` +
      `  zdb index list [--json]\n` +
      `  zdb index drop <id>`,
  );
}

async function cmdSchema() {
  const r = await fetch(`${baseUrl}/admin/schema`, { headers: authHeaders(null) });
  if (!r.ok) throw new Error(`GET /admin/schema failed (${r.status}): ${await r.text()}`);
  console.log(JSON.stringify(await r.json(), null, 2));
}

async function cmdHealth() {
  const [hr, rdr] = await Promise.all([fetch(`${baseUrl}/healthz`), fetch(`${baseUrl}/readyz`)]);
  if (!hr.ok || !rdr.ok) throw new Error(`Health check failed (healthz=${hr.status}, readyz=${rdr.status})`);
  const [h, rd] = await Promise.all([hr.json(), rdr.json()]);
  console.log(JSON.stringify({ healthz: h, readyz: rd }, null, 2));
}

async function cmdQuery() {
  if (hasFlag("help") || hasFlag("h")) {
    console.log(
      'Usage: zdb query <collection> [--order field:desc] [--limit N] [--vector-field <field> --vector "<json-array>" [--metric cosine|l2|dot] [--ef-search <N>] [--max-distance <F>]]',
    );
    return;
  }
  const valueFlags = new Set([
    "order",
    "limit",
    "url",
    "token",
    "token-file",
    "vector-field",
    "vector",
    "metric",
    "ef-search",
    "max-distance",
  ]);
  const positionals = collectPositionals(args, 1, valueFlags);
  const collection = positionals[0];
  if (!collection) {
    throw new Error(
      'Usage: zdb query <collection> [--order field:desc] [--limit N] [--vector-field <field> --vector "<json-array>" [--metric cosine|l2|dot] [--ef-search <N>] [--max-distance <F>]]',
    );
  }
  const orderFlag = getFlag("order", "");
  const order_by = orderFlag
    ? orderFlag.split(",").map((s) => {
        const [field, dir] = s.split(":");
        return { field, direction: dir === "desc" ? "desc" : "asc" };
      })
    : [];
  const limit = parseStrictInt(getFlag("limit", "50"), "--limit", 1, 100000);

  const vectorField = getFlag("vector-field", "");
  const vectorRaw = getFlag("vector", "");
  const metricRaw = getFlag("metric", "");
  const efSearchRaw = getFlag("ef-search", "");
  const maxDistanceRaw = getFlag("max-distance", "");

  if ((vectorField && !vectorRaw) || (!vectorField && vectorRaw)) {
    throw new Error('Vector search requires both --vector-field <field> and --vector "<json-array>"');
  }
  if (!vectorField && (metricRaw || efSearchRaw || maxDistanceRaw)) {
    throw new Error("--metric, --ef-search, and --max-distance require --vector-field and --vector");
  }

  let vector = undefined;
  if (vectorField && vectorRaw) {
    let parsedVec;
    try {
      parsedVec = JSON.parse(vectorRaw);
    } catch (err) {
      throw new Error(`Invalid --vector JSON array: ${err.message}`);
    }
    if (!Array.isArray(parsedVec) || parsedVec.length === 0 || parsedVec.length > 4096) {
      throw new Error("--vector must be a non-empty JSON array of 1..4096 finite numbers");
    }
    for (let i = 0; i < parsedVec.length; i++) {
      if (typeof parsedVec[i] !== "number" || !Number.isFinite(parsedVec[i])) {
        throw new Error(`Invalid --vector element at index ${i}; expected finite number`);
      }
    }
    vector = { field: vectorField, values: parsedVec };
    if (metricRaw) {
      vector.metric = parseVectorMetric(metricRaw, "--metric");
    }
    if (efSearchRaw) {
      vector.ef_search = parseStrictInt(efSearchRaw, "--ef-search", 0, 1024);
    }
    if (maxDistanceRaw) {
      const md = Number(maxDistanceRaw);
      if (maxDistanceRaw.trim() === "" || !Number.isFinite(md)) {
        throw new Error(`Invalid --max-distance "${maxDistanceRaw}"; expected finite number`);
      }
      vector.max_distance = md;
    }
  }

  const body = { collection, limit };
  if (order_by.length > 0) body.order_by = order_by;
  if (vector) body.vector = vector;

  const r = await fetch(`${baseUrl}/admin/query`, {
    method: "POST",
    headers: authHeaders(),
    body: JSON.stringify(body),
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

function cmdRestore() {
  const valueFlags = new Set([
    "data-dir",
    "archive-endpoint",
    "archive-bucket",
    "signing-key",
    "node-id",
    "target-time",
    "target-seq",
    "server-bin",
  ]);
  const positionals = collectPositionals(args, 1, valueFlags);
  const backupTarget = positionals[0];
  const wantsHelp = hasFlag("help") || hasFlag("h");
  if (!backupTarget || wantsHelp) {
    console.log(
      "Usage: zdb restore <backup-id-or-path> [--data-dir ./zdb_data] [--archive-endpoint <url|dir>] [--archive-bucket zdb-backups] [--signing-key <key>] [--node-id <id>] [--target-time <iso8601|unix-sec|unix-ns>] [--target-seq <u64>] [--replay-wal] [--server-bin <path>]",
    );
    if (!backupTarget && !wantsHelp) process.exit(1);
    return;
  }

  const bin = resolveServerBinary();
  const childArgs = ["restore", backupTarget];
  const dataDir = getFlag("data-dir", "");
  if (dataDir) childArgs.push("--data-dir", dataDir);
  const archiveEndpoint = getFlag("archive-endpoint", "");
  if (archiveEndpoint) childArgs.push("--archive-endpoint", archiveEndpoint);
  const archiveBucket = getFlag("archive-bucket", "");
  if (archiveBucket) childArgs.push("--archive-bucket", archiveBucket);
  const signingKey = getFlag("signing-key", "");
  if (signingKey) childArgs.push("--signing-key", signingKey);
  const nodeId = getFlag("node-id", "");
  if (nodeId) childArgs.push("--node-id", nodeId);
  const targetTime = getFlag("target-time", "");
  if (targetTime) childArgs.push("--target-time", targetTime);
  const targetSeq = getFlag("target-seq", "");
  if (targetSeq) childArgs.push("--target-seq", targetSeq);
  const replayWalEq = args.slice(1).find((a) => a.startsWith("--replay-wal="));
  if (replayWalEq) {
    childArgs.push(replayWalEq);
  } else if (hasFlag("replay-wal")) {
    childArgs.push("--replay-wal");
  }

  const res = spawnSync(bin, childArgs, { stdio: "inherit" });
  if (res.error) {
    throw new Error(
      `Failed to invoke "${bin}": ${res.error.message}. Build the server first with \`zig build server\` or pass --server-bin.`,
    );
  }
  process.exit(res.status ?? 1);
}

function cmdDev() {
  const bin = resolveServerBinary();
  const listen = getFlag("listen", "127.0.0.1:7654");
  const dataDir = getFlag("data-dir", "./zdb_data");
  const extraScan = getFlag("unindexed-scan-threshold", "");

  const childArgs = ["--dev", `--listen=${listen}`, `--data-dir=${dataDir}`];
  if (extraScan) childArgs.push(`--unindexed-scan-threshold=${extraScan}`);

  const displayHost = listen.startsWith("0.0.0.0:") ? `127.0.0.1:${listen.slice(8)}` : listen;
  console.log(`Starting ZDB dev server (${bin})...`);
  console.log(`Studio UI: http://${displayHost}/studio`);

  const child = spawn(bin, childArgs, { stdio: "inherit" });
  child.on("error", (err) => {
    console.error(
      `Failed to start "${bin}": ${err.message}. Build the server first with \`zig build server\` or pass --server-bin.`,
    );
    process.exit(1);
  });
  const forward = (sig) => {
    if (!child.killed) child.kill(sig);
  };
  process.on("SIGINT", () => forward("SIGINT"));
  process.on("SIGTERM", () => forward("SIGTERM"));
  child.on("exit", (code) => process.exit(code ?? 0));
}

function printHelp() {
  console.log(`ZDB CLI — Manage ZDB clusters, indexes, schemas, backups, and local dev

Usage:
  zdb dev               [--listen 127.0.0.1:7654] [--data-dir ./zdb_data] [--server-bin <path>]
  zdb dev-token         [--sub <uid>] [--role <role>] [--admin] [--iss <issuer>] [--aud <audience>]
                        [--ttl <sec>] [--secret <secret>] [--claims <json>] [--json]
  zdb plan -f zdb.json  [--url http://127.0.0.1:7654] [--token-file <path> | --token-stdin] [--json]
  zdb apply -f zdb.json [--url http://127.0.0.1:7654] [--token-file <path> | --token-stdin]
  zdb index create <collection> <fields...> [--kind scalar|composite|array_contains|fulltext|vector]
                        [--dims <N>] [--metric cosine|l2|dot] [--m <4..64>] [--ef-construction <16..512>]
                        [--name <name>] [--id <num>] [--online|--sync] [--wait] [--state building|ready]
  zdb index list        [--json] [--url ...]
  zdb index drop <id>   [--url ...]
  zdb schema            [--url ...] [--token-file <path> | --token-stdin]
  zdb health            [--url ...]
  zdb query <col>       [--order field:desc] [--limit 50]
                        [--vector-field <field> --vector "<json-array>" [--metric cosine|l2|dot] [--ef-search <N>] [--max-distance <F>]]
                        [--token-file <path> | --token-stdin]
  zdb compact           [--url ...] [--token-file <path> | --token-stdin]
  zdb restore <backup>  [--data-dir ./zdb_data] [--archive-endpoint <url|dir>] [--archive-bucket <name>]
                        [--node-id <id>] [--target-time <iso8601|unix-sec|unix-ns>] [--target-seq <u64>] [--replay-wal]

Point-In-Time Recovery (PITR) Restore Options:
  --node-id <id>        Override WAL archive source node ID (default: auto-derived from backup descriptor)
  --target-time <ts>    UTC ISO-8601 (YYYY-MM-DDTHH:MM:SS[.fff]Z), Unix sec, or Unix ns (>1e15); implies --replay-wal
  --target-seq <u64>    Replay archived WAL up to sequence number (inclusive); implies --replay-wal
  --replay-wal          Replay all archived WAL segments after restoring the base backup snapshot

Authentication:
  ZDB_TOKEN=<jwt>       Bearer token via environment variable (recommended)
  --token-file <path>   Read bearer token from a protected file
  --token-stdin         Read bearer token from standard input

Examples:
  zdb dev
  export ZDB_TOKEN=$(zdb dev-token --sub alice --role admin --admin)
  zdb plan -f docs/snippets/rls_example.json --url http://127.0.0.1:7654
  zdb index create '/orgs/\$orgId/posts/\$postId' status score:desc --kind composite --name posts_status_score
  zdb index create '/orgs/\$orgId/docs/\$id' embedding --kind vector --dims 384 --metric cosine --m 16 --ef-construction 100 --wait
  zdb index list
  zdb query /orgs/acme/docs --vector-field embedding --vector "[0.1,-0.2,0.3]" --metric cosine --ef-search 64 --max-distance 0.4 --limit 10
  zdb restore auto-1-1735300000-1 --data-dir ./zdb_data --archive-endpoint http://127.0.0.1:9000
  zdb restore auto-1-1735300000-1 --data-dir ./zdb_data --target-time 2026-12-27T18:00:00Z
  zdb restore auto-1-1735300000-1 --data-dir ./zdb_data --target-seq 4200 --replay-wal`);
}

async function main() {
  if (cmd === "help" || cmd === "--help" || cmd === "-h") {
    printHelp();
    return;
  }

  if (cmd === "dev") {
    cmdDev();
    return;
  }

  if (cmd === "dev-token") {
    cmdDevToken();
    return;
  }

  if (cmd === "restore") {
    cmdRestore();
    return;
  }

  resolveToken();

  if (cmd === "apply") await cmdApply();
  else if (cmd === "plan") await cmdPlan();
  else if (cmd === "index") await cmdIndex();
  else if (cmd === "schema") await cmdSchema();
  else if (cmd === "health") await cmdHealth();
  else if (cmd === "query") await cmdQuery();
  else if (cmd === "compact") await cmdCompact();
  else {
    console.error(`Unknown command: ${cmd}`);
    console.error("Run 'zdb --help' for usage.");
    process.exit(1);
  }
}

main().catch((err) => {
  console.error(redactSecrets(err?.message || err));
  process.exit(1);
});
