"use strict";

const state = {
  tab: "explorer",
  items: [],
  groups: null,
  selectedPath: null,
  selectedGeneration: null,
  selectedRevision: null,
  boundaries: [],
  collections: [],
  indexes: [],
  schemas: [],
  filters: [],
  pageCursor: null,
  nextCursor: null,
  pageNum: 1,
  suggestedIndex: null,
  lastExplain: null,
  lastQueryBody: null,
  lastQueryError: null,
  metricsRefreshTimer: null,
  latHistory: [],
  liveEvents: [],
};

// WebSocket v1 Binary Wire Protocol State
const WS_MAGIC = 0x5A44;
const WS_VERSION = 1;
const WS_HEADER_SIZE = 16;
const MSG = {
  AUTH_REQ: 1,
  AUTH_RESP: 2,
  SUBSCRIBE_REQ: 9,
  SUBSCRIBE_ACK: 10,
  SUBSCRIBE_DELTA: 11,
  SUBSCRIBE_RESYNC: 12,
  UNSUBSCRIBE_REQ: 13,
  PING: 22,
  PONG: 23,
  ERROR_RESP: 255,
};
const CHANGE_OP_NAMES = ["INSERT", "UPDATE", "DELETE", "VIEW_EXIT", "VIEW_INVALIDATE"];

const wsState = {
  enabled: false,
  socket: null,
  connected: false,
  subscribedPath: null,
  subscriptionId: null,
  reqId: 1,
  eventCount: 0,
  reconnectAttempt: 0,
  reconnectTimer: null,
  pingTimer: null,
  refreshDebounce: null,
};

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8");

// Restore token from sessionStorage
const savedTok = sessionStorage.getItem("zdb_studio_jwt");
if (savedTok) document.getElementById("tokenInput").value = savedTok;

function saveToken() {
  sessionStorage.setItem("zdb_studio_jwt", document.getElementById("tokenInput").value.trim());
  toast("Bearer token updated", "ok");
  if (wsState.enabled) {
    reconnectLiveWs();
  }
  refreshAll(true);
}

function toast(msg, kind = "ok") {
  const wrap = document.getElementById("toasts");
  const el = document.createElement("div");
  el.className = "toast " + kind;
  el.textContent = msg;
  wrap.appendChild(el);
  setTimeout(() => el.remove(), 3400);
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
  }[c]));
}

function authHeaders(contentType = "application/json") {
  const h = { "X-ZDB-Studio": "1" };
  if (contentType) h["Content-Type"] = contentType;
  const t = document.getElementById("tokenInput").value.trim();
  if (t) h["Authorization"] = "Bearer " + t;
  return h;
}

async function apiJson(url, opts = {}) {
  const t0 = performance.now();
  try {
    const r = await fetch(url, opts);
    const rttMs = performance.now() - t0;
    const txt = await r.text();
    let data;
    try { data = JSON.parse(txt); } catch { data = { raw: txt }; }
    return { ok: r.ok, status: r.status, data, rttMs };
  } catch (err) {
    return { ok: false, status: 0, data: { error: "network_error", message: String(err && err.message ? err.message : err) }, rttMs: performance.now() - t0 };
  }
}

function switchTab(tab) {
  state.tab = tab;
  document.querySelectorAll(".nav-btn").forEach((b) => b.classList.toggle("active", b.dataset.tab === tab));
  document.querySelectorAll(".view").forEach((v) => v.classList.toggle("active", v.id === "view-" + tab));
  if (tab === "cluster") {
    renderSparkline();
    refreshAll(false);
  }
  syncMetricsAutoRefresh();
}

function toggleDrawer(drawerId, btnId) {
  const d = document.getElementById(drawerId);
  const open = !d.classList.contains("open");
  d.classList.toggle("open", open);
  if (btnId) {
    const b = document.getElementById(btnId);
    if (b) b.classList.toggle("active-toggle", open);
  }
  if (drawerId === "sdkDrawer" && open) updateSdkSnippets();
}

function renderPatternTokens(pat) {
  const s = String(pat || "");
  return '<div class="pat-tokens">' + s.split("/").filter(Boolean).map((seg) =>
    `<span class="tok-sep">/</span><span class="${seg.startsWith("$") ? "tok-param" : "tok-lit"}">${escapeHtml(seg)}</span>`
  ).join("") + "</div>";
}

function patternToDefaultCollection(pat) {
  const segs = String(pat || "").split("/").filter(Boolean);
  if (segs.length < 2) return "/";
  const parent = segs.slice(0, segs.length - 1);
  return "/" + parent.map((s) => {
    if (!s.startsWith("$")) return s;
    if (s.toLowerCase().includes("ws")) return "demo";
    return "acme";
  }).join("/");
}

function parentCollectionOf(docPath) {
  const segs = String(docPath || "").split("/").filter(Boolean);
  if (segs.length <= 1) return "/";
  return "/" + segs.slice(0, segs.length - 1).join("/");
}

/* ===========================
   Lossless Typed JSON Helpers
   =========================== */

function detectTypedEnvelope(v) {
  if (!v || typeof v !== "object" || Array.isArray(v)) return null;
  const keys = Object.keys(v);
  if (keys.length !== 1) return null;
  const k = keys[0];
  if (k === "$ts" && (typeof v.$ts === "number" || typeof v.$ts === "string")) {
    return { kind: "ts", raw: v.$ts };
  }
  if (k === "$ref" && typeof v.$ref === "string") {
    return { kind: "ref", path: v.$ref };
  }
  if (k === "$bytes" && typeof v.$bytes === "string") {
    return { kind: "bytes", b64: v.$bytes };
  }
  if (k === "$i64" && (typeof v.$i64 === "string" || typeof v.$i64 === "number")) {
    return { kind: "i64", val: String(v.$i64) };
  }
  if (k === "$f64" && (typeof v.$f64 === "number" || typeof v.$f64 === "string")) {
    return { kind: "f64", raw: v.$f64 };
  }
  return null;
}

function formatTsInfo(raw) {
  const rawStr = String(raw).trim();
  let ms = NaN;
  if (typeof raw === "string" && /^-?\d+$/.test(rawStr)) {
    try {
      const bi = BigInt(rawStr);
      const absBi = bi < 0n ? -bi : bi;
      if (absBi > 100000000000000000n) {
        ms = Number(bi / 1000000n);
      } else if (absBi > 100000000000000n) {
        ms = Number(bi / 1000n);
      } else {
        ms = Number(bi);
      }
    } catch {
      ms = NaN;
    }
  } else {
    const num = Number(raw);
    if (Number.isFinite(num)) {
      if (Math.abs(num) > 1e17) ms = Math.trunc(num / 1e6);
      else if (Math.abs(num) > 1e14) ms = Math.trunc(num / 1000);
      else ms = num;
    }
  }
  if (!Number.isFinite(ms) || Math.abs(ms) > 8.64e15) {
    return { short: rawStr, iso: rawStr };
  }
  const d = new Date(ms);
  if (Number.isNaN(d.getTime())) return { short: rawStr, iso: rawStr };
  const iso = d.toISOString();
  return { short: iso.slice(0, 16).replace("T", " "), iso };
}

function base64DecodedLen(b64) {
  const clean = String(b64).replace(/\s+/g, "");
  if (!clean.length) return 0;
  let pad = 0;
  if (clean.endsWith("==")) pad = 2;
  else if (clean.endsWith("=")) pad = 1;
  return Math.max(0, Math.floor((clean.length * 3) / 4) - pad);
}

function renderValueInlineHtml(v) {
  const env = detectTypedEnvelope(v);
  if (env) {
    if (env.kind === "ts") {
      const info = formatTsInfo(env.raw);
      return `<span class="typed-chip typed-ts" title="Timestamp (${escapeHtml(String(env.raw))}) · ${escapeHtml(info.iso)}">$ts ${escapeHtml(info.short)}</span>`;
    }
    if (env.kind === "ref") {
      return `<button type="button" class="typed-chip typed-ref" data-ref-path="${escapeHtml(env.path)}" title="Jump to referenced document ${escapeHtml(env.path)}">↗ ${escapeHtml(env.path)}</button>`;
    }
    if (env.kind === "bytes") {
      const blen = base64DecodedLen(env.b64);
      const preview = env.b64.length > 24 ? env.b64.slice(0, 24) + "…" : env.b64;
      return `<span class="typed-chip typed-bytes" title="Bytes base64: ${escapeHtml(preview)}">$bytes · ${blen} B</span>`;
    }
    if (env.kind === "i64") {
      return `<span class="typed-chip typed-i64" title="Exact 64-bit integer: ${escapeHtml(env.val)}">$i64 ${escapeHtml(env.val)}</span>`;
    }
    if (env.kind === "f64") {
      const rawStr = String(env.raw);
      const num = Number(env.raw);
      const disp = Number.isFinite(num) && Number.isInteger(num) && !rawStr.includes(".") && !rawStr.includes("e") && !rawStr.includes("E")
        ? rawStr + ".0"
        : rawStr;
      return `<span class="typed-chip typed-f64" title="Exact 64-bit float: ${escapeHtml(disp)}">$f64 ${escapeHtml(disp)}</span>`;
    }
  }
  if (v === null) return `<span class="kv-v" style="color:var(--dim)">null</span>`;
  if (typeof v === "boolean") return `<span class="kv-v" style="color:#fbbf24">${v ? "true" : "false"}</span>`;
  if (typeof v === "number") return `<span class="kv-v" style="color:#a5b4fc">${escapeHtml(String(v))}</span>`;
  if (typeof v === "string") {
    const s = v.length > 44 ? v.slice(0, 44) + "…" : v;
    return `<span class="kv-v">"${escapeHtml(s)}"</span>`;
  }
  if (Array.isArray(v)) {
    const s = JSON.stringify(v);
    const short = s.length > 42 ? s.slice(0, 42) + "…" : s;
    return `<span class="kv-v" style="color:var(--muted)">${escapeHtml(short)}</span>`;
  }
  const s = JSON.stringify(v);
  const short = s.length > 42 ? s.slice(0, 42) + "…" : s;
  return `<span class="kv-v" style="color:var(--muted)">${escapeHtml(short)}</span>`;
}

function renderDocPreviewHtml(val) {
  if (!val || typeof val !== "object" || Array.isArray(val) || detectTypedEnvelope(val)) {
    return `<div class="doc-preview">${renderValueInlineHtml(val)}</div>`;
  }
  const entries = Object.entries(val);
  if (entries.length === 0) return `<div class="doc-preview"><span style="color:var(--dim)">{}</span></div>`;
  const maxShow = 6;
  let html = '<div class="doc-preview">';
  for (let i = 0; i < Math.min(entries.length, maxShow); i++) {
    const [k, v] = entries[i];
    html += `<span class="kv-pair"><span class="kv-k">${escapeHtml(k)}:</span>${renderValueInlineHtml(v)}</span>`;
  }
  if (entries.length > maxShow) {
    html += `<span style="color:var(--dim);font-size:11px">+${entries.length - maxShow} more</span>`;
  }
  html += "</div>";
  return html;
}

function insertTypedValue(kind) {
  const ta = document.getElementById("mBody");
  const curCol = (document.getElementById("qCol").value.trim() || "/notes").replace(/\/+$/, "");
  let snippet = "";
  if (kind === "ts") snippet = `{"$ts": ${Date.now()}}`;
  else if (kind === "ref") snippet = `{"$ref": "${curCol}/doc-1"}`;
  else if (kind === "bytes") snippet = `{"$bytes": "aGVsbG8="}`;
  else if (kind === "i64") snippet = `{"$i64": "9007199254740993"}`;
  else if (kind === "f64") snippet = `{"$f64": 5.0}`;
  if (!snippet) return;

  const start = ta.selectionStart ?? ta.value.length;
  const end = ta.selectionEnd ?? ta.value.length;
  const before = ta.value.slice(0, start);
  const after = ta.value.slice(end);
  ta.value = before + snippet + after;
  ta.focus();
  ta.selectionStart = start;
  ta.selectionEnd = start + snippet.length;
}

async function navigateToRef(refPath) {
  if (!refPath || !refPath.startsWith("/")) return;
  const col = parentCollectionOf(refPath);
  document.getElementById("qCol").value = col;
  state.filters = [];
  renderFilters();
  document.getElementById("qFtField").value = "";
  document.getElementById("qFtText").value = "";
  state.selectedPath = refPath;
  renderSidebarCollections();
  if (wsState.enabled && wsState.connected) {
    subscribeActiveCollection();
  }
  await runQuery(true);
  const found = state.items.find((it) => it.path === refPath);
  if (found) {
    selectDoc(found, true);
    toast(`Opened ref ${refPath}`, "ok");
  } else {
    document.getElementById("mPath").value = refPath;
    state.selectedGeneration = null;
    state.selectedRevision = null;
    document.getElementById("inspMeta").textContent = `Ref target ${refPath} (not in current page)`;
    updateCasBadge();
    toast(`Navigated to ${col} (ref target not on page 1)`, "warn");
  }
}

/* ===========================
   Query Builder & Filters
   =========================== */

function addFilterRow(field = "", op = "==", rawVal = "") {
  state.filters.push({ field, op, rawVal });
  renderFilters();
  updateSdkSnippets();
}

function removeFilterRow(idx) {
  state.filters.splice(idx, 1);
  renderFilters();
  updateSdkSnippets();
}

function clearAllFilters() {
  state.filters = [];
  renderFilters();
  updateSdkSnippets();
}

function parseFilterValue(raw, op) {
  if (op === "startsWith") {
    return String(raw ?? "");
  }
  const s = String(raw ?? "").trim();
  if (op === "exists") {
    const low = s.toLowerCase();
    if (low === "false" || low === "0") return false;
    return true;
  }
  if (op === "in" || op === "not-in" || op === "array-contains-any") {
    if (s.startsWith("[")) {
      try {
        const parsed = JSON.parse(s);
        if (Array.isArray(parsed)) return parsed;
      } catch { /* fall through */ }
    }
    if (!s) return [];
    return s.split(",").map((part) => parseScalarValue(part.trim()));
  }
  return parseScalarValue(s);
}

function parseScalarValue(s) {
  if (s === "") return "";
  if (s === "true") return true;
  if (s === "false") return false;
  if (s === "null") return null;
  if (/^-?\d+(\.\d+)?([eE][+-]?\d+)?$/.test(s)) {
    const n = Number(s);
    if (Number.isFinite(n)) return n;
  }
  if ((s.startsWith("{") && s.endsWith("}")) || (s.startsWith("[") && s.endsWith("]")) || (s.startsWith('"') && s.endsWith('"'))) {
    try { return JSON.parse(s); } catch { /* treat as plain string */ }
  }
  return s;
}

function renderFilters() {
  const wrap = document.getElementById("filtersWrap");
  if (state.filters.length === 0) {
    wrap.classList.remove("open");
    wrap.innerHTML = "";
    return;
  }
  wrap.classList.add("open");
  const ops = [
    "==",
    "!=",
    "<",
    "<=",
    ">",
    ">=",
    "in",
    "not-in",
    "array_contains",
    "array-contains-any",
    "startsWith",
    "exists",
  ];
  wrap.innerHTML = state.filters.map((f, idx) => `
    <div class="filter-row" data-filter-idx="${idx}">
      <span style="font-size:11px;font-family:var(--mono);color:var(--brand-2);width:42px">${idx === 0 ? "WHERE" : "AND"}</span>
      <input type="text" data-f-part="field" value="${escapeHtml(f.field)}" placeholder="field (e.g. status)" style="width:165px;font-family:var(--mono)" />
      <select data-f-part="op" style="width:154px;font-family:var(--mono)">
        ${ops.map((o) => `<option value="${escapeHtml(o)}" ${f.op === o ? "selected" : ""}>${escapeHtml(o)}</option>`).join("")}
      </select>
      <input type="text" data-f-part="rawVal" value="${escapeHtml(f.rawVal)}" placeholder='value (e.g. active, 42, true, ["a","b"])' style="flex:1;min-width:190px;font-family:var(--mono)" />
      <button type="button" class="btn btn-ghost btn-xs" data-remove-filter="${idx}" title="Remove filter">×</button>
    </div>
  `).join("") + `
    <div style="display:flex;justify-content:space-between;align-items:center;margin-top:2px">
      <span style="font-size:11px;color:var(--dim)"><code>startsWith</code> keeps raw strings, <code>exists</code> parses boolean, <code>in</code>/<code>not-in</code>/<code>array-contains-any</code> accept JSON or comma lists.</span>
      <button type="button" class="btn btn-ghost btn-xs" data-action="clearAllFilters">Clear all</button>
    </div>
  `;
}

/* ===========================
   RLS Simulator ("Test As")
   =========================== */

function getImpersonateSpec(strictValidate = false) {
  const enabled = document.getElementById("rlsSimEnabled").checked;
  if (!enabled) return null;
  const uid = document.getElementById("rlsSimUid").value.trim();
  const rolesRaw = document.getElementById("rlsSimRoles").value.trim();
  const roles = rolesRaw ? rolesRaw.split(",").map((r) => r.trim()).filter(Boolean) : [];
  const claimsRaw = document.getElementById("rlsSimClaims").value.trim();
  let claims = {};
  if (claimsRaw) {
    try {
      const parsed = JSON.parse(claimsRaw);
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        if (strictValidate) throw new Error("Claims must be a JSON object");
      } else {
        claims = parsed;
      }
    } catch (e) {
      if (strictValidate) throw new Error("Invalid claims JSON: " + e.message);
    }
  }
  return { uid, roles, claims };
}

function updateRlsBanner() {
  const enabled = document.getElementById("rlsSimEnabled").checked;
  const banner = document.getElementById("rlsSimBanner");
  const btn = document.getElementById("rlsSimToggleBtn");
  if (!enabled) {
    banner.classList.remove("open");
    btn.classList.remove("btn-purple");
    btn.classList.add("btn-ghost");
    btn.textContent = "⛨ Test As (RLS)";
    return;
  }
  const uid = document.getElementById("rlsSimUid").value.trim() || "(anonymous)";
  const roles = document.getElementById("rlsSimRoles").value.trim() || "none";
  const claims = document.getElementById("rlsSimClaims").value.trim();
  banner.classList.add("open");
  btn.classList.remove("btn-ghost");
  btn.classList.add("btn-purple");
  btn.textContent = `⛨ As: ${uid}`;
  document.getElementById("rlsSimBannerText").innerHTML = `
    <strong>⛨ Simulating RLS as</strong>
    <code>uid=${escapeHtml(uid)}</code>
    <span>(roles: <code>${escapeHtml(roles)}</code>)</span>
    ${claims ? `<span style="opacity:.85">claims: <code>${escapeHtml(claims)}</code></span>` : ""}
  `;
  updateSdkSnippets();
}

function onRlsSimChange() {
  updateRlsBanner();
  runQuery(true);
}

function applyRlsSimAndRun() {
  document.getElementById("rlsSimEnabled").checked = true;
  updateRlsBanner();
  runQuery(true);
}

function disableRlsSimulation() {
  document.getElementById("rlsSimEnabled").checked = false;
  updateRlsBanner();
  runQuery(true);
}

function openRlsSimulatorInExplorer() {
  switchTab("explorer");
  const drawer = document.getElementById("rlsSimDrawer");
  if (!drawer.classList.contains("open")) {
    toggleDrawer("rlsSimDrawer", "rlsSimToggleBtn");
  }
  document.getElementById("rlsSimEnabled").checked = true;
  updateRlsBanner();
}

/* ===========================
   Build Query Body & Snippets
   =========================== */

function parseAggExprsInput(raw, strictValidate = false) {
  const s = String(raw || "").trim();
  if (!s) return [];
  if (s.startsWith("[")) {
    try {
      const arr = JSON.parse(s);
      if (Array.isArray(arr)) return arr;
    } catch (e) {
      if (strictValidate) throw new Error("Invalid aggregations JSON: " + e.message);
      return [];
    }
  }
  const out = [];
  const validOps = new Set(["count", "sum", "avg", "min", "max"]);
  for (const part of s.split(",")) {
    const item = part.trim();
    if (!item) continue;
    const eqIdx = item.indexOf("=");
    let alias = "";
    let rhs = item;
    if (eqIdx > 0) {
      alias = item.slice(0, eqIdx).trim();
      rhs = item.slice(eqIdx + 1).trim();
    }
    const colIdx = rhs.indexOf(":");
    const op = (colIdx >= 0 ? rhs.slice(0, colIdx) : rhs).trim().toLowerCase();
    const field = colIdx >= 0 ? rhs.slice(colIdx + 1).trim() : "";
    if (!validOps.has(op)) {
      if (strictValidate) throw new Error(`Invalid aggregation "${item}"; expected alias=count or alias=sum|avg|min|max:field`);
      continue;
    }
    if (op !== "count" && !field) {
      if (strictValidate) throw new Error(`Aggregation "${item}" requires a field (e.g. total=${op}:amount)`);
      continue;
    }
    const effAlias = alias || (field ? `${op}_${field}` : op);
    out.push(field ? { alias: effAlias, op, field } : { alias: effAlias, op });
  }
  return out;
}

function updateGeoModeRows() {
  const mode = (document.getElementById("qGeoMode") && document.getElementById("qGeoMode").value) || "";
  const nearRow = document.getElementById("qGeoNearRow");
  const boxRow = document.getElementById("qGeoBoxRow");
  if (nearRow) nearRow.style.display = mode === "near" ? "flex" : "none";
  if (boxRow) boxRow.style.display = mode === "within_box" ? "flex" : "none";
}

function updateAdvModesBadge() {
  const badge = document.getElementById("advModesBadge");
  if (!badge) return;
  const tags = [];
  if ((document.getElementById("qCgId")?.value || "").trim()) tags.push("CG");
  if ((document.getElementById("qGeoMode")?.value || "").trim()) tags.push("Geo");
  if (
    document.getElementById("qHybridEnabled")?.checked ||
    document.getElementById("qBm25Only")?.checked ||
    (document.getElementById("qVecField")?.value || "").trim()
  ) {
    tags.push("Hybrid");
  }
  if ((document.getElementById("qAggExprs")?.value || "").trim()) tags.push("Agg");
  badge.textContent = tags.length > 0 ? `(${tags.join("·")})` : "";
}

function resetAdvQueryModes() {
  const clearIds = [
    "qCgId", "qCgScope", "qCgMinDepth", "qCgMaxDepth",
    "qGeoField", "qGeoLat", "qGeoLng", "qGeoRadius",
    "qGeoMinLat", "qGeoMinLng", "qGeoMaxLat", "qGeoMaxLng",
    "qVecField", "qVecValues", "qRrfK", "qBm25Weight", "qVecWeight",
    "qAggExprs", "qAggGroupBy", "qAggOrderBy", "qAggGroupLimit",
  ];
  for (const id of clearIds) {
    const el = document.getElementById(id);
    if (el) el.value = "";
  }
  if (document.getElementById("qGeoMode")) document.getElementById("qGeoMode").value = "";
  if (document.getElementById("qFtMatchMode")) document.getElementById("qFtMatchMode").value = "all_terms";
  for (const cbId of ["qHybridEnabled", "qBm25Only", "qFulltextScore"]) {
    const cb = document.getElementById(cbId);
    if (cb) cb.checked = false;
  }
  updateGeoModeRows();
  updateAdvModesBadge();
  updateSdkSnippets();
  toast("Reset advanced query modes", "ok");
}

function buildQueryRequestBody(includeCursor = true, strictValidate = false) {
  const collection = document.getElementById("qCol").value.trim();
  const orderField = document.getElementById("qOrderField").value.trim();
  const orderDir = document.getElementById("qOrderDir").value;
  const limit = parseInt(document.getElementById("qLimit").value, 10) || 50;
  const ftField = document.getElementById("qFtField").value.trim();
  const ftText = document.getElementById("qFtText").value.trim();
  const ftMatchMode = (document.getElementById("qFtMatchMode")?.value || "all_terms").trim();

  const filters = [];
  for (const f of state.filters) {
    const fname = (f.field || "").trim();
    if (!fname) continue;
    filters.push({
      field: fname,
      op: f.op || "==",
      value: parseFilterValue(f.rawVal, f.op || "=="),
    });
  }

  const body = {
    filters,
    order_by: orderField ? [{ field: orderField, direction: orderDir }] : [],
    limit,
  };
  if (collection) {
    body.collection = collection;
  }

  // Collection Group
  const cgId = (document.getElementById("qCgId")?.value || "").trim();
  if (cgId) {
    const cgScope = (document.getElementById("qCgScope")?.value || "").trim();
    const minDRaw = (document.getElementById("qCgMinDepth")?.value || "").trim();
    const maxDRaw = (document.getElementById("qCgMaxDepth")?.value || "").trim();
    const minD = minDRaw ? parseInt(minDRaw, 10) : null;
    const maxD = maxDRaw ? parseInt(maxDRaw, 10) : null;
    if (strictValidate && minD !== null && (minD < 2 || minD > 32)) {
      throw new Error("Collection Group min_depth must be 2..32");
    }
    if (strictValidate && maxD !== null && (maxD < 2 || maxD > 32)) {
      throw new Error("Collection Group max_depth must be 2..32");
    }
    if (cgScope || minD !== null || maxD !== null) {
      const cgObj = { collection_id: cgId };
      if (cgScope) cgObj.scope_prefix = cgScope;
      if (minD !== null) cgObj.min_depth = minD;
      if (maxD !== null) cgObj.max_depth = maxD;
      body.collection_group = cgObj;
    } else {
      body.collection_group = cgId;
    }
  } else if (!body.collection) {
    body.collection = "";
  }

  // Fulltext
  if (ftText) {
    body.fulltext = ftField ? { field: ftField, text: ftText } : { text: ftText };
    if (ftMatchMode && ftMatchMode !== "all_terms") {
      body.fulltext.match_mode = ftMatchMode;
    }
  }

  // Vector
  const vecField = (document.getElementById("qVecField")?.value || "").trim();
  const vecRaw = (document.getElementById("qVecValues")?.value || "").trim();
  if (vecField || vecRaw) {
    if (vecField && vecRaw) {
      try {
        const parsed = JSON.parse(vecRaw);
        if (!Array.isArray(parsed) || parsed.length === 0) {
          if (strictValidate) throw new Error("Vector values must be a non-empty JSON number array");
        } else {
          body.vector = { field: vecField, values: parsed };
        }
      } catch (e) {
        if (strictValidate) throw new Error("Invalid vector JSON array: " + e.message);
      }
    } else if (strictValidate) {
      throw new Error("Vector query requires both vector field and JSON array values");
    }
  }

  // Hybrid RRF / BM25 scoring
  const hybridOn = Boolean(document.getElementById("qHybridEnabled")?.checked);
  const bm25Only = Boolean(document.getElementById("qBm25Only")?.checked);
  const ftScore = Boolean(document.getElementById("qFulltextScore")?.checked);
  if (hybridOn || bm25Only) {
    const rrfKRaw = (document.getElementById("qRrfK")?.value || "").trim();
    const bm25WRaw = (document.getElementById("qBm25Weight")?.value || "").trim();
    const vecWRaw = (document.getElementById("qVecWeight")?.value || "").trim();
    const rrfK = rrfKRaw ? parseInt(rrfKRaw, 10) : 60;
    const bm25W = bm25WRaw ? Number(bm25WRaw) : 1.0;
    const vecW = bm25Only ? 0.0 : (vecWRaw ? Number(vecWRaw) : 1.0);
    body.hybrid = {
      rrf_k: Number.isFinite(rrfK) && rrfK > 0 ? rrfK : 60,
      bm25_weight: Number.isFinite(bm25W) ? bm25W : 1.0,
      vector_weight: Number.isFinite(vecW) ? vecW : 1.0,
      bm25_only: bm25Only,
    };
  }
  if (ftScore) {
    body.fulltext_score = true;
  }

  // Geo / Spatial
  const geoMode = (document.getElementById("qGeoMode")?.value || "").trim();
  if (geoMode) {
    const geoField = (document.getElementById("qGeoField")?.value || "").trim() || "loc";
    const parseGeoNum = (id) => {
      const raw = (document.getElementById(id)?.value ?? "").trim();
      if (raw === "") return NaN;
      return Number(raw);
    };
    if (geoMode === "near") {
      const lat = parseGeoNum("qGeoLat");
      const lng = parseGeoNum("qGeoLng");
      const rad = parseGeoNum("qGeoRadius");
      if (Number.isFinite(lat) && Number.isFinite(lng) && Number.isFinite(rad) && rad >= 0) {
        body.geo = { field: geoField, near: { lat, lng, radius_meters: rad } };
      } else if (strictValidate) {
        throw new Error("Geo near query requires finite lat, lng, and radius_meters >= 0");
      }
    } else if (geoMode === "within_box") {
      const minLat = parseGeoNum("qGeoMinLat");
      const minLng = parseGeoNum("qGeoMinLng");
      const maxLat = parseGeoNum("qGeoMaxLat");
      const maxLng = parseGeoNum("qGeoMaxLng");
      if (Number.isFinite(minLat) && Number.isFinite(minLng) && Number.isFinite(maxLat) && Number.isFinite(maxLng)) {
        body.geo = { field: geoField, within_box: { min_lat: minLat, min_lng: minLng, max_lat: maxLat, max_lng: maxLng } };
      } else if (strictValidate) {
        throw new Error("Geo within_box query requires finite min_lat, min_lng, max_lat, max_lng");
      }
    }
  }

  // Server Aggregations
  const aggExprs = parseAggExprsInput(document.getElementById("qAggExprs")?.value, strictValidate);
  if (aggExprs.length > 0) {
    body.aggregations = aggExprs;
    const gbRaw = (document.getElementById("qAggGroupBy")?.value || "").trim();
    if (gbRaw) {
      const gb = gbRaw.split(",").map((x) => x.trim()).filter(Boolean);
      if (gb.length > 0) body.group_by = gb;
    }
    const gobRaw = (document.getElementById("qAggOrderBy")?.value || "").trim();
    if (gobRaw) {
      const gob = gobRaw.split(",").map((x) => {
        const [fld, dir] = x.trim().split(":");
        return fld ? { field: fld.trim(), direction: dir && dir.trim().toLowerCase() === "desc" ? "desc" : "asc" } : null;
      }).filter(Boolean);
      if (gob.length > 0) body.group_order_by = gob;
    }
    const glRaw = (document.getElementById("qAggGroupLimit")?.value || "").trim();
    if (glRaw) {
      const gl = parseInt(glRaw, 10);
      if (Number.isFinite(gl) && gl > 0) body.group_limit = gl;
    }
  }

  if (includeCursor && state.pageCursor) {
    body.page_cursor = state.pageCursor;
  }

  const imp = getImpersonateSpec(strictValidate);
  if (imp) {
    body.impersonate = imp;
  }

  return body;
}

function updateSdkSnippets() {
  const body = buildQueryRequestBody(true, false);
  const lines = [`const res = await db`];
  if (body.collection_group) {
    if (typeof body.collection_group === "string") {
      lines.push(`  .collectionGroup(${JSON.stringify(body.collection_group)})`);
    } else {
      const opts = {};
      if (body.collection_group.scope_prefix) opts.scopePrefix = body.collection_group.scope_prefix;
      if (body.collection_group.min_depth !== undefined) opts.minDepth = body.collection_group.min_depth;
      if (body.collection_group.max_depth !== undefined) opts.maxDepth = body.collection_group.max_depth;
      lines.push(`  .collectionGroup(${JSON.stringify(body.collection_group.collection_id)}, ${JSON.stringify(opts)})`);
    }
  } else {
    lines.push(`  .collection(${JSON.stringify(body.collection || "")})`);
  }
  for (const f of body.filters || []) {
    lines.push(`  .where(${JSON.stringify(f.field)}, ${JSON.stringify(f.op)}, ${JSON.stringify(f.value)})`);
  }
  const hasHybridOrBm25 = Boolean(body.hybrid || body.fulltext_score);
  if (body.fulltext) {
    const isAnyTerm = body.fulltext.match_mode === "any_term" || body.fulltext.match_mode === "any";
    const allowMatchMode = Boolean(body.fulltext.match_mode) && (!isAnyTerm || hasHybridOrBm25);
    const mmArg = allowMatchMode ? `, { matchMode: ${JSON.stringify(body.fulltext.match_mode)} }` : "";
    const mmComment = (!allowMatchMode && isAnyTerm)
      ? ` // matchMode "any_term" requires .hybrid({ bm25Only: true })`
      : "";
    lines.push(`  .fulltext(${JSON.stringify(body.fulltext.field || "")}, ${JSON.stringify(body.fulltext.text)}${mmArg})${mmComment}`);
  }
  if (body.vector) {
    const vOpts = {};
    if (body.vector.metric !== undefined) vOpts.metric = body.vector.metric;
    if (body.vector.ef_search !== undefined) vOpts.efSearch = body.vector.ef_search;
    if (body.vector.max_distance !== undefined) vOpts.maxDistance = body.vector.max_distance;
    const vOptsArg = Object.keys(vOpts).length > 0 ? `, ${JSON.stringify(vOpts)}` : "";
    lines.push(`  .nearVector(${JSON.stringify(body.vector.field)}, ${JSON.stringify(body.vector.values)}${vOptsArg})`);
  }
  if (body.hybrid) {
    const hOpts = {};
    if (body.hybrid.rrf_k !== undefined) hOpts.rrfK = body.hybrid.rrf_k;
    if (body.hybrid.bm25_weight !== undefined) hOpts.bm25Weight = body.hybrid.bm25_weight;
    if (body.hybrid.vector_weight !== undefined) hOpts.vectorWeight = body.hybrid.vector_weight;
    if (body.hybrid.bm25_only !== undefined) hOpts.bm25Only = body.hybrid.bm25_only;
    if (body.fulltext && body.fulltext.match_mode !== undefined) hOpts.matchMode = body.fulltext.match_mode;
    lines.push(`  .hybrid(${JSON.stringify(hOpts)})`);
  } else if (body.fulltext_score) {
    const hOpts = { bm25Only: true };
    if (body.fulltext && body.fulltext.match_mode !== undefined) hOpts.matchMode = body.fulltext.match_mode;
    lines.push(`  .hybrid(${JSON.stringify(hOpts)})`);
  }
  if (body.geo) {
    if (body.geo.near) {
      lines.push(`  .nearGeo(${JSON.stringify(body.geo.field)}, ${JSON.stringify({
        lat: body.geo.near.lat,
        lng: body.geo.near.lng,
        radiusMeters: body.geo.near.radius_meters,
      })})`);
    } else if (body.geo.within_box) {
      const b = body.geo.within_box;
      lines.push(`  .withinBox(${JSON.stringify(body.geo.field)}, ${JSON.stringify({
        minLat: b.min_lat,
        minLng: b.min_lng,
        maxLat: b.max_lat,
        maxLng: b.max_lng,
      })})`);
    }
  }
  if (body.group_by && body.group_by.length > 0) {
    lines.push(`  .groupBy(${body.group_by.map((g) => JSON.stringify(g)).join(", ")})`);
  }
  const hasAggs = Boolean(body.aggregations && body.aggregations.length > 0);
  if (hasAggs) {
    const aggParts = body.aggregations.map((a) => {
      const key = /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(a.alias) ? a.alias : JSON.stringify(a.alias);
      const fnCall = a.field ? `agg.${a.op}(${JSON.stringify(a.field)})` : `agg.${a.op}()`;
      return `${key}: ${fnCall}`;
    });
    lines.push(`  .aggregate({ ${aggParts.join(", ")} })`);
    if (body.group_order_by && body.group_order_by.length > 0) {
      for (const ob of body.group_order_by) {
        lines.push(`  .groupOrderBy(${JSON.stringify(ob.field)}, ${JSON.stringify(ob.direction)})`);
      }
    }
    if (body.group_limit) {
      lines.push(`  .groupLimit(${body.group_limit})`);
    }
  } else {
    for (const ob of body.order_by || []) {
      lines.push(`  .orderBy(${JSON.stringify(ob.field)}, ${JSON.stringify(ob.direction)})`);
    }
    if (body.limit) {
      lines.push(`  .limit(${body.limit})`);
    }
  }
  if (body.page_cursor) {
    lines.push(`  .cursor(prevPage.nextPageCursor)`);
  }
  lines.push(`  .list();`);
  if (hasAggs) {
    lines.push(`console.log(res.groups);`);
  }
  document.getElementById("snippetTs").textContent = lines.join("\n");

  const origin = location.origin && location.origin !== "null" ? location.origin : "http://127.0.0.1:7654";
  const hasTok = Boolean(document.getElementById("tokenInput").value.trim());
  const curlLines = [
    `curl -sS -X POST "${origin}/admin/query" \\`,
    `  -H "Content-Type: application/json" \\`,
    `  -H "X-ZDB-Studio: 1" \\`,
  ];
  if (hasTok) {
    curlLines.push(`  -H "Authorization: Bearer $ZDB_JWT" \\`);
  }
  const jsonPayload = JSON.stringify(body, null, 2).replace(/'/g, "'\\''");
  curlLines.push(`  -d '${jsonPayload}'`);
  document.getElementById("snippetCurl").textContent = curlLines.join("\n");
}

async function copySnippet(kind) {
  const el = document.getElementById(kind === "ts" ? "snippetTs" : "snippetCurl");
  const text = el.textContent || "";
  try {
    await navigator.clipboard.writeText(text);
    toast(`Copied ${kind === "ts" ? "TypeScript SDK" : "curl"} snippet`, "ok");
  } catch {
    toast("Clipboard copy unavailable in this context", "warn");
  }
}

/* ===========================
   Telemetry, Schema & Sidebar
   =========================== */

function renderPercentileBars(containerId, p50, p95, p99) {
  const el = document.getElementById(containerId);
  if (!el) return;
  const maxVal = Math.max(Number(p50) || 0, Number(p95) || 0, Number(p99) || 0, 1);
  const rows = [
    { label: "p50", val: Number(p50) || 0, cls: "ok" },
    { label: "p95", val: Number(p95) || 0, cls: "" },
    { label: "p99", val: Number(p99) || 0, cls: "warn" },
  ];
  el.innerHTML = rows.map((r) => {
    const pct = Math.max(r.val > 0 ? 4 : 0, Math.min(100, Math.round((r.val / maxVal) * 100)));
    return `
      <div class="pct-row">
        <span>${r.label}</span>
        <div class="meter-track" style="margin-top:0"><div class="meter-fill ${r.cls}" style="width:${pct}%"></div></div>
        <span style="text-align:right;color:var(--text)">${escapeHtml(r.val)} µs</span>
      </div>
    `;
  }).join("");
}

function stopMetricsAutoRefresh() {
  if (state.metricsRefreshTimer) {
    clearInterval(state.metricsRefreshTimer);
    state.metricsRefreshTimer = null;
  }
}

function syncMetricsAutoRefresh() {
  stopMetricsAutoRefresh();
  const cb = document.getElementById("metricsAutoRefresh");
  const sel = document.getElementById("metricsIntervalSec");
  if (!cb || !cb.checked || state.tab !== "cluster") return;
  const sec = Math.max(2, parseInt((sel && sel.value) || "5", 10) || 5);
  state.metricsRefreshTimer = setInterval(() => {
    if (state.tab === "cluster" && document.visibilityState === "visible") {
      refreshAll(false);
    }
  }, sec * 1000);
}

function onMetricsAutoRefreshChange() {
  syncMetricsAutoRefresh();
  const cb = document.getElementById("metricsAutoRefresh");
  if (cb && cb.checked && state.tab === "cluster") {
    refreshAll(false);
  }
}

async function refreshAll(alsoQuery = false) {
  const [ready, metrics, schema] = await Promise.all([
    apiJson("/readyz"),
    apiJson("/metrics?format=json", { headers: authHeaders(null) }),
    apiJson("/admin/schema", { headers: authHeaders("application/json") }),
  ]);

  const nowClock = new Date().toTimeString().slice(0, 8);
  const updEl = document.getElementById("metricsLastUpdated");
  if (updEl) updEl.textContent = `Updated ${nowClock}`;

  const pill = document.getElementById("statusPill");
  const nodeReady = Boolean(ready.ok && ready.data && ready.data.ready);
  if (nodeReady) {
    const label = ready.data.raft_role
      ? `RAFT ${String(ready.data.raft_role).toUpperCase()}`
      : (ready.data.mode ? String(ready.data.mode).toUpperCase() : "READY");
    pill.innerHTML = `<span class="dot"></span>${escapeHtml(label)}`;
    pill.className = "pill ok";
  } else {
    pill.innerHTML = `<span class="dot"></span>OFFLINE`;
    pill.className = "pill err";
  }

  const epochVal = ready.data && ready.data.database_epoch !== undefined ? ready.data.database_epoch : "-";
  const seqVal = ready.data && ready.data.current_seq !== undefined ? ready.data.current_seq : "-";
  document.getElementById("metaEpoch").textContent = `epoch ${epochVal}`;
  document.getElementById("metaSeq").textContent = `seq ${seqVal}`;
  document.getElementById("kEpoch").textContent = epochVal;
  document.getElementById("kSeq").textContent = seqVal;

  // Health strip: Node Readiness
  const hNodeTile = document.getElementById("healthNodeTile");
  const hNodeBadge = document.getElementById("hNodeBadge");
  const hNodeSub = document.getElementById("hNodeSub");
  if (hNodeTile && hNodeBadge && hNodeSub) {
    hNodeTile.className = "health-tile " + (nodeReady ? "healthy" : "degraded");
    hNodeBadge.className = "pill " + (nodeReady ? "emerald" : "rose");
    hNodeBadge.textContent = nodeReady ? "READY" : "NOT READY";
    hNodeSub.textContent = nodeReady
      ? `epoch ${epochVal} · seq ${seqVal} · rtt ${ready.rttMs.toFixed(1)} ms`
      : `HTTP ${ready.status} — /readyz reported unavailable`;
  }

  if (metrics.ok && metrics.data) {
    const m = metrics.data;
    const ws = m.active_ws_connections ?? 0;
    const subs = m.active_subscriptions ?? 0;
    const commitP50 = m.commit_latency_p50 ?? m.commit_latency_p50_us ?? 0;
    const commitP95 = m.commit_latency_p95 ?? m.commit_latency_p95_us ?? 0;
    const commitP99 = m.commit_latency_p99 ?? m.commit_latency_p99_us ?? 0;
    const commitP999 = m.commit_latency_p999 ?? m.commit_latency_p999_us ?? 0;
    const queryP50 = m.query_latency_p50 ?? m.query_latency_p50_us ?? 0;
    const queryP95 = m.query_latency_p95 ?? m.query_latency_p95_us ?? 0;
    const queryP99 = m.query_latency_p99 ?? m.query_latency_p99_us ?? 0;
    const backupOk = m.backup_success_total ?? 0;
    const backupFail = m.backup_failures_total ?? 0;
    const conflictPct = typeof m.transaction_conflict_rate === "number"
      ? (m.transaction_conflict_rate * 100).toFixed(2) + "%"
      : "0%";
    const cacheRatioNum = typeof m.cache_hit_ratio === "number" ? m.cache_hit_ratio : null;
    const cacheHit = cacheRatioNum !== null ? (cacheRatioNum * 100).toFixed(1) + "%" : "-";
    const writeAmpNum = typeof m.write_amplification === "number" ? m.write_amplification : null;
    const writeAmp = writeAmpNum !== null ? writeAmpNum.toFixed(2) + "x" : "-";
    const idxPerWrite = typeof m.index_entries_per_write === "number" ? m.index_entries_per_write.toFixed(2) : "-";
    const bytesPerRec = typeof m.storage_bytes_per_record === "number" ? m.storage_bytes_per_record.toFixed(1) + " B" : "-";
    const changefeedLag = m.changefeed_lag ?? 0;
    const scannedPerRes = typeof m.records_scanned_per_result === "number"
      ? m.records_scanned_per_result.toFixed(2)
      : "-";

    document.getElementById("metaWs").textContent = `ws ${ws} · subs ${subs}`;
    document.getElementById("kWs").textContent = `${ws} / ${subs}`;
    document.getElementById("kOps").textContent = `${m.commits_total ?? 0} / ${m.queries_total ?? 0}`;
    document.getElementById("kLat").textContent = `commit p50 ${commitP50} µs · p99 ${commitP99} µs`;
    document.getElementById("kPending").textContent = `pending ${m.pending_socket_bytes ?? 0} B`;

    const kCacheHit = document.getElementById("kCacheHit");
    const kCacheBar = document.getElementById("kCacheBar");
    const kCacheSub = document.getElementById("kCacheSub");
    if (kCacheHit) kCacheHit.textContent = cacheHit;
    if (kCacheBar) {
      const pct = cacheRatioNum !== null ? Math.max(0, Math.min(100, cacheRatioNum * 100)) : 0;
      kCacheBar.style.width = pct.toFixed(1) + "%";
      kCacheBar.className = "meter-fill " + (pct >= 70 ? "ok" : (pct >= 30 ? "" : "warn"));
    }
    if (kCacheSub) kCacheSub.textContent = `SSTable block cache hit ratio`;

    const kWriteAmp = document.getElementById("kWriteAmp");
    const kWriteAmpSub = document.getElementById("kWriteAmpSub");
    if (kWriteAmp) kWriteAmp.textContent = writeAmp;
    if (kWriteAmpSub) kWriteAmpSub.textContent = `idx/write ${idxPerWrite} · ${bytesPerRec}/rec`;

    document.getElementById("kCommitLat").textContent = `${commitP50} / ${commitP95} / ${commitP99} µs`;
    const kCommitP999 = document.getElementById("kCommitP999");
    if (kCommitP999) kCommitP999.textContent = `p999 ${commitP999} µs`;
    document.getElementById("kCommitSub").textContent = `p95 ${commitP95} µs · p999 ${commitP999} µs · conflict ${conflictPct}`;
    renderPercentileBars("commitPctBars", commitP50, commitP95, commitP99);

    document.getElementById("kQueryLat").textContent = `${queryP50} / ${queryP95} / ${queryP99} µs`;
    const kQueryScanPill = document.getElementById("kQueryScanPill");
    if (kQueryScanPill) kQueryScanPill.textContent = `scanned/res ${scannedPerRes}`;
    document.getElementById("kQuerySub").textContent = `cache hit ${cacheHit} · scanned/res ${scannedPerRes}`;
    renderPercentileBars("queryPctBars", queryP50, queryP95, queryP99);

    document.getElementById("kBackups").textContent = `${backupOk} / ${backupFail}`;
    document.getElementById("kBackupsSub").textContent = backupFail > 0
      ? `⚠ ${backupFail} backup failure(s) recorded`
      : `backup_success_total: ${backupOk}`;
    document.getElementById("kBackups").style.color = backupFail > 0 ? "var(--err)" : "var(--ok)";

    // Health strip: Storage Engine
    const hStorageTile = document.getElementById("healthStorageTile");
    const hStorageBadge = document.getElementById("hStorageBadge");
    const hStorageSub = document.getElementById("hStorageSub");
    if (hStorageTile && hStorageBadge && hStorageSub) {
      const storageOk = nodeReady && backupFail === 0;
      hStorageTile.className = "health-tile " + (nodeReady ? "healthy" : "degraded");
      hStorageBadge.className = "pill " + (storageOk ? "emerald" : (nodeReady ? "warn" : "rose"));
      hStorageBadge.textContent = !nodeReady ? "POISONED/OFFLINE" : (backupFail > 0 ? "BACKUP WARN" : "HEALTHY");
      hStorageSub.textContent = `WA ${writeAmp} · ${bytesPerRec}/rec · lag ${changefeedLag}`;
    }

    document.getElementById("rawMetrics").textContent = JSON.stringify(m, null, 2);
  } else {
    const hStorageTile = document.getElementById("healthStorageTile");
    const hStorageBadge = document.getElementById("hStorageBadge");
    const hStorageSub = document.getElementById("hStorageSub");
    if (hStorageTile && hStorageBadge && hStorageSub) {
      hStorageTile.className = "health-tile degraded";
      hStorageBadge.className = "pill rose";
      hStorageBadge.textContent = "UNAVAILABLE";
      hStorageSub.textContent = `/metrics returned HTTP ${metrics.status}`;
    }
  }

  // Raft Topology & Consensus Health
  const raftGrid = document.getElementById("raftGrid");
  const raftPill = document.getElementById("raftSummaryPill");
  const hRaftTile = document.getElementById("healthRaftTile");
  const hRaftBadge = document.getElementById("hRaftBadge");
  const hRaftSub = document.getElementById("hRaftSub");
  if (ready.data && Array.isArray(ready.data.raft_groups) && ready.data.raft_groups.length > 0) {
    const totalGroups = ready.data.raft_groups.length;
    const healthyGroups = ready.data.raft_groups.filter((g) => g.healthy !== false).length;
    const allHealthy = healthyGroups === totalGroups;
    raftPill.textContent = `${healthyGroups}/${totalGroups} Healthy Raft Group(s)`;
    raftPill.className = "pill " + (allHealthy ? "ok" : "warn");
    if (hRaftTile && hRaftBadge && hRaftSub) {
      hRaftTile.className = "health-tile " + (allHealthy ? "healthy" : "degraded");
      hRaftBadge.className = "pill " + (allHealthy ? "emerald" : "rose");
      hRaftBadge.textContent = allHealthy ? `${healthyGroups}/${totalGroups} HEALTHY` : `${healthyGroups}/${totalGroups} DEGRADED`;
      hRaftSub.textContent = `role ${ready.data.raft_role || "-"} · term ${ready.data.raft_term ?? "-"} · leader #${ready.data.leader_id ?? "-"}`;
    }
    raftGrid.innerHTML = ready.data.raft_groups.map((g) => {
      const gHealthy = g.healthy !== false;
      return `
      <div class="raft-card ${g.role === "leader" ? "leader" : ""}">
        <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;gap:6px">
          <strong style="font-family:var(--mono)">Group #${escapeHtml(g.group_id)}</strong>
          <div style="display:flex;gap:5px">
            <span class="pill ${gHealthy ? "emerald" : "rose"}">${gHealthy ? "HEALTHY" : "UNHEALTHY"}</span>
            <span class="pill ${g.role === "leader" ? "ok" : ""}">${escapeHtml(String(g.role || "").toUpperCase())}</span>
          </div>
        </div>
        <div style="font-family:var(--mono);font-size:11.5px;color:var(--muted);line-height:1.7">
          term: <strong style="color:var(--text)">${escapeHtml(g.term)}</strong> · leader: <strong style="color:var(--text)">#${escapeHtml(g.leader_id)}</strong><br/>
          applied: <strong style="color:var(--cyan)">${escapeHtml(g.applied_index)}</strong> · snap: ${escapeHtml(g.snapshot_index ?? 0)}
        </div>
      </div>
    `;
    }).join("");
  } else {
    const modeLabel = ready.data && ready.data.mode === "gateway" ? "Stateless Gateway" : "Single-Node Mode";
    raftPill.textContent = modeLabel;
    raftPill.className = "pill";
    if (hRaftTile && hRaftBadge && hRaftSub) {
      hRaftTile.className = "health-tile " + (nodeReady ? "healthy" : "degraded");
      hRaftBadge.className = "pill " + (nodeReady ? "brand" : "rose");
      hRaftBadge.textContent = ready.data && ready.data.mode === "gateway" ? "GATEWAY" : "SINGLE-NODE";
      hRaftSub.textContent = nodeReady ? "Local WAL durability active (no Raft peers)" : "Node not ready";
    }
    raftGrid.innerHTML = `<div style="color:var(--muted);font-size:12.5px">Running without multi-node Raft peers. Launch with <code>--mode=core --peers=... --raft-groups=4</code> to inspect live Multi-Raft shards.</div>`;
  }

  if (schema.ok && schema.data) {
    state.boundaries = Array.isArray(schema.data.boundaries) ? schema.data.boundaries : [];
    state.collections = Array.isArray(schema.data.collections) ? schema.data.collections : [];
    state.indexes = Array.isArray(schema.data.indexes) ? schema.data.indexes : [];
    state.schemas = Array.isArray(schema.data.schemas) ? schema.data.schemas : [];

    const sv = schema.data.security_version ?? 1;
    document.getElementById("metaSec").textContent = `sec_ver ${sv}`;
    document.getElementById("secVerBig").textContent = `security_version: ${sv}`;
    document.getElementById("navIdxCount").textContent = state.indexes.length;
    document.getElementById("bCountPill").textContent = state.boundaries.length;
    document.getElementById("iCountPill").textContent = state.indexes.length;
    document.getElementById("sCountPill").textContent = `${state.schemas.length} rule${state.schemas.length === 1 ? "" : "s"}`;
    renderSidebarCollections();
    renderSchemaCards();
    renderExplainInspector();
  }

  if (alsoQuery) await runQuery(false);
}

function renderSidebarCollections() {
  const cur = document.getElementById("qCol").value.trim();
  const merged = new Map();

  // First add auto-discovered collections with live doc counts
  for (const c of state.collections) {
    if (!c || !c.path) continue;
    merged.set(c.path, { col: c.path, count: c.count, pat: c.path + "/$id", discovered: true });
  }
  // Merge explicit boundaries cleanly (preserve live count if already discovered)
  for (const b of state.boundaries) {
    const col = patternToDefaultCollection(b.pattern);
    if (col === "/") continue;
    const existing = merged.get(col);
    if (existing) {
      existing.pat = b.pattern;
    } else {
      merged.set(col, { col, count: null, pat: b.pattern, discovered: false });
    }
  }

  const list = Array.from(merged.values()).sort((a, b) => {
    if (a.discovered !== b.discovered) return a.discovered ? -1 : 1;
    return a.col.localeCompare(b.col);
  });

  document.getElementById("colCountMeta").textContent = String(list.length);
  document.getElementById("sidebarCollections").innerHTML = list.map(({ col, count, pat }) => `
    <div class="col-shortcut ${cur === col ? "active" : ""}" title="${escapeHtml(pat)}" data-pick-col="${escapeHtml(col)}" data-pick-pat="${escapeHtml(pat)}">
      <span style="opacity:.6">▸</span>
      <span class="col-name">${escapeHtml(col)}</span>
      ${count !== null && count !== undefined ? `<span class="col-cnt">${escapeHtml(count)}</span>` : ""}
    </div>
  `).join("") || `<div style="padding:6px 10px;font-size:11.5px;color:var(--dim)">No collections yet</div>`;
}

function pickCollection(col, pat) {
  document.getElementById("qCol").value = col;
  if (pat) {
    document.getElementById("rlsPat").value = pat;
    document.getElementById("idxPat").value = pat;
    document.getElementById("srPattern").value = pat;
  }
  switchTab("explorer");
  renderSidebarCollections();
  if (wsState.enabled && wsState.connected) {
    subscribeActiveCollection();
  }
  runQuery(true);
}

function onCollectionInputChange() {
  renderSidebarCollections();
  updateSdkSnippets();
  if (wsState.enabled && wsState.connected) {
    subscribeActiveCollection();
  }
}

/* ===========================
   Query Execution + Pagination + INDEX_REQUIRED
   =========================== */

function hideIndexRequiredBanner() {
  state.suggestedIndex = null;
  const el = document.getElementById("indexReqBanner");
  el.classList.remove("open");
  el.innerHTML = "";
}

function showIndexRequiredBanner(message, si) {
  state.suggestedIndex = si;
  const el = document.getElementById("indexReqBanner");
  const fields = Array.isArray(si.fields) ? si.fields : [];
  const kind = si.kind || (fields.length > 1 ? "composite" : "scalar");
  el.innerHTML = `
    <div style="display:flex;flex-direction:column;gap:6px;flex:1;min-width:260px">
      <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
        <span class="pill warn">INDEX_REQUIRED</span>
        <strong style="font-size:13px">${escapeHtml(message || "This query requires a secondary index.")}</strong>
      </div>
      <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;font-size:12px">
        <span style="color:#fde68a">Suggested index:</span>
        ${renderPatternTokens(si.collection_pattern || document.getElementById("qCol").value.trim())}
        <span class="pill">${escapeHtml(kind)}</span>
        ${fields.map((f) => `<span class="pill cyan">${escapeHtml(f.name)} ${escapeHtml(String(f.direction || "asc").toUpperCase())}</span>`).join("")}
      </div>
    </div>
    <button id="createSuggestedIdxBtn" class="btn btn-warn" data-action="createSuggestedIndexAndRerun">⚡ Create Index &amp; Re-run Query</button>
  `;
  el.classList.add("open");
}

function collectionMatchesPattern(collectionPath, pattern) {
  const colSegs = String(collectionPath || "").split("/").filter(Boolean);
  let patSegs = String(pattern || "").split("/").filter(Boolean);
  // Allow record-level patterns like /orgs/$orgId/posts/$postId as well as collection-level /orgs/$orgId/posts
  if (patSegs.length === colSegs.length + 1 && patSegs[patSegs.length - 1].startsWith("$")) {
    patSegs = patSegs.slice(0, colSegs.length);
  }
  if (colSegs.length !== patSegs.length) return false;
  for (let i = 0; i < colSegs.length; i++) {
    if (patSegs[i].startsWith("$")) continue;
    if (patSegs[i] !== colSegs[i]) return false;
  }
  return true;
}

function inferCollectionPattern(collectionPath) {
  for (const b of state.boundaries) {
    if (collectionMatchesPattern(collectionPath, b.pattern)) {
      const segs = String(b.pattern || "").split("/").filter(Boolean);
      if (segs.length >= 2 && segs[segs.length - 1].startsWith("$")) {
        return "/" + segs.slice(0, segs.length - 1).join("/");
      }
      return b.pattern;
    }
  }
  return collectionPath;
}

function inferSuggestedIndexFromQuery(body) {
  if (!body || (!body.collection && !body.collection_group)) return null;
  const isCg = Boolean(body.collection_group);
  const cgId = typeof body.collection_group === "string"
    ? body.collection_group
    : (body.collection_group && body.collection_group.collection_id) || "";
  const colPattern = isCg ? `**/${cgId}/$id` : inferCollectionPattern(body.collection);
  if (body.geo && body.geo.field) {
    return {
      name: `idx_geo_${body.geo.field}`,
      collection_pattern: colPattern,
      kind: "geo",
      fields: [{ name: body.geo.field, direction: "asc" }],
      ...(isCg ? { collection_group: true } : {}),
    };
  }
  if (body.fulltext && body.fulltext.text) {
    const ftField = body.fulltext.field || "body";
    return {
      name: `idx_ft_${ftField}`,
      collection_pattern: colPattern,
      kind: "fulltext",
      fields: [{ name: ftField, direction: "asc" }],
      ...(isCg ? { collection_group: true } : {}),
    };
  }
  const filters = Array.isArray(body.filters) ? body.filters : [];
  const orderBy = Array.isArray(body.order_by) ? body.order_by : [];
  if (filters.length === 0 && orderBy.length === 0) {
    if (isCg) {
      return {
        name: `idx_cg_${cgId}`,
        collection_pattern: colPattern,
        kind: "scalar",
        fields: [],
        collection_group: true,
      };
    }
    return null;
  }

  const arrFilter = filters.find((f) => f.op === "array_contains" || f.op === "array-contains-any");
  if (arrFilter && filters.length === 1 && orderBy.length === 0) {
    return {
      name: `idx_${arrFilter.field}_arr`,
      collection_pattern: colPattern,
      kind: "array_contains",
      fields: [{ name: arrFilter.field, direction: "asc" }],
      ...(isCg ? { collection_group: true } : {}),
    };
  }

  const seen = new Set();
  const fields = [];
  // Equality filters first, then range filters, then order_by fields
  const eqFilters = filters.filter((f) => f.op === "==" || f.op === "in");
  const otherFilters = filters.filter((f) => f.op !== "==" && f.op !== "in");
  for (const f of [...eqFilters, ...otherFilters]) {
    if (!f.field || seen.has(f.field)) continue;
    seen.add(f.field);
    const ordMatch = orderBy.find((o) => o.field === f.field);
    fields.push({ name: f.field, direction: ordMatch ? (ordMatch.direction || "asc") : "asc" });
  }
  for (const o of orderBy) {
    if (!o.field || seen.has(o.field)) continue;
    seen.add(o.field);
    fields.push({ name: o.field, direction: o.direction || "asc" });
  }
  if (fields.length === 0) return null;
  const cleanCol = colPattern.replace(/[^a-zA-Z0-9]+/g, "_").replace(/^_+|_+$/g, "").toLowerCase();
  return {
    name: `idx_${cleanCol}_${fields.map((f) => f.name).join("_")}`.slice(0, 64),
    collection_pattern: colPattern,
    kind: fields.length > 1 ? "composite" : "scalar",
    fields,
    ...(isCg ? { collection_group: true } : {}),
  };
}

function renderExplainInspector() {
  const bodyEl = document.getElementById("explainInspectorBody");
  const statusEl = document.getElementById("explainInspectorStatus");
  if (!bodyEl || !statusEl) return;

  const col = (state.lastQueryBody && state.lastQueryBody.collection) || document.getElementById("qCol").value.trim();
  const matchingIndexes = state.indexes.filter((ix) => collectionMatchesPattern(col, ix.collection_pattern));
  const ex = state.lastExplain;
  const err = state.lastQueryError;
  const si = state.suggestedIndex;

  if (!ex && !err) {
    statusEl.className = "pill";
    statusEl.textContent = `${matchingIndexes.length} index(es) on ${col || "/"}`;
    bodyEl.innerHTML = `<div style="font-size:12px;color:var(--dim)">Run a query to inspect live <code>plan_strategy</code>, <code>index_used</code>, <code>records_scanned</code>, <code>rls_filtered</code>, and index recommendations.</div>`;
    return;
  }

  const planStrategy = err
    ? String(err.code || "ERROR")
    : String(ex.plan_strategy || ex.plan_kind || "primary_scan");
  const indexUsed = err ? "none" : (ex.index_used || ex.index_name || "none");
  const scanned = err ? 0 : (ex.records_scanned ?? 0);
  const returned = err ? 0 : (ex.results_returned ?? state.items.length);
  const rlsFiltered = err ? 0 : (ex.rls_filtered ?? 0);
  const elapsedUs = err ? 0 : (ex.elapsed_us ?? 0);
  const rttMs = err ? (err.rttMs || 0) : (ex.rttMs || 0);
  const isIndexed = !err && indexUsed !== "none" && String(planStrategy).toLowerCase().includes("index");
  const isUnindexedWarn = !err && Boolean(ex.unindexed_scan_warning);
  const selectivity = scanned > 0 ? Math.min(100, Math.round((returned / scanned) * 100)) + "% hit" : "—";

  if (err) {
    statusEl.className = "pill rose";
    statusEl.textContent = err.code || "QUERY ERROR";
  } else if (isIndexed) {
    statusEl.className = "pill emerald";
    statusEl.textContent = `INDEXED · ${indexUsed}`;
  } else if (isUnindexedWarn || si) {
    statusEl.className = "pill warn";
    statusEl.textContent = "UNINDEXED SCAN";
  } else {
    statusEl.className = "pill brand";
    statusEl.textContent = planStrategy;
  }

  let suggestHtml = "";
  if (si) {
    const fields = Array.isArray(si.fields) ? si.fields : [];
    const kind = si.kind || (fields.length > 1 ? "composite" : "scalar");
    suggestHtml = `
      <div class="explain-suggest-box">
        <div style="display:flex;flex-direction:column;gap:5px;min-width:240px;flex:1">
          <div style="display:flex;align-items:center;gap:7px;flex-wrap:wrap">
            <span class="pill warn">${err ? "INDEX_REQUIRED" : "SUGGESTED_INDEX"}</span>
            <strong style="font-size:12px;color:#fef3c7">${escapeHtml(err ? (err.message || "Create this index to execute query") : "Unindexed scan detected — create this index to accelerate query")}</strong>
          </div>
          <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap">
            ${renderPatternTokens(si.collection_pattern || col)}
            <span class="pill">${escapeHtml(kind)}</span>
            ${fields.map((f) => `<span class="pill cyan">${escapeHtml(f.name)} ${escapeHtml(String(f.direction || "asc").toUpperCase())}</span>`).join("")}
          </div>
        </div>
        <button id="explainCreateIdxBtn" class="btn btn-warn btn-sm" data-action="createSuggestedIndexAndRerun">⚡ Create Suggested Index</button>
      </div>
    `;
  }

  const idxRowsHtml = matchingIndexes.length > 0
    ? matchingIndexes.map((ix) => {
        const used = !err && indexUsed && (ix.name === indexUsed || String(ix.id) === String(indexUsed));
        return `
          <div class="explain-idx-row ${used ? "used" : ""}">
            <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap">
              ${used ? '<span class="pill emerald">USED</span>' : ""}
              <strong style="font-family:var(--mono);font-size:12px">#${escapeHtml(ix.id)} ${escapeHtml(ix.name || "unnamed")}</strong>
              <span class="pill ${ix.state === "ready" ? "ok" : "warn"}">${escapeHtml(ix.state || "ready")}</span>
              <span class="pill">${escapeHtml(ix.kind || "scalar")}</span>
            </div>
            <div style="display:flex;align-items:center;gap:5px;flex-wrap:wrap">
              ${(ix.fields || []).map((f) => `<span class="pill cyan">${escapeHtml(f.name)} ${escapeHtml(String(f.direction || "asc").toUpperCase())}</span>`).join("")}
            </div>
          </div>
        `;
      }).join("")
    : `<div style="font-size:11.5px;color:var(--dim);padding:4px 2px">No secondary indexes registered for <code>${escapeHtml(col)}</code>.</div>`;

  bodyEl.innerHTML = `
    <div class="explain-grid">
      <div class="explain-stat">
        <span class="explain-stat-label">plan_strategy</span>
        <span class="explain-stat-val" style="color:${err ? "#fb7185" : (isIndexed ? "#34d399" : (isUnindexedWarn ? "#fbbf24" : "var(--brand-2)"))}">${escapeHtml(planStrategy)}</span>
        <span class="explain-stat-sub">${isIndexed ? "secondary index" : (err ? "rejected by planner" : "collection scan")}</span>
      </div>
      <div class="explain-stat">
        <span class="explain-stat-label">index_used</span>
        <span class="explain-stat-val" style="color:${isIndexed ? "var(--cyan)" : "var(--muted)"}">${escapeHtml(indexUsed)}</span>
        <span class="explain-stat-sub">${matchingIndexes.length} candidate(s)</span>
      </div>
      <div class="explain-stat">
        <span class="explain-stat-label">records_scanned</span>
        <span class="explain-stat-val">${escapeHtml(scanned)}</span>
        <span class="explain-stat-sub">${escapeHtml(returned)} returned (${selectivity})</span>
      </div>
      <div class="explain-stat">
        <span class="explain-stat-label">rls_filtered</span>
        <span class="explain-stat-val" style="color:${rlsFiltered > 0 ? "#fbbf24" : "var(--text)"}">${escapeHtml(rlsFiltered)}</span>
        <span class="explain-stat-sub">${rlsFiltered > 0 ? "hidden by RLS" : "no rows filtered"}</span>
      </div>
      <div class="explain-stat">
        <span class="explain-stat-label">execution_time</span>
        <span class="explain-stat-val" style="color:var(--cyan)">${escapeHtml(elapsedUs)} µs</span>
        <span class="explain-stat-sub">rtt ${rttMs.toFixed(1)} ms</span>
      </div>
    </div>
    ${suggestHtml}
    <div style="display:flex;flex-direction:column;gap:5px">
      <div style="font-size:10.5px;font-weight:700;text-transform:uppercase;letter-spacing:.06em;color:var(--dim)">Indexes Matching <code>${escapeHtml(col)}</code> (${matchingIndexes.length})</div>
      ${idxRowsHtml}
    </div>
  `;
}

async function createSuggestedIndexAndRerun() {
  const si = state.suggestedIndex;
  if (!si) return;
  const btns = [
    document.getElementById("createSuggestedIdxBtn"),
    document.getElementById("explainCreateIdxBtn"),
  ].filter(Boolean);
  for (const btn of btns) {
    btn.disabled = true;
    btn.textContent = "Creating index…";
  }
  const fields = Array.isArray(si.fields) ? si.fields : [];
  const kind = si.kind || (fields.length > 1 ? "composite" : "scalar");
  const body = {
    action: "create",
    id: 0,
    name: si.name || "",
    collection_pattern: si.collection_pattern || document.getElementById("qCol").value.trim(),
    kind,
    fields: fields.map((f) => ({ name: f.name, direction: (f.direction || "asc").toLowerCase() })),
    ...(si.collection_group ? { collection_group: true } : {}),
    ...(kind === "geo" ? { geo_min_level: si.geo_min_level ?? 4, geo_max_level: si.geo_max_level ?? 20 } : {}),
    ...(kind === "vector"
      ? {
          ...(si.dimensions != null ? { dimensions: si.dimensions } : {}),
          ...(si.metric != null ? { metric: si.metric } : {}),
          ...(si.m != null ? { m: si.m } : {}),
          ...(si.ef_construction != null ? { ef_construction: si.ef_construction } : {}),
        }
      : {}),
  };
  const r = await apiJson("/admin/index", {
    method: "POST",
    headers: authHeaders(),
    body: JSON.stringify(body),
  });
  if (!r.ok) {
    for (const btn of btns) {
      btn.disabled = false;
      btn.textContent = "⚡ Create Suggested Index";
    }
    toast(`Index creation failed: ${r.data.message || r.data.error || r.status}`, "err");
    return;
  }
  toast("Suggested index created! Re-running query…", "ok");
  hideIndexRequiredBanner();
  await refreshAll(false);
  await runQuery(true);
}

async function runQuery(resetPage = true) {
  if (resetPage) {
    state.pageCursor = null;
    state.nextCursor = null;
    state.pageNum = 1;
  }

  let body;
  try {
    body = buildQueryRequestBody(true, true);
  } catch (e) {
    toast(e.message, "err");
    return;
  }

  if (!body.collection && !body.collection_group) {
    state.lastQueryBody = body;
    state.lastExplain = null;
    state.lastQueryError = null;
    state.items = [];
    state.groups = null;
    state.nextCursor = null;
    document.getElementById("explainStrip").innerHTML =
      `<span class="pill">Ready — enter a collection path, set a Collection Group, or select one from the sidebar</span>`;
    document.getElementById("docListPane").innerHTML =
      `<div class="empty-state">Enter a collection path (e.g. <code>/notes</code>) or click <strong>+ New Doc</strong> to create your first record.</div>`;
    renderPagination();
    return;
  }

  state.lastQueryBody = body;

  if (document.getElementById("sdkDrawer").classList.contains("open")) {
    updateSdkSnippets();
  }

  const r = await apiJson("/admin/query", {
    method: "POST",
    headers: authHeaders(),
    body: JSON.stringify(body),
  });

  const strip = document.getElementById("explainStrip");
  if (!r.ok) {
    const errCode = String((r.data && r.data.error) || ("HTTP " + r.status));
    const errMsg = (r.data && r.data.message) || "";
    state.lastExplain = null;
    state.lastQueryError = { code: errCode, message: errMsg, rttMs: r.rttMs };
    strip.innerHTML = `
      <span class="pill err">${escapeHtml(errCode)}</span>
      <span style="color:#fca5a5;font-size:12px">${escapeHtml(errMsg)}</span>
      <button type="button" class="btn btn-ghost btn-xs" style="margin-left:auto" data-action="toggleDrawer" data-drawer="explainInspectorDrawer" data-drawer-btn="explainDrawerBtn">⊞ Inspect Plan</button>
    `;
    const serverSuggestion = r.data && r.data.suggested_index;
    const isIdxRequired = errCode.toUpperCase() === "INDEX_REQUIRED";
    if (isIdxRequired) {
      const si = serverSuggestion || inferSuggestedIndexFromQuery(body);
      if (si) {
        showIndexRequiredBanner(errMsg, si);
        const expDrawer = document.getElementById("explainInspectorDrawer");
        if (expDrawer && !expDrawer.classList.contains("open")) {
          toggleDrawer("explainInspectorDrawer", "explainDrawerBtn");
        }
      } else {
        hideIndexRequiredBanner();
      }
    } else {
      hideIndexRequiredBanner();
    }
    renderExplainInspector();
    state.items = [];
    state.groups = null;
    state.nextCursor = null;
    renderDocTable();
    renderPagination();
    return;
  }

  hideIndexRequiredBanner();
  state.lastQueryError = null;
  state.items = Array.isArray(r.data.items) ? r.data.items : [];
  state.groups = Array.isArray(r.data.groups) ? r.data.groups : null;
  state.nextCursor = r.data.next_cursor || null;
  document.getElementById("navDocCount").textContent = state.groups ? state.groups.length : state.items.length;

  const ex = r.data.explain || {};
  const us = ex.elapsed_us ?? 0;
  const planStrategy = ex.plan_strategy || ex.plan_kind || "primary_scan";
  const indexUsed = ex.index_used || ex.index_name || null;
  const unindexedWarn = Boolean(r.data.unindexed_scan_warning);
  state.lastExplain = {
    ...ex,
    plan_strategy: planStrategy,
    index_used: indexUsed,
    unindexed_scan_warning: unindexedWarn,
    rttMs: r.rttMs,
  };

  // Surface suggested_index from server or synthesize one on unindexed scan
  const querySuggested = r.data.suggested_index || ex.suggested_index || (
    (unindexedWarn || (!indexUsed && ((body.filters && body.filters.length > 0) || (body.order_by && body.order_by.length > 0) || Boolean(body.fulltext))))
      ? inferSuggestedIndexFromQuery(body)
      : null
  );
  state.suggestedIndex = querySuggested;

  state.latHistory.push(us);
  if (state.latHistory.length > 40) state.latHistory.shift();
  renderSparkline();

  const planCls = String(planStrategy).includes("index") ? "ok" : (unindexedWarn ? "warn" : "brand");
  const rlsSimActive = document.getElementById("rlsSimEnabled").checked;
  const rlsFiltered = ex.rls_filtered ?? 0;
  const rlsPillHtml = (rlsFiltered > 0 || rlsSimActive)
    ? `<span class="pill ${rlsFiltered > 0 ? "warn" : "purple"}">rls_filtered: ${escapeHtml(rlsFiltered)}</span>`
    : "";
  const unindexedWarnHtml = unindexedWarn
    ? `<span class="pill warn" title="This query performed an unindexed collection scan allowed only in --dev mode. Create an index before production.">⚠ Unindexed scan (--dev)</span>`
    : "";
  const quickCreateHtml = (unindexedWarn && querySuggested)
    ? `<button type="button" class="btn btn-warn btn-xs" data-action="createSuggestedIndexAndRerun">⚡ Create Suggested Index</button>`
    : "";

  strip.innerHTML = `
    <span class="pill ${planCls}">plan: ${escapeHtml(planStrategy)}</span>
    <span class="pill">index: ${escapeHtml(indexUsed || "none")}</span>
    <span class="pill">scanned: ${escapeHtml(ex.records_scanned ?? 0)} → returned: ${escapeHtml(ex.results_returned ?? state.items.length)}</span>
    ${rlsPillHtml}
    ${unindexedWarnHtml}
    ${quickCreateHtml}
    <span class="pill cyan" style="margin-left:auto">engine: ${escapeHtml(us)} µs · rtt: ${r.rttMs.toFixed(1)} ms</span>
    <button type="button" class="btn btn-ghost btn-xs" data-action="toggleDrawer" data-drawer="explainInspectorDrawer" data-drawer-btn="explainDrawerBtn">⊞ Inspect</button>
  `;

  renderExplainInspector();
  renderDocTable();
  renderPagination();

  if (state.selectedPath) {
    const found = state.items.find((it) => it.path === state.selectedPath);
    if (found) selectDoc(found, false);
  } else if (state.items.length > 0) {
    selectDoc(state.items[0], false);
  }
}

function renderPagination() {
  if (Array.isArray(state.groups)) {
    const gcount = state.groups.length;
    document.getElementById("pageMeta").textContent = `Aggregated · ${gcount} group${gcount === 1 ? "" : "s"}`;
    document.getElementById("btnResetPage").disabled = true;
    document.getElementById("btnNextPage").disabled = true;
    return;
  }
  const count = state.items.length;
  document.getElementById("pageMeta").textContent = `Page ${state.pageNum} · ${count} document${count === 1 ? "" : "s"}${state.nextCursor ? " (more available)" : ""}`;
  document.getElementById("btnResetPage").disabled = state.pageNum <= 1 && !state.pageCursor;
  document.getElementById("btnNextPage").disabled = !state.nextCursor;
}

function goNextPage() {
  if (!state.nextCursor) return;
  state.pageCursor = state.nextCursor;
  state.pageNum += 1;
  runQuery(false);
}

function resetToPage1() {
  runQuery(true);
}

/* ===========================
   Document Table & Inspector + CAS
   =========================== */

function renderDocTable() {
  const pane = document.getElementById("docListPane");
  const filter = (document.getElementById("qSearch").value || "").trim().toLowerCase();

  // Render Aggregated Groups table when server returned `groups`
  if (Array.isArray(state.groups)) {
    const groups = filter
      ? state.groups.filter((g) => JSON.stringify(g).toLowerCase().includes(filter))
      : state.groups;
    if (groups.length === 0) {
      pane.innerHTML = `<div class="empty-state">
        <div style="font-size:15px;color:var(--text);font-weight:600;margin-bottom:6px">No aggregation groups returned</div>
        <div>No matching records contributed to this aggregation query.</div>
      </div>`;
      return;
    }
    const keyCols = [];
    const valCols = [];
    for (const g of groups) {
      for (const k of Object.keys(g.key || {})) {
        if (!keyCols.includes(k)) keyCols.push(k);
      }
      for (const v of Object.keys(g.values || {})) {
        if (!valCols.includes(v)) valCols.push(v);
      }
    }
    let html = `<table class="doc-table"><thead><tr>`;
    if (keyCols.length === 0) {
      html += `<th>Group</th>`;
    } else {
      for (const kc of keyCols) html += `<th>Group: ${escapeHtml(kc)}</th>`;
    }
    for (const vc of valCols) html += `<th style="text-align:right">${escapeHtml(vc)}</th>`;
    html += `</tr></thead><tbody>`;
    for (const g of groups) {
      html += `<tr>`;
      if (keyCols.length === 0) {
        html += `<td style="font-family:var(--mono);color:var(--muted)">(all)</td>`;
      } else {
        for (const kc of keyCols) {
          const hasK = g.key && Object.prototype.hasOwnProperty.call(g.key, kc);
          html += `<td>${hasK ? renderValueInlineHtml(g.key[kc]) : '<span style="color:var(--dim);font-style:italic">absent</span>'}</td>`;
        }
      }
      for (const vc of valCols) {
        const val = g.values && Object.prototype.hasOwnProperty.call(g.values, vc) ? g.values[vc] : null;
        html += `<td style="text-align:right;font-family:var(--mono)">${renderValueInlineHtml(val)}</td>`;
      }
      html += `</tr>`;
    }
    html += `</tbody></table>`;
    pane.innerHTML = html;
    return;
  }

  const rows = filter
    ? state.items.filter((it) => it.path.toLowerCase().includes(filter) || JSON.stringify(it.value).toLowerCase().includes(filter))
    : state.items;

  if (rows.length === 0) {
    pane.innerHTML = `<div class="empty-state">
      <div style="font-size:15px;color:var(--text);font-weight:600;margin-bottom:6px">No documents found</div>
      <div>Click <strong>+ New Doc</strong> to insert a record into <code>${escapeHtml(document.getElementById("qCol").value || "/")}</code>.</div>
    </div>`;
    return;
  }

  const isCgQuery = Boolean(state.lastQueryBody && state.lastQueryBody.collection_group);
  let html = `<table class="doc-table"><thead><tr><th>Document ID</th><th>Fields &amp; Typed Values</th><th style="width:120px;text-align:right">Rev / Gen</th></tr></thead><tbody>`;
  for (const it of rows) {
    const id = it.path.split("/").pop();
    const sel = it.path === state.selectedPath ? "selected" : "";
    const badges = [];
    if (typeof it.score === "number" && Number.isFinite(it.score)) {
      badges.push(`<span class="pill ok" style="padding:1px 6px;font-size:10.5px" title="Hybrid RRF / BM25 score">score ${it.score.toFixed(4)}</span>`);
    }
    if (typeof it.bm25_score === "number" && Number.isFinite(it.bm25_score)) {
      badges.push(`<span class="pill brand" style="padding:1px 6px;font-size:10.5px" title="Okapi BM25 lexical score">bm25 ${it.bm25_score.toFixed(3)}</span>`);
    }
    if (typeof it.distance_m === "number" && Number.isFinite(it.distance_m)) {
      const distStr = it.distance_m >= 1000 ? `${(it.distance_m / 1000).toFixed(2)} km` : `${it.distance_m.toFixed(1)} m`;
      badges.push(`<span class="pill cyan" style="padding:1px 6px;font-size:10.5px" title="Haversine distance (${it.distance_m} m)">📍 ${escapeHtml(distStr)}</span>`);
    }
    if (typeof it.distance === "number" && Number.isFinite(it.distance)) {
      badges.push(`<span class="pill purple" style="padding:1px 6px;font-size:10.5px" title="Vector distance">dist ${it.distance.toFixed(4)}</span>`);
    }
    const badgesHtml = badges.length > 0 ? `<div style="display:flex;gap:4px;flex-wrap:wrap;margin-top:4px">${badges.join("")}</div>` : "";
    const parentSubHtml = isCgQuery ? `<div style="font-size:10.5px;color:var(--dim);font-family:var(--mono);margin-top:2px">${escapeHtml(parentCollectionOf(it.path))}</div>` : "";
    html += `<tr class="doc-row ${sel}" data-doc-path="${escapeHtml(it.path)}">
      <td><div class="doc-id">${escapeHtml(id)}</div>${parentSubHtml}${badgesHtml}</td>
      <td>${renderDocPreviewHtml(it.value)}</td>
      <td style="text-align:right;font-family:var(--mono);color:var(--dim);font-size:11.5px">#${escapeHtml(it.revision)} · g${escapeHtml(it.generation)}</td>
    </tr>`;
  }
  html += `</tbody></table>`;
  pane.innerHTML = html;
}

function selectDocByPath(p) {
  const found = state.items.find((it) => it.path === p);
  if (found) selectDoc(found, true);
}

function selectDoc(it, rerender = true) {
  state.selectedPath = it.path;
  state.selectedRevision = it.revision;
  state.selectedGeneration = it.generation;
  hideCasConflict();
  document.getElementById("mPath").value = it.path;
  document.getElementById("mBody").value = JSON.stringify(it.value, null, 2);
  document.getElementById("inspMeta").textContent = `rev #${it.revision} · gen #${it.generation}`;
  updateCasBadge();
  if (rerender) renderDocTable();
}

function newDocument() {
  const col = (document.getElementById("qCol").value.trim() || "/notes").replace(/\/+$/, "");
  const id = "doc-" + Math.random().toString(36).slice(2, 7);
  state.selectedPath = null;
  state.selectedRevision = null;
  state.selectedGeneration = null;
  hideCasConflict();
  document.getElementById("mPath").value = `${col}/${id}`;
  document.getElementById("mBody").value = JSON.stringify({
    title: "New Record",
    status: "todo",
    priority: 1,
    created_at: { "$ts": Date.now() },
  }, null, 2);
  document.getElementById("inspMeta").textContent = "Unsaved draft";
  updateCasBadge();
  renderDocTable();
  document.getElementById("mBody").focus();
}

function updateCasBadge() {
  const pill = document.getElementById("casGenPill");
  const enforced = document.getElementById("mCasEnforce").checked;
  const path = document.getElementById("mPath").value.trim();
  const hasCas = state.selectedPath === path && (state.selectedRevision !== null || state.selectedGeneration !== null);
  if (!hasCas) {
    pill.textContent = "new doc";
    pill.className = "pill";
  } else if (enforced) {
    const revStr = state.selectedRevision !== null ? `rev #${state.selectedRevision}` : "";
    const genStr = state.selectedGeneration !== null ? `gen #${state.selectedGeneration}` : "";
    pill.textContent = `CAS ${[revStr, genStr].filter(Boolean).join(" · ")}`;
    pill.className = "pill ok";
  } else {
    pill.textContent = "CAS off (force)";
    pill.className = "pill warn";
  }
}

function showCasConflict(msg) {
  document.getElementById("casConflictMsg").textContent = msg || "409 Conflict — Document was modified concurrently.";
  document.getElementById("casConflictBanner").classList.add("open");
}

function hideCasConflict() {
  document.getElementById("casConflictBanner").classList.remove("open");
}

async function reloadLatestDoc() {
  const targetPath = document.getElementById("mPath").value.trim();
  hideCasConflict();
  await runQuery(false);
  const found = state.items.find((it) => it.path === targetPath);
  if (found) {
    selectDoc(found, true);
    toast(`Reloaded latest (${found.path} @ rev #${found.revision} · gen #${found.generation})`, "ok");
  } else {
    toast("Document not found in current page (may have been deleted)", "warn");
  }
}

function formatEditorJson() {
  try {
    const obj = JSON.parse(document.getElementById("mBody").value);
    document.getElementById("mBody").value = JSON.stringify(obj, null, 2);
  } catch (e) {
    toast("Invalid JSON: " + e.message, "err");
  }
}

async function commitDoc(op) {
  const path = document.getElementById("mPath").value.trim();
  if (!path) return toast("Path is required", "err");
  let payload = null;
  if (op !== "delete") {
    try { payload = JSON.parse(document.getElementById("mBody").value); }
    catch (e) { return toast("Invalid JSON: " + e.message, "err"); }
  }

  const reqBody = { path, op, payload };
  const enforceCas = document.getElementById("mCasEnforce").checked;
  if (enforceCas && state.selectedPath === path) {
    if (state.selectedRevision !== null && state.selectedRevision !== undefined) {
      reqBody.expected_revision = state.selectedRevision;
    }
    if (state.selectedGeneration !== null && state.selectedGeneration !== undefined) {
      reqBody.expected_generation = state.selectedGeneration;
    }
  }

  const r = await apiJson("/admin/mutate", {
    method: "POST",
    headers: authHeaders("application/json"),
    body: JSON.stringify(reqBody),
  });

  const errCodeUpper = r.data ? String(r.data.error || "").toUpperCase() : "";
  const errSubCodeUpper = r.data ? String(r.data.code || "").toUpperCase() : "";
  if (
    r.status === 409 ||
    errCodeUpper === "CAS_CONFLICT" ||
    errCodeUpper === "TX_CONFLICT" ||
    errCodeUpper === "GENERATION_MISMATCH" ||
    errCodeUpper === "REVISION_MISMATCH" ||
    errSubCodeUpper === "TX_CONFLICT" ||
    errSubCodeUpper === "CAS_CONFLICT" ||
    errSubCodeUpper === "GENERATION_MISMATCH"
  ) {
    const detail = (r.data && r.data.message) ? r.data.message : `Expected rev #${reqBody.expected_revision ?? "?"} / gen #${reqBody.expected_generation ?? "?"}, but document changed on server.`;
    showCasConflict(`409 Conflict — ${detail}`);
    toast("CAS Conflict (409) — click Reload Latest to refresh", "warn");
    return;
  }

  if (!r.ok) {
    return toast(`Commit failed: ${(r.data && (r.data.message || r.data.error)) || r.status}`, "err");
  }

  hideCasConflict();
  if (op === "delete") {
    state.selectedPath = null;
    state.selectedGeneration = null;
    state.selectedRevision = null;
    updateCasBadge();
  } else {
    state.selectedPath = path;
    if (r.data && r.data.generation !== undefined) state.selectedGeneration = r.data.generation;
    if (r.data && r.data.revision !== undefined) state.selectedRevision = r.data.revision;
  }
  toast(`${op.toUpperCase()} committed (rev #${r.data && r.data.revision !== undefined ? r.data.revision : "?"})`, "ok");
  await refreshAll(true);
}

async function deleteActiveDoc() {
  const path = document.getElementById("mPath").value.trim();
  if (!path) return;
  await commitDoc("delete");
}

/* ===========================
   Schema, Boundaries, Indexes & Schema Registry
   =========================== */

const idxFormFields = [{ name: "priority", direction: "asc" }];

function renderIdxFormFields() {
  const wrap = document.getElementById("idxFieldsList");
  wrap.innerHTML = idxFormFields.map((f, i) => `
    <div style="display:flex;gap:6px;align-items:center" data-idx-f="${i}">
      <input data-idx-part="name" value="${escapeHtml(f.name)}" placeholder="field (e.g. status)" style="flex:1;font-family:var(--mono)" />
      <select data-idx-part="direction" style="width:86px">
        <option value="asc" ${f.direction === "asc" ? "selected" : ""}>ASC</option>
        <option value="desc" ${f.direction === "desc" ? "selected" : ""}>DESC</option>
      </select>
      ${idxFormFields.length > 1 ? `<button type="button" class="btn btn-ghost btn-xs" data-remove-idx-f="${i}">×</button>` : ""}
    </div>
  `).join("");
}

function addIdxFieldRow() {
  idxFormFields.push({ name: "", direction: "asc" });
  if (idxFormFields.length > 1 && document.getElementById("idxKind").value === "scalar") {
    document.getElementById("idxKind").value = "composite";
  }
  renderIdxFormFields();
}

function renderSchemaCards() {
  // Boundaries
  document.getElementById("boundariesCards").innerHTML = state.boundaries.map((b) => `
    <div class="item-card">
      <div>
        ${renderPatternTokens(b.pattern)}
        <div style="font-size:11.5px;color:var(--muted);margin-top:4px;font-family:var(--mono)">
          partition: <strong>${escapeHtml(b.partition_source)}</strong>${b.bucket_count ? ` · ${escapeHtml(b.bucket_count)} buckets` : ""}
        </div>
      </div>
      <button class="btn btn-ghost btn-sm" data-pick-col="${escapeHtml(patternToDefaultCollection(b.pattern))}" data-pick-pat="${escapeHtml(b.pattern)}">Browse →</button>
    </div>
  `).join("") || '<div class="empty-state" style="padding:18px">No explicit boundaries (zero-config mode active)</div>';

  // Indexes
  document.getElementById("indexesCards").innerHTML = state.indexes.map((ix) => {
    const extraPills = [];
    if (ix.collection_group) {
      extraPills.push(`<span class="pill purple">collection_group</span>`);
    }
    if (ix.kind === "geo") {
      extraPills.push(`<span class="pill cyan">${escapeHtml(ix.geo_curve || "hilbert64")} L${escapeHtml(ix.geo_min_level ?? 4)}..${escapeHtml(ix.geo_max_level ?? 20)}</span>`);
    } else if (ix.kind === "vector" && ix.dimensions) {
      extraPills.push(`<span class="pill cyan">${escapeHtml(ix.dimensions)}D · ${escapeHtml(ix.metric || "cosine")}</span>`);
    }
    return `
    <div class="item-card">
      <div style="min-width:0">
        <div style="display:flex;align-items:center;gap:7px;flex-wrap:wrap">
          <strong style="font-family:var(--mono)">#${escapeHtml(ix.id)} ${escapeHtml(ix.name || "unnamed")}</strong>
          <span class="pill ${ix.state === "ready" ? "ok" : "warn"}">${escapeHtml(ix.state || "ready")}</span>
          <span class="pill">${escapeHtml(ix.kind || "scalar")}</span>
          ${extraPills.join("")}
        </div>
        <div style="margin-top:5px">${renderPatternTokens(ix.collection_pattern)}</div>
        <div style="margin-top:5px;display:flex;gap:5px;flex-wrap:wrap">
          ${(ix.fields || []).map((f) => `<span class="pill cyan">${escapeHtml(f.name)} ${escapeHtml(String(f.direction || "asc").toUpperCase())}</span>`).join("")}
        </div>
      </div>
      <button class="btn btn-danger btn-xs" data-drop-idx="${escapeHtml(ix.id)}" data-drop-idx-name="${escapeHtml(ix.name || ("#" + ix.id))}">Drop</button>
    </div>
  `;
  }).join("") || '<div style="color:var(--muted);padding:12px 0;font-size:12.5px">No secondary indexes registered yet.</div>';

  // Schema Validation Rules
  document.getElementById("schemaRulesCards").innerHTML = state.schemas.map((sr, i) => {
    const pat = sr.collection_pattern || sr.pattern || "";
    const mode = sr.mode || (sr.strict_fields ? "strict" : "warn");
    const modeCls = mode === "strict" ? "err" : (mode === "warn" ? "warn" : "");
    let fieldsHtml = "";
    if (Array.isArray(sr.fields)) {
      fieldsHtml = sr.fields.map((f) => {
        const fname = f.name || "";
        const ftype = f.type || f.field_type || "any";
        const req = f.required ? "*" : "";
        return `<span class="pill cyan">${escapeHtml(fname)}${req}: ${escapeHtml(ftype)}</span>`;
      }).join("");
    } else if (sr.fields && typeof sr.fields === "object") {
      fieldsHtml = Object.entries(sr.fields).map(([k, v]) => {
        const desc = typeof v === "string" ? v : (v && (v.type || v.field_type) ? `${v.type || v.field_type}${v.required ? "*" : ""}` : JSON.stringify(v));
        return `<span class="pill cyan">${escapeHtml(k)}: ${escapeHtml(desc)}</span>`;
      }).join("");
    }
    return `
      <div class="item-card">
        <div style="min-width:0;flex:1">
          <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
            ${renderPatternTokens(pat)}
            <span class="pill ${modeCls}">mode: ${escapeHtml(mode)}</span>
          </div>
          <div style="margin-top:6px;display:flex;gap:5px;flex-wrap:wrap">${fieldsHtml || '<span style="color:var(--dim);font-size:11.5px">No field rules</span>'}</div>
        </div>
        <div style="display:flex;gap:6px;flex-shrink:0">
          <button class="btn btn-ghost btn-xs" data-edit-schema="${i}">Edit</button>
          <button class="btn btn-danger btn-xs" data-del-schema="${escapeHtml(pat)}">Delete</button>
        </div>
      </div>
    `;
  }).join("") || '<div style="color:var(--muted);padding:10px 0;font-size:12.5px">No schema validation rules configured yet.</div>';
}

async function addBoundary() {
  const pattern = document.getElementById("bPat").value.trim();
  const partition_source = document.getElementById("bPart").value.trim() || "default";
  if (!pattern) return toast("Pattern is required", "err");
  const r = await apiJson("/admin/boundaries", {
    method: "POST",
    headers: authHeaders(),
    body: JSON.stringify({ pattern, partition_source, partition_is_literal: !pattern.includes("$" + partition_source) }),
  });
  if (!r.ok) return toast("Failed: " + ((r.data && (r.data.message || r.data.error)) || r.status), "err");
  document.getElementById("bPat").value = "";
  toast(`Boundary ${pattern} saved`, "ok");
  refreshAll(false);
}

async function createIndex() {
  const id = parseInt(document.getElementById("idxId").value, 10) || 0;
  const name = document.getElementById("idxName").value.trim();
  const collection_pattern = document.getElementById("idxPat").value.trim();
  const kind = document.getElementById("idxKind").value;
  const collection_group = Boolean(document.getElementById("idxColGroup")?.checked);
  const fields = idxFormFields
    .map((f) => ({ name: (f.name || "").trim(), direction: f.direction || "asc" }))
    .filter((f) => f.name.length > 0);

  const allowEmpty = kind === "fulltext" || (kind === "scalar" && collection_group);
  if (!collection_pattern || (!allowEmpty && fields.length === 0)) {
    return toast("Collection pattern and at least one field are required", "err");
  }

  const payload = { action: "create", id, name, collection_pattern, kind, fields };
  if (collection_group) {
    payload.collection_group = true;
  }
  if (kind === "vector") {
    const dims = parseInt(document.getElementById("idxVecDims")?.value, 10) || 0;
    const metric = document.getElementById("idxVecMetric")?.value || "cosine";
    if (dims < 1 || dims > 4096) {
      return toast("Vector index dimensions must be 1..4096", "err");
    }
    payload.dimensions = dims;
    payload.metric = metric;
  } else if (kind === "geo") {
    const minL = parseInt(document.getElementById("idxGeoMinLevel")?.value, 10) || 4;
    const maxL = parseInt(document.getElementById("idxGeoMaxLevel")?.value, 10) || 20;
    if (minL < 1 || minL > 30 || maxL < 1 || maxL > 30 || minL > maxL) {
      return toast("Geo levels must be 1..30 with geo_min_level <= geo_max_level", "err");
    }
    payload.geo_min_level = minL;
    payload.geo_max_level = maxL;
  }

  const r = await apiJson("/admin/index", {
    method: "POST",
    headers: authHeaders(),
    body: JSON.stringify(payload),
  });
  if (!r.ok) {
    return toast(`Create index failed: ${(r.data && (r.data.message || r.data.error)) || r.status}`, "err");
  }
  toast(`Index ${name || collection_pattern} created`, "ok");
  refreshAll(false);
}

async function dropIndex(id, label) {
  const r = await apiJson("/admin/index", {
    method: "POST",
    headers: authHeaders(),
    body: JSON.stringify({ action: "drop", id: Number(id) }),
  });
  if (!r.ok) {
    return toast(`Drop index failed: ${(r.data && (r.data.message || r.data.error)) || r.status}`, "err");
  }
  toast(`Dropped index ${label}`, "ok");
  refreshAll(false);
}

function fillSchemaRuleExample() {
  if (!document.getElementById("srPattern").value.trim()) {
    document.getElementById("srPattern").value = document.getElementById("qCol").value.trim() || "/orgs/$orgId/posts";
  }
  document.getElementById("srFields").value = JSON.stringify([
    { name: "title", type: "string", required: true },
    { name: "status", type: "string", required: true },
    { name: "priority", type: "int64", required: false },
    { name: "created_at", type: "timestamp", required: false },
  ], null, 2);
}

function editSchemaRule(idx) {
  const sr = state.schemas[idx];
  if (!sr) return;
  document.getElementById("srPattern").value = sr.collection_pattern || sr.pattern || "";
  document.getElementById("srMode").value = sr.mode || "strict";
  document.getElementById("srFields").value = JSON.stringify(sr.fields || [], null, 2);
  document.getElementById("srPattern").focus();
}

async function saveSchemaRule() {
  const collection_pattern = document.getElementById("srPattern").value.trim();
  const mode = document.getElementById("srMode").value;
  if (!collection_pattern) return toast("collection_pattern is required", "err");
  let fields;
  try {
    fields = JSON.parse(document.getElementById("srFields").value);
  } catch (e) {
    return toast("Invalid fields JSON: " + e.message, "err");
  }
  const r = await apiJson("/admin/schema/rules", {
    method: "POST",
    headers: authHeaders(),
    body: JSON.stringify({ collection_pattern, mode, fields }),
  });
  if (!r.ok) {
    return toast(`Save schema rule failed: ${(r.data && (r.data.message || r.data.error)) || r.status}`, "err");
  }
  toast(`Schema rule saved (${collection_pattern} · ${mode})`, "ok");
  refreshAll(false);
}

async function deleteSchemaRule(pattern) {
  const r = await apiJson("/admin/schema/rules?collection=" + encodeURIComponent(pattern), {
    method: "DELETE",
    headers: authHeaders("application/json"),
  });
  if (!r.ok) {
    return toast(`Delete schema rule failed: ${(r.data && (r.data.message || r.data.error)) || r.status}`, "err");
  }
  toast(`Deleted schema rule for ${pattern}`, "ok");
  refreshAll(false);
}

/* ===========================
   Security & RLS Management
   =========================== */

function applyRlsPreset(kind) {
  if (kind === "org") {
    for (const id of ["rlsGet", "rlsList", "rlsCreate", "rlsUpdate", "rlsDelete"]) document.getElementById(id).value = "isMember($orgId)";
  } else if (kind === "public") {
    document.getElementById("rlsGet").value = "true";
    document.getElementById("rlsList").value = "true";
    for (const id of ["rlsCreate", "rlsUpdate", "rlsDelete"]) document.getElementById(id).value = "auth.authenticated == true";
  } else if (kind === "owner") {
    for (const id of ["rlsGet", "rlsList", "rlsCreate", "rlsUpdate", "rlsDelete"]) document.getElementById(id).value = "auth.authenticated == true && record.ownerId == auth.uid";
  }
}

async function saveRls() {
  const body = {
    pattern: document.getElementById("rlsPat").value.trim(),
    can_get: document.getElementById("rlsGet").value.trim() || undefined,
    can_list: document.getElementById("rlsList").value.trim() || undefined,
    can_create: document.getElementById("rlsCreate").value.trim() || undefined,
    can_update: document.getElementById("rlsUpdate").value.trim() || undefined,
    can_delete: document.getElementById("rlsDelete").value.trim() || undefined,
  };
  const r = await apiJson("/admin/rls", { method: "POST", headers: authHeaders(), body: JSON.stringify(body) });
  if (!r.ok) return toast(`RLS error: ${(r.data && (r.data.message || r.data.error)) || r.status}`, "err");
  toast(`RLS applied (security_version = ${r.data.security_version})`, "ok");
  refreshAll(false);
}

async function grantMembership() {
  const r = await apiJson("/admin/memberships", {
    method: "POST",
    headers: authHeaders(),
    body: JSON.stringify({
      org_id: document.getElementById("memOrg").value.trim(),
      uid: document.getElementById("memUid").value.trim(),
      role: document.getElementById("memRole").value.trim(),
    }),
  });
  if (!r.ok) return toast(`Grant failed: ${(r.data && r.data.error) || r.status}`, "err");
  toast(`Membership granted (sec_ver ${r.data.security_version})`, "ok");
  refreshAll(false);
}

async function revokeMembership() {
  const r = await apiJson("/admin/memberships", {
    method: "DELETE",
    headers: authHeaders(),
    body: JSON.stringify({
      org_id: document.getElementById("memOrg").value.trim(),
      uid: document.getElementById("memUid").value.trim(),
    }),
  });
  if (!r.ok) return toast(`Revoke failed: ${(r.data && r.data.error) || r.status}`, "err");
  toast(`Membership revoked immediately (sec_ver ${r.data.security_version})`, "ok");
  refreshAll(false);
}

/* ===========================
   RLS Policy Simulator (POST /admin/rls/simulate)
   =========================== */

function applySimPreset(preset) {
  if (preset === "ownerUpdate") {
    document.getElementById("simPath").value = "/orgs/acme/posts/post-1";
    document.getElementById("simOp").value = "update";
    document.getElementById("simUid").value = "alice";
    document.getElementById("simRole").value = "member";
    document.getElementById("simClaims").value = '{"org_id":"acme"}';
    document.getElementById("simExpr").value = "";
    document.getElementById("simRecord").value = JSON.stringify({ authorId: "alice", visibility: "private", title: "Draft" }, null, 2);
    document.getElementById("simNewRecord").value = JSON.stringify({ authorId: "alice", visibility: "public", title: "Published" }, null, 2);
  } else if (preset === "publicGet") {
    document.getElementById("simPath").value = "/orgs/acme/posts/post-1";
    document.getElementById("simOp").value = "get";
    document.getElementById("simUid").value = "";
    document.getElementById("simRole").value = "";
    document.getElementById("simClaims").value = "{}";
    document.getElementById("simExpr").value = "record.visibility == 'public'";
    document.getElementById("simRecord").value = JSON.stringify({ authorId: "alice", visibility: "public" }, null, 2);
    document.getElementById("simNewRecord").value = "";
  } else if (preset === "deniedDelete") {
    document.getElementById("simPath").value = "/orgs/acme/posts/post-1";
    document.getElementById("simOp").value = "delete";
    document.getElementById("simUid").value = "bob";
    document.getElementById("simRole").value = "member";
    document.getElementById("simClaims").value = '{"org_id":"acme"}';
    document.getElementById("simExpr").value = "auth.claims.role == 'admin'";
    document.getElementById("simRecord").value = JSON.stringify({ authorId: "alice", visibility: "private" }, null, 2);
    document.getElementById("simNewRecord").value = "";
  }
  toast("Loaded RLS simulator preset", "ok");
}

function prefillSimulatorFromEditor() {
  const pat = document.getElementById("rlsPat").value.trim() || "/orgs/$orgId/posts/$postId";
  const concretePath = "/" + pat.split("/").filter(Boolean).map((seg) => {
    if (!seg.startsWith("$")) return seg;
    const low = seg.toLowerCase();
    if (low.includes("org")) return "acme";
    if (low.includes("ws")) return "demo";
    return "doc-1";
  }).join("/");
  const op = document.getElementById("simOp").value || "get";
  const opMap = {
    get: "rlsGet",
    list: "rlsList",
    create: "rlsCreate",
    update: "rlsUpdate",
    delete: "rlsDelete",
  };
  const exprVal = document.getElementById(opMap[op] || "rlsGet").value.trim();
  document.getElementById("simPath").value = concretePath;
  document.getElementById("simExpr").value = exprVal;
  const card = document.getElementById("rlsSimulatorCard");
  if (card) card.scrollIntoView({ behavior: "smooth", block: "start" });
  toast("Copied policy editor fields into RLS Simulator", "ok");
}

function clearRlsSimulatorResult() {
  const box = document.getElementById("simResultBox");
  if (box) box.innerHTML = "";
}

function parseOptionalJsonObj(rawText, fieldLabel) {
  const trimmed = String(rawText || "").trim();
  if (!trimmed) return null;
  let parsed;
  try {
    parsed = JSON.parse(trimmed);
  } catch (e) {
    throw new Error(`Invalid ${fieldLabel} JSON: ${e.message}`);
  }
  if (parsed !== null && (typeof parsed !== "object" || Array.isArray(parsed))) {
    throw new Error(`${fieldLabel} must be a JSON object or null`);
  }
  return parsed;
}

async function runRlsSimulate() {
  const box = document.getElementById("simResultBox");
  const btn = document.getElementById("simRunBtn");
  const targetPath = document.getElementById("simPath").value.trim();
  const operation = document.getElementById("simOp").value;
  const uid = document.getElementById("simUid").value.trim();
  const role = document.getElementById("simRole").value.trim();
  const inlineExpr = document.getElementById("simExpr").value.trim();

  if (!targetPath || !targetPath.startsWith("/")) {
    toast("Target path must start with '/'", "err");
    return;
  }

  let claimsObj = {};
  let recordObj = null;
  let newRecordObj = null;
  try {
    claimsObj = parseOptionalJsonObj(document.getElementById("simClaims").value, "claims") || {};
    recordObj = parseOptionalJsonObj(document.getElementById("simRecord").value, "record");
    newRecordObj = parseOptionalJsonObj(document.getElementById("simNewRecord").value, "new_record");
  } catch (err) {
    box.innerHTML = `
      <div class="sim-verdict fallback">
        <div style="display:flex;align-items:center;gap:8px">
          <span class="pill warn">INPUT ERROR</span>
          <strong>${escapeHtml(err.message)}</strong>
        </div>
      </div>
    `;
    return;
  }

  const mergedClaims = { ...claimsObj };
  if (role && mergedClaims.role === undefined) {
    mergedClaims.role = role;
  }

  const reqPayload = {
    path: targetPath,
    operation,
    auth: {
      uid,
      role: role || undefined,
      authenticated: Boolean(uid),
      claims: mergedClaims,
    },
  };
  if (recordObj !== null) reqPayload.record = recordObj;
  if (newRecordObj !== null) reqPayload.new_record = newRecordObj;
  if (inlineExpr) reqPayload.expression = inlineExpr;

  if (btn) {
    btn.disabled = true;
    btn.textContent = "Simulating…";
  }

  const r = await apiJson("/admin/rls/simulate", {
    method: "POST",
    headers: authHeaders(),
    body: JSON.stringify(reqPayload),
  });

  if (btn) {
    btn.disabled = false;
    btn.textContent = "▶ Simulate RLS Decision";
  }

  if (!r.ok) {
    const isUnsupported = r.status === 404 || r.status === 405 || r.status === 501 || r.status === 0;
    const errTitle = isUnsupported
      ? `RLS Simulator Endpoint Unavailable (HTTP ${r.status || "ERR"})`
      : `Simulation Rejected (HTTP ${r.status})`;
    const errDetail = (r.data && (r.data.message || r.data.error)) || (isUnsupported
      ? "This zdb-server build does not expose POST /admin/rls/simulate yet."
      : "Request failed.");
    box.innerHTML = `
      <div class="sim-verdict fallback">
        <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap">
          <div style="display:flex;align-items:center;gap:8px">
            <span class="pill warn">${isUnsupported ? "FALLBACK" : "ERROR"}</span>
            <strong>${escapeHtml(errTitle)}</strong>
          </div>
          <span class="pill">${r.rttMs.toFixed(1)} ms</span>
        </div>
        <div style="font-size:12px;line-height:1.5">${escapeHtml(errDetail)}</div>
        ${isUnsupported ? `
          <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;font-size:11.5px;color:#fde68a">
            <span>Upgrade <code>zdb-server</code> for dry-run policy simulation, or test live collection queries with <strong>Test As (RLS)</strong> in Data Explorer.</span>
            <button type="button" class="btn btn-purple btn-xs" data-action="openRlsSimulatorInExplorer">Open Explorer Test As →</button>
          </div>
        ` : ""}
      </div>
    `;
    return;
  }

  const d = r.data || {};
  const allowed = Boolean(d.allowed ?? d.allow ?? d.result);
  const verdictCls = allowed ? "allow" : "deny";
  const matchedPattern = d.matched_pattern ?? d.policy_pattern ?? d.pattern ?? (inlineExpr ? "(inline expression)" : "(no matching policy — default deny)");
  const evaluatedExpr = d.evaluated_expression ?? d.expression ?? d.expr ?? inlineExpr ?? "(default deny)";
  const reason = d.reason ?? d.message ?? "";
  const elapsedLabel = d.elapsed_us !== undefined ? `${d.elapsed_us} µs · ` : "";

  box.innerHTML = `
    <div class="sim-verdict ${verdictCls}">
      <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap">
        <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap">
          <span class="verdict-badge ${verdictCls}">${allowed ? "✓ ALLOW" : "✕ DENY"}</span>
          <span class="pill">${escapeHtml(operation.toUpperCase())}</span>
          <code style="font-size:12px">${escapeHtml(targetPath)}</code>
          <span class="pill">${uid ? `uid=${escapeHtml(uid)}` : "anonymous"}${role ? ` · role=${escapeHtml(role)}` : ""}</span>
        </div>
        <span class="pill cyan">${escapeHtml(elapsedLabel)}${r.rttMs.toFixed(1)} ms</span>
      </div>
      <div style="display:grid;grid-template-columns:1fr 2fr;gap:12px;align-items:start">
        <div>
          <div class="field-label">Matched Policy Pattern</div>
          <div>${String(matchedPattern).startsWith("/") ? renderPatternTokens(matchedPattern) : `<span class="pill">${escapeHtml(matchedPattern)}</span>`}</div>
        </div>
        <div>
          <div class="field-label">Evaluated Expression</div>
          <pre class="sim-expr-pre">${escapeHtml(evaluatedExpr)}</pre>
        </div>
      </div>
      ${reason ? `<div style="font-size:11.5px;color:var(--muted)">Detail: ${escapeHtml(reason)}</div>` : ""}
    </div>
  `;
}

async function compactRaft() {
  const r = await apiJson("/admin/raft/compact", { method: "POST", headers: authHeaders() });
  if (!r.ok) return toast(`Compact: ${(r.data && r.data.error) || r.status}`, "err");
  toast(`Compacted ${r.data.compacted_groups} Raft group(s)`, "ok");
  refreshAll(false);
}

/* ===========================
   ZDB v1 Binary Wire Protocol (Real Live WebSocket)
   =========================== */

class WireWriter {
  constructor(cap = 128) {
    this.buf = new Uint8Array(cap);
    this.dv = new DataView(this.buf.buffer);
    this.pos = 0;
  }
  ensure(n) {
    if (this.pos + n <= this.buf.length) return;
    let nextCap = this.buf.length * 2;
    while (nextCap < this.pos + n) nextCap *= 2;
    const next = new Uint8Array(nextCap);
    next.set(this.buf.subarray(0, this.pos));
    this.buf = next;
    this.dv = new DataView(this.buf.buffer);
  }
  u8(v) { this.ensure(1); this.buf[this.pos++] = v & 0xff; }
  u32(v) { this.ensure(4); this.dv.setUint32(this.pos, v >>> 0, true); this.pos += 4; }
  u64(v) { this.ensure(8); this.dv.setBigUint64(this.pos, BigInt.asUintN(64, BigInt(v)), true); this.pos += 8; }
  str(s) {
    const b = textEncoder.encode(s);
    this.u32(b.length);
    this.ensure(b.length);
    this.buf.set(b, this.pos);
    this.pos += b.length;
  }
  finish() { return this.buf.slice(0, this.pos); }
}

class WireReader {
  constructor(u8) {
    this.buf = u8;
    this.dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
    this.pos = 0;
  }
  get remaining() { return this.buf.length - this.pos; }
  need(n) {
    if (n < 0 || this.pos + n > this.buf.length) throw new Error("Wire EOF");
  }
  u8() { this.need(1); return this.buf[this.pos++]; }
  u16() { this.need(2); const v = this.dv.getUint16(this.pos, true); this.pos += 2; return v; }
  u32() { this.need(4); const v = this.dv.getUint32(this.pos, true); this.pos += 4; return v; }
  u64() { this.need(8); const v = this.dv.getBigUint64(this.pos, true); this.pos += 8; return v; }
  i64() { this.need(8); const v = this.dv.getBigInt64(this.pos, true); this.pos += 8; return v; }
  f64() { this.need(8); const v = this.dv.getFloat64(this.pos, true); this.pos += 8; return v; }
  bytes() {
    const len = this.u32();
    this.need(len);
    const out = this.buf.slice(this.pos, this.pos + len);
    this.pos += len;
    return out;
  }
  str() {
    const len = this.u32();
    this.need(len);
    const s = textDecoder.decode(this.buf.subarray(this.pos, this.pos + len));
    this.pos += len;
    return s;
  }
  skipValue(depth = 0) {
    if (depth > 64) throw new Error("Wire depth");
    const tag = this.u8();
    switch (tag) {
      case 0: case 1: return null;
      case 2: return this.u8() !== 0;
      case 3: return this.i64();
      case 4: return this.f64();
      case 5: return this.i64();
      case 6: return this.str();
      case 7: return this.bytes();
      case 8: return this.str();
      case 9: {
        const len = this.u32();
        for (let i = 0; i < len; i++) this.skipValue(depth + 1);
        return null;
      }
      case 10: {
        const cnt = this.u32();
        for (let i = 0; i < cnt; i++) {
          this.str();
          this.skipValue(depth + 1);
        }
        return null;
      }
      default:
        throw new Error("Unknown wire tag: " + tag);
    }
  }
}

function encodeWireFrame(msgType, reqId, payload = new Uint8Array(0)) {
  const out = new Uint8Array(WS_HEADER_SIZE + payload.length);
  const dv = new DataView(out.buffer);
  dv.setUint16(0, WS_MAGIC, true);
  out[2] = WS_VERSION;
  out[3] = msgType;
  dv.setUint16(4, 0, true);
  dv.setUint16(6, 0, true);
  dv.setUint32(8, reqId >>> 0, true);
  dv.setUint32(12, payload.length >>> 0, true);
  if (payload.length > 0) out.set(payload, WS_HEADER_SIZE);
  return out;
}

function nextWsReqId() {
  wsState.reqId = (wsState.reqId + 1) >>> 0;
  if (wsState.reqId === 0) wsState.reqId = 1;
  return wsState.reqId;
}

function updateLiveWsUi(mode) {
  const btn = document.getElementById("liveBtn");
  const statusPill = document.getElementById("liveFeedStatus");
  document.getElementById("liveFeedBadge").textContent = String(wsState.eventCount);

  if (!wsState.enabled) {
    btn.className = "btn btn-ghost btn-sm";
    btn.innerHTML = "○ Live WS";
    statusPill.className = "pill";
    statusPill.textContent = "Disconnected";
    return;
  }
  if (mode === "live") {
    btn.className = "btn btn-ok btn-sm";
    btn.innerHTML = `<span class="dot pulse" style="background:var(--ok)"></span>LIVE WS · ${wsState.eventCount}`;
    statusPill.className = "pill ok";
    statusPill.textContent = wsState.subscribedPath
      ? `Subscribed #${wsState.subscriptionId ?? "?"} → ${wsState.subscribedPath}`
      : "Connected (/ws)";
  } else if (mode === "reconnecting") {
    btn.className = "btn btn-ghost btn-sm";
    btn.innerHTML = `<span class="dot" style="background:var(--warn)"></span>WS Reconnecting…`;
    statusPill.className = "pill warn";
    statusPill.textContent = `Reconnecting (attempt ${wsState.reconnectAttempt})…`;
  } else {
    btn.className = "btn btn-ghost btn-sm";
    btn.innerHTML = `<span class="dot" style="background:var(--cyan)"></span>WS Connecting…`;
    statusPill.className = "pill cyan";
    statusPill.textContent = "Connecting to /ws…";
  }
}

function pushLiveEvent(ev) {
  state.liveEvents.unshift(ev);
  if (state.liveEvents.length > 100) state.liveEvents.length = 100;
  renderLiveFeed();
}

function renderLiveFeed() {
  const list = document.getElementById("liveFeedList");
  if (state.liveEvents.length === 0) {
    list.innerHTML = `<div style="font-size:12px;color:var(--dim);padding:6px 2px">${wsState.enabled ? "Listening for live deltas on <code>/ws</code>…" : "Enable <strong>Live WS</strong> in the top bar to stream real-time binary protocol deltas from <code>/ws</code>."}</div>`;
    return;
  }
  list.innerHTML = state.liveEvents.map((ev) => `
    <div class="live-ev">
      <span class="ev-op ${escapeHtml(ev.op)}">${escapeHtml(ev.op)}</span>
      <span style="color:var(--cyan);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;flex:1" title="${escapeHtml(ev.path)}">${escapeHtml(ev.path)}</span>
      ${ev.fields && ev.fields.length ? `<span style="color:var(--muted)">[${escapeHtml(ev.fields.join(", "))}]</span>` : ""}
      ${ev.rev !== undefined && ev.rev !== null ? `<span style="color:var(--dim)">rev #${escapeHtml(String(ev.rev))}</span>` : ""}
      <span style="color:var(--dim);flex-shrink:0">${escapeHtml(ev.time)}</span>
    </div>
  `).join("");
}

function clearLiveFeed() {
  state.liveEvents = [];
  wsState.eventCount = 0;
  renderLiveFeed();
  updateLiveWsUi(wsState.connected ? "live" : (wsState.enabled ? "reconnecting" : "off"));
}

function sendUnsubscribeIfActive() {
  if (wsState.socket && wsState.socket.readyState === WebSocket.OPEN && wsState.subscriptionId !== null) {
    try {
      const w = new WireWriter(8);
      w.u64(wsState.subscriptionId);
      wsState.socket.send(encodeWireFrame(MSG.UNSUBSCRIBE_REQ, nextWsReqId(), w.finish()));
    } catch { /* ignore */ }
  }
  wsState.subscriptionId = null;
  wsState.subscribedPath = null;
}

function subscribeActiveCollection() {
  if (!wsState.socket || wsState.socket.readyState !== WebSocket.OPEN) return;
  const col = document.getElementById("qCol").value.trim();
  if (!col || !col.startsWith("/")) return;

  if (wsState.subscriptionId !== null) {
    sendUnsubscribeIfActive();
  }
  wsState.subscribedPath = col;
  const w = new WireWriter(64);
  w.str(col);
  w.u8(1); // SUBTREE / DIRECT_COLLECTION = 1
  w.u8(0); // no cursor
  wsState.socket.send(encodeWireFrame(MSG.SUBSCRIBE_REQ, nextWsReqId(), w.finish()));
}

function scheduleLiveRefresh() {
  if (wsState.refreshDebounce) clearTimeout(wsState.refreshDebounce);
  wsState.refreshDebounce = setTimeout(() => {
    wsState.refreshDebounce = null;
    if (state.tab === "explorer") {
      runQuery(false);
    }
    refreshAll(false);
  }, 180);
}

function handleWsBinaryFrame(ab) {
  const bytes = new Uint8Array(ab);
  if (bytes.length < WS_HEADER_SIZE) return;
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const magic = dv.getUint16(0, true);
  const version = bytes[2];
  if (magic !== WS_MAGIC || version !== WS_VERSION) return;
  const msgType = bytes[3];
  const reqId = dv.getUint32(8, true);
  const payloadLen = dv.getUint32(12, true);
  if (WS_HEADER_SIZE + payloadLen > bytes.length) return;
  const payload = bytes.subarray(WS_HEADER_SIZE, WS_HEADER_SIZE + payloadLen);

  const nowStr = new Date().toTimeString().slice(0, 8);

  if (msgType === MSG.PING) {
    if (wsState.socket && wsState.socket.readyState === WebSocket.OPEN) {
      wsState.socket.send(encodeWireFrame(MSG.PONG, reqId, payload));
    }
    return;
  }
  if (msgType === MSG.PONG) {
    return;
  }

  try {
    const r = new WireReader(payload);
    if (msgType === MSG.AUTH_RESP) {
      const ok = r.u8() !== 0;
      const subject = r.str();
      const secVer = r.u64();
      if (ok) {
        pushLiveEvent({ op: "SYSTEM", path: `Authenticated as ${subject || "admin"} (sec_ver ${secVer})`, fields: [], rev: null, time: nowStr });
        subscribeActiveCollection();
      } else {
        pushLiveEvent({ op: "RESYNC", path: "WS Auth rejected — check Bearer JWT", fields: [], rev: null, time: nowStr });
        toast("Live WS authentication rejected", "err");
      }
      return;
    }

    if (msgType === MSG.SUBSCRIBE_ACK) {
      const subId = r.u64();
      wsState.subscriptionId = subId;
      const dbEpoch = r.u64();
      const partId = r.str();
      const rev = r.u64();
      r.u64(); // queryHash
      const secVer = r.u64();
      document.getElementById("metaEpoch").textContent = `epoch ${dbEpoch}`;
      document.getElementById("metaSec").textContent = `sec_ver ${secVer}`;
      updateLiveWsUi("live");
      pushLiveEvent({
        op: "SYSTEM",
        path: `Subscribed #${subId} → ${wsState.subscribedPath} (${partId || "default"})`,
        fields: [],
        rev: rev.toString(),
        time: nowStr,
      });
      return;
    }

    if (msgType === MSG.SUBSCRIBE_DELTA) {
      r.u64(); // subId
      const dbEpoch = r.u64();
      const secVer = r.u64();
      const count = r.u32();
      document.getElementById("metaEpoch").textContent = `epoch ${dbEpoch}`;
      document.getElementById("metaSec").textContent = `sec_ver ${secVer}`;
      for (let i = 0; i < count; i++) {
        r.str(); // partitionId
        const rev = r.u64();
        r.u32(); // ordinal
        r.u64(); // txId
        r.str(); // mutationId
        const recordPath = r.str();
        const opCode = r.u8();
        const cfCount = r.u32();
        const changedFields = [];
        for (let j = 0; j < cfCount; j++) changedFields.push(r.str());
        r.skipValue(0); // beforeIndexedFields
        r.skipValue(0); // afterOrDelta
        wsState.eventCount += 1;
        const opName = CHANGE_OP_NAMES[opCode] || ("OP_" + opCode);
        const displayPath = recordPath || (opName === "VIEW_INVALIDATE" ? (wsState.subscribedPath || "(view invalidated)") : "(unknown path)");
        pushLiveEvent({
          op: opName,
          path: displayPath,
          fields: changedFields,
          rev: rev.toString(),
          time: nowStr,
        });
      }
      updateLiveWsUi("live");
      if (count > 0) scheduleLiveRefresh();
      return;
    }

    if (msgType === MSG.SUBSCRIBE_RESYNC) {
      r.u64(); // subId
      const code = r.u16();
      const reason = r.u8();
      const message = r.str();
      wsState.subscriptionId = null;
      pushLiveEvent({ op: "RESYNC", path: `Resync requested (code ${code}, reason ${reason}): ${message}`, fields: [], rev: null, time: nowStr });
      subscribeActiveCollection();
      scheduleLiveRefresh();
      return;
    }

    if (msgType === MSG.ERROR_RESP) {
      const code = r.u16();
      const message = r.str();
      pushLiveEvent({ op: "RESYNC", path: `WS Error #${code}: ${message}`, fields: [], rev: null, time: nowStr });
    }
  } catch (err) {
    pushLiveEvent({ op: "RESYNC", path: `Frame decode error: ${err.message}`, fields: [], rev: null, time: nowStr });
  }
}

function clearWsTimers() {
  if (wsState.reconnectTimer) { clearTimeout(wsState.reconnectTimer); wsState.reconnectTimer = null; }
  if (wsState.pingTimer) { clearInterval(wsState.pingTimer); wsState.pingTimer = null; }
  if (wsState.refreshDebounce) { clearTimeout(wsState.refreshDebounce); wsState.refreshDebounce = null; }
}

function connectLiveWs() {
  if (!wsState.enabled) return;
  if (location.protocol !== "http:" && location.protocol !== "https:") {
    updateLiveWsUi("off");
    return;
  }
  clearWsTimers();
  updateLiveWsUi("connecting");

  const wsUrl = (location.protocol === "https:" ? "wss://" : "ws://") + location.host + "/ws";
  let sock;
  try {
    sock = new WebSocket(wsUrl);
  } catch {
    scheduleWsReconnect();
    return;
  }
  sock.binaryType = "arraybuffer";
  wsState.socket = sock;

  sock.onopen = () => {
    if (wsState.socket !== sock) return;
    wsState.connected = true;
    wsState.reconnectAttempt = 0;
    updateLiveWsUi("live");

    const tok = document.getElementById("tokenInput").value.trim();
    if (tok) {
      const w = new WireWriter(128);
      w.str(tok);
      sock.send(encodeWireFrame(MSG.AUTH_REQ, nextWsReqId(), w.finish()));
    } else {
      subscribeActiveCollection();
    }

    wsState.pingTimer = setInterval(() => {
      if (wsState.socket && wsState.socket.readyState === WebSocket.OPEN) {
        wsState.socket.send(encodeWireFrame(MSG.PING, nextWsReqId()));
      }
    }, 20000);
  };

  sock.onmessage = (e) => {
    if (wsState.socket !== sock) return;
    if (e.data instanceof ArrayBuffer) {
      handleWsBinaryFrame(e.data);
    } else if (e.data instanceof Blob) {
      e.data.arrayBuffer().then(handleWsBinaryFrame).catch(() => {});
    }
  };

  sock.onerror = () => {
    // onclose handles backoff reconnect
  };

  sock.onclose = () => {
    if (wsState.socket !== sock) return;
    wsState.socket = null;
    wsState.connected = false;
    wsState.subscriptionId = null;
    clearWsTimers();
    if (wsState.enabled) {
      scheduleWsReconnect();
    } else {
      updateLiveWsUi("off");
    }
  };
}

function scheduleWsReconnect() {
  if (!wsState.enabled) return;
  wsState.reconnectAttempt += 1;
  const base = Math.min(15000, 500 * Math.pow(2, Math.min(wsState.reconnectAttempt - 1, 5)));
  const jitter = Math.round(base * (0.8 + Math.random() * 0.4));
  updateLiveWsUi("reconnecting");
  wsState.reconnectTimer = setTimeout(() => {
    wsState.reconnectTimer = null;
    if (wsState.enabled) connectLiveWs();
  }, jitter);
}

function disconnectLiveWs() {
  wsState.enabled = false;
  clearWsTimers();
  sendUnsubscribeIfActive();
  if (wsState.socket) {
    const s = wsState.socket;
    wsState.socket = null;
    try { s.close(1000, "studio toggled off"); } catch { /* ignore */ }
  }
  wsState.connected = false;
  wsState.reconnectAttempt = 0;
  updateLiveWsUi("off");
}

function reconnectLiveWs() {
  sendUnsubscribeIfActive();
  if (wsState.socket) {
    const s = wsState.socket;
    wsState.socket = null;
    try { s.close(1000, "reconnecting"); } catch { /* ignore */ }
  }
  wsState.connected = false;
  wsState.reconnectAttempt = 0;
  if (wsState.enabled) connectLiveWs();
}

function toggleLiveWs() {
  if (wsState.enabled) {
    disconnectLiveWs();
    toast("Live WebSocket disconnected", "ok");
  } else {
    wsState.enabled = true;
    connectLiveWs();
    toast("Connecting Live WebSocket (/ws)…", "ok");
  }
}

/* ===========================
   Sparkline
   =========================== */

function renderSparkline() {
  const svg = document.getElementById("sparkSvg");
  const pts = state.latHistory;
  if (!pts.length) { svg.innerHTML = ""; return; }
  document.getElementById("sparkLatest").textContent = `${pts[pts.length - 1]} µs`;
  const max = Math.max(...pts, 10);
  const w = 600, h = 90, pad = 10;
  const coords = pts.map((v, i) => {
    const x = pts.length === 1 ? w / 2 : pad + (i / (pts.length - 1)) * (w - pad * 2);
    const y = h - pad - (v / max) * (h - pad * 2);
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  });
  const area = `${pad},${h - pad} ${coords.join(" ")} ${w - pad},${h - pad}`;
  svg.innerHTML = `
    <defs><linearGradient id="sg" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="#22d3ee" stop-opacity="0.35"/><stop offset="100%" stop-color="#22d3ee" stop-opacity="0"/></linearGradient></defs>
    <polygon points="${area}" fill="url(#sg)" />
    <polyline points="${coords.join(" ")}" fill="none" stroke="#22d3ee" stroke-width="2" stroke-linejoin="round" />
  `;
}

/* ===========================
   Delegated Events & Keyboard Shortcuts
   =========================== */

document.addEventListener("click", (e) => {
  const actionEl = e.target.closest("[data-action]");
  if (actionEl) {
    const action = actionEl.getAttribute("data-action");
    const arg = actionEl.getAttribute("data-arg") || "";
    switch (action) {
      case "toggleLiveWs": toggleLiveWs(); return;
      case "refreshAll": refreshAll(arg === "true"); return;
      case "switchTab": switchTab(actionEl.getAttribute("data-tab") || arg); return;
      case "runQuery": runQuery(arg !== "false"); return;
      case "newDocument": newDocument(); return;
      case "addFilterRow": addFilterRow(); return;
      case "clearAllFilters": clearAllFilters(); return;
      case "toggleDrawer": toggleDrawer(actionEl.getAttribute("data-drawer"), actionEl.getAttribute("data-drawer-btn")); return;
      case "disableRlsSimulation": disableRlsSimulation(); return;
      case "applyRlsSimAndRun": applyRlsSimAndRun(); return;
      case "copySnippet": copySnippet(arg); return;
      case "clearLiveFeed": clearLiveFeed(); return;
      case "resetToPage1": resetToPage1(); return;
      case "goNextPage": goNextPage(); return;
      case "formatEditorJson": formatEditorJson(); return;
      case "deleteActiveDoc": deleteActiveDoc(); return;
      case "reloadLatestDoc": reloadLatestDoc(); return;
      case "hideCasConflict": hideCasConflict(); return;
      case "insertTypedValue": insertTypedValue(arg); return;
      case "commitDoc": commitDoc(arg); return;
      case "addBoundary": addBoundary(); return;
      case "addIdxFieldRow": addIdxFieldRow(); return;
      case "createIndex": createIndex(); return;
      case "fillSchemaRuleExample": fillSchemaRuleExample(); return;
      case "saveSchemaRule": saveSchemaRule(); return;
      case "openRlsSimulatorInExplorer": openRlsSimulatorInExplorer(); return;
      case "applyRlsPreset": applyRlsPreset(arg); return;
      case "saveRls": saveRls(); return;
      case "prefillSimulatorFromEditor": prefillSimulatorFromEditor(); return;
      case "grantMembership": grantMembership(); return;
      case "revokeMembership": revokeMembership(); return;
      case "applySimPreset": applySimPreset(arg); return;
      case "clearRlsSimulatorResult": clearRlsSimulatorResult(); return;
      case "runRlsSimulate": runRlsSimulate(); return;
      case "compactRaft": compactRaft(); return;
      case "createSuggestedIndexAndRerun": createSuggestedIndexAndRerun(); return;
      case "resetAdvQueryModes": resetAdvQueryModes(); return;
      default: break;
    }
  }
  const refBtn = e.target.closest("[data-ref-path]");
  if (refBtn) {
    e.stopPropagation();
    navigateToRef(refBtn.getAttribute("data-ref-path"));
    return;
  }
  const docRow = e.target.closest("[data-doc-path]");
  if (docRow) {
    selectDocByPath(docRow.getAttribute("data-doc-path"));
    return;
  }
  const pickEl = e.target.closest("[data-pick-col]");
  if (pickEl) {
    pickCollection(pickEl.getAttribute("data-pick-col"), pickEl.getAttribute("data-pick-pat") || "");
    return;
  }
  const rmFilter = e.target.closest("[data-remove-filter]");
  if (rmFilter) {
    removeFilterRow(parseInt(rmFilter.getAttribute("data-remove-filter"), 10));
    return;
  }
  const rmIdxF = e.target.closest("[data-remove-idx-f]");
  if (rmIdxF) {
    idxFormFields.splice(parseInt(rmIdxF.getAttribute("data-remove-idx-f"), 10), 1);
    renderIdxFormFields();
    return;
  }
  const dropBtn = e.target.closest("[data-drop-idx]");
  if (dropBtn) {
    dropIndex(dropBtn.getAttribute("data-drop-idx"), dropBtn.getAttribute("data-drop-idx-name") || "");
    return;
  }
  const editSr = e.target.closest("[data-edit-schema]");
  if (editSr) {
    editSchemaRule(parseInt(editSr.getAttribute("data-edit-schema"), 10));
    return;
  }
  const delSr = e.target.closest("[data-del-schema]");
  if (delSr) {
    deleteSchemaRule(delSr.getAttribute("data-del-schema"));
    return;
  }
});

document.addEventListener("input", (e) => {
  const fRow = e.target.closest("[data-filter-idx]");
  if (fRow) {
    const idx = parseInt(fRow.getAttribute("data-filter-idx"), 10);
    const part = e.target.getAttribute("data-f-part");
    if (state.filters[idx] && part) {
      state.filters[idx][part] = e.target.value;
      if (document.getElementById("sdkDrawer").classList.contains("open")) updateSdkSnippets();
    }
    return;
  }
  const idxRow = e.target.closest("[data-idx-f]");
  if (idxRow) {
    const idx = parseInt(idxRow.getAttribute("data-idx-f"), 10);
    const part = e.target.getAttribute("data-idx-part");
    if (idxFormFields[idx] && part) idxFormFields[idx][part] = e.target.value;
    return;
  }
  if ([
    "qCol", "qOrderField", "qOrderDir", "qLimit", "qFtField", "qFtText", "qFtMatchMode",
    "qCgId", "qCgScope", "qCgMinDepth", "qCgMaxDepth",
    "qGeoMode", "qGeoField", "qGeoLat", "qGeoLng", "qGeoRadius", "qGeoMinLat", "qGeoMinLng", "qGeoMaxLat", "qGeoMaxLng",
    "qVecField", "qVecValues", "qRrfK", "qBm25Weight", "qVecWeight",
    "qAggExprs", "qAggGroupBy", "qAggOrderBy", "qAggGroupLimit",
  ].includes(e.target.id)) {
    updateAdvModesBadge();
    if (document.getElementById("sdkDrawer").classList.contains("open")) updateSdkSnippets();
  }
});

document.addEventListener("change", (e) => {
  if (e.target && e.target.id === "idxKind") {
    const vrow = document.getElementById("idxVecRow");
    if (vrow) vrow.style.display = e.target.value === "vector" ? "flex" : "none";
    const grow = document.getElementById("idxGeoRow");
    if (grow) grow.style.display = e.target.value === "geo" ? "flex" : "none";
    return;
  }
  if (e.target && e.target.id === "qGeoMode") {
    updateGeoModeRows();
    updateAdvModesBadge();
    if (document.getElementById("sdkDrawer").classList.contains("open")) updateSdkSnippets();
    return;
  }
  if (e.target && ["qFtMatchMode", "qHybridEnabled", "qBm25Only", "qFulltextScore"].includes(e.target.id)) {
    updateAdvModesBadge();
    if (document.getElementById("sdkDrawer").classList.contains("open")) updateSdkSnippets();
    return;
  }
  const fRow = e.target.closest("[data-filter-idx]");
  if (fRow) {
    const idx = parseInt(fRow.getAttribute("data-filter-idx"), 10);
    const part = e.target.getAttribute("data-f-part");
    if (state.filters[idx] && part) {
      state.filters[idx][part] = e.target.value;
      if (document.getElementById("sdkDrawer").classList.contains("open")) updateSdkSnippets();
    }
    return;
  }
  const idxRow = e.target.closest("[data-idx-f]");
  if (idxRow) {
    const idx = parseInt(idxRow.getAttribute("data-idx-f"), 10);
    const part = e.target.getAttribute("data-idx-part");
    if (idxFormFields[idx] && part) idxFormFields[idx][part] = e.target.value;
  }
});

document.addEventListener("keydown", (e) => {
  if ((e.metaKey || e.ctrlKey) && e.key === "Enter") {
    if (document.activeElement === document.getElementById("mBody") || document.activeElement === document.getElementById("mPath")) {
      commitDoc("set");
    } else if (state.tab === "explorer") {
      runQuery(true);
    }
  } else if (e.key === "Escape") {
    for (const [d, b] of [["advModesDrawer", "advModesBtn"], ["rlsSimDrawer", "rlsSimToggleBtn"], ["explainInspectorDrawer", "explainDrawerBtn"], ["sdkDrawer", "sdkDrawerBtn"], ["liveFeedDrawer", "liveFeedBtn"]]) {
      const drawerEl = document.getElementById(d);
      if (drawerEl) drawerEl.classList.remove("open");
      const btn = document.getElementById(b);
      if (btn) btn.classList.remove("active-toggle");
    }
  }
});

const directBindings = [
  ["tokenInput", "change", saveToken],
  ["qCol", "change", onCollectionInputChange],
  ["qSearch", "input", renderDocTable],
  ["rlsSimEnabled", "change", onRlsSimChange],
  ["rlsSimUid", "input", updateRlsBanner],
  ["rlsSimRoles", "input", updateRlsBanner],
  ["rlsSimClaims", "input", updateRlsBanner],
  ["mPath", "input", updateCasBadge],
  ["mCasEnforce", "change", updateCasBadge],
  ["metricsAutoRefresh", "change", onMetricsAutoRefreshChange],
  ["metricsIntervalSec", "change", onMetricsAutoRefreshChange],
];
for (const [id, evt, handler] of directBindings) {
  const el = document.getElementById(id);
  if (el) el.addEventListener(evt, handler);
}

window.addEventListener("beforeunload", () => {
  stopMetricsAutoRefresh();
  if (wsState.enabled) disconnectLiveWs();
});

/* ===========================
   Bootstrap
   =========================== */

(async () => {
  renderIdxFormFields();
  await refreshAll(false);

  // Auto-pick first discovered collection or demo tasks boundary if present
  if (state.collections.length > 0 && state.collections[0].path) {
    document.getElementById("qCol").value = state.collections[0].path;
    renderSidebarCollections();
  } else if (state.boundaries.some((b) => b.pattern.includes("/tasks/"))) {
    document.getElementById("qCol").value = "/workspaces/demo/tasks";
    renderSidebarCollections();
  }

  if (document.getElementById("qCol").value.trim()) {
    await runQuery(true);
  } else {
    document.getElementById("docListPane").innerHTML =
      `<div class="empty-state">No collections yet — enter a collection path (e.g. <code>/notes</code>) or click <strong>+ New Doc</strong>.</div>`;
    renderPagination();
  }
  updateSdkSnippets();

  // Enable real-time WebSocket mode automatically when served over HTTP(S)
  if (location.protocol === "http:" || location.protocol === "https:") {
    wsState.enabled = true;
    connectLiveWs();
  }
})();
