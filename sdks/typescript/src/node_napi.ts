import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import path from "node:path";
import { ZdbBuilder, ZdbCollectionRef, ZdbDocRef, type ZdbTransport } from "./builder.ts";
import { normalizeEnsureIndexInput } from "./client.ts";
import {
  GeoCurve,
  ErrorCode,
  ZdbError,
  IndexKind,
  IndexState,
  VectorMetric,
  type AuthResp,
  type EnsureIndexInput,
  type ExplainReport,
  type GeoCurveInput,
  type IndexDef,
  type MutationEnvelope,
  type MutationReceipt,
  type PolicyDef,
  type QueryRequest,
  type QueryResponse,
  type SyncPullResp,
  type TxRequest,
  type VectorMetricInput,
  type ZdbValue,
} from "./types.ts";
import {
  MsgType,
  decodeAuthResp,
  decodeExplainResp,
  decodeMutationReceipt,
  decodeQueryResp,
  decodeSyncPullResp,
  syncCursorValue,
  validateSyncOrdinal,
  decodeValue,
  encodeExplainReq,
  encodeMutateReq,
  encodeQueryReq,
  encodeTxReq,
  encodeValue,
  parseResponseFrame,
} from "./wire.ts";

export interface NativeNapiAddon {
  abiVersion(): number;
  open(dataDir: string, configJson?: string): unknown;
  close(handle: unknown): void;
  validateAuth(handle: unknown, authCtx: string | Buffer): Buffer;
  mutate(handle: unknown, wireReq: Buffer, authCtx?: string | Buffer): Buffer;
  query(handle: unknown, wireReq: Buffer, authCtx?: string | Buffer): Buffer;
  explain(handle: unknown, wireReq: Buffer, authCtx?: string | Buffer): Buffer;
  get(handle: unknown, path: string, authCtx?: string | Buffer): Buffer;
  dropIndexPage(handle: unknown, indexId: number): boolean;
  registerIndex(handle: unknown, defJsonOrBuffer: string | Buffer): number;
  registerPolicy(handle: unknown, pattern: string, rulesJson: string): number;
  pullChanges(handle: unknown, partitionId: string, afterRev: number | bigint, authCtx?: string | Buffer, afterOrdinal?: number, expectedEpoch?: number | bigint, flags?: 0 | 1): Buffer;
  statsJson(handle: unknown): string;
  valueCompare(aBuf: Buffer, bBuf: Buffer): number;
  bucketFnv1a(id: string | Buffer, n: number): number;
}

export interface EmbeddedOpenOptions {
  allowAnonymous?: boolean;
  syncWal?: boolean;
  maxPayloadBytes?: number;
  jwtHs256Secret?: string;
  jwtIssuer?: string;
  jwtAudience?: string;
  addonPath?: string;
  clientId?: string;
}

const require = createRequire(import.meta.url);

function loadAddon(customPath?: string): NativeNapiAddon {
  if (customPath) {
    return require(customPath) as NativeNapiAddon;
  }
  const here = path.dirname(fileURLToPath(import.meta.url));
  const defaultAddon = path.resolve(here, "../../../build/lib/zdb_napi.node");
  return require(defaultAddon) as NativeNapiAddon;
}

function normalizeIndexKindStr(kind: IndexDef["kind"]): string {
  if (kind === undefined || kind === "scalar" || kind === IndexKind.SCALAR) return "scalar";
  if (kind === "composite" || kind === IndexKind.COMPOSITE) return "composite";
  if (kind === "array_contains" || kind === IndexKind.ARRAY_CONTAINS) return "array_contains";
  if (kind === "fulltext" || kind === IndexKind.FULLTEXT) return "fulltext";
  if (kind === "vector" || kind === IndexKind.VECTOR) return "vector";
  if (kind === "geo" || kind === IndexKind.GEO) return "geo";
  throw new Error(`Unsupported index kind: ${String(kind)}`);
}

function normalizeIndexStateStr(state: IndexDef["state"]): string {
  if (state === undefined || state === "ready" || state === IndexState.READY) return "ready";
  if (state === "building" || state === IndexState.BUILDING) return "building";
  if (state === "dropping" || state === IndexState.DROPPING) return "dropping";
  throw new Error(`Unsupported index state: ${String(state)}`);
}

function normalizeVectorMetricStr(metric: VectorMetricInput | undefined): string {
  if (metric === undefined || metric === "cosine" || metric === VectorMetric.COSINE) return "cosine";
  if (metric === "l2" || metric === VectorMetric.L2) return "l2";
  if (metric === "dot" || metric === VectorMetric.DOT) return "dot";
  throw new Error(`Unsupported vector metric: ${String(metric)}`);
}

function normalizeGeoCurveStr(curve: GeoCurveInput | undefined): string {
  if (curve === undefined || curve === "hilbert64" || curve === GeoCurve.HILBERT64) return "hilbert64";
  throw new Error(`Unsupported geo curve: ${String(curve)}`);
}

export class ZdbEmbeddedClient implements ZdbTransport {
  private readonly addon: NativeNapiAddon;
  private handle: unknown | null;
  readonly defaultClientId: string;
  private nextReqId = 1;
  private nextMutSeq = 1;
  private identity?: string;
  private authFailed = false;

  private constructor(addon: NativeNapiAddon, handle: unknown, clientId: string) {
    this.addon = addon;
    this.handle = handle;
    this.defaultClientId = clientId;
  }

  static open(dataDir: string, opts: EmbeddedOpenOptions = {}): ZdbEmbeddedClient {
    const addon = loadAddon(opts.addonPath);
    const cfgPayload: Record<string, unknown> = {};
    if (opts.allowAnonymous !== undefined) cfgPayload.allow_anonymous = opts.allowAnonymous;
    if (opts.syncWal !== undefined) cfgPayload.sync_wal = opts.syncWal;
    if (opts.maxPayloadBytes !== undefined) cfgPayload.max_payload_bytes = opts.maxPayloadBytes;
    if (opts.jwtHs256Secret !== undefined) cfgPayload.jwt_hs256_secret = opts.jwtHs256Secret;
    if (opts.jwtIssuer !== undefined) cfgPayload.jwt_issuer = opts.jwtIssuer;
    if (opts.jwtAudience !== undefined) cfgPayload.jwt_audience = opts.jwtAudience;

    const cfgJson = Object.keys(cfgPayload).length > 0 ? JSON.stringify(cfgPayload) : undefined;
    const handle = addon.open(dataDir, cfgJson);
    const defaultId = opts.clientId ?? `napi-${globalThis.crypto?.randomUUID?.() ?? `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`}`;
    return new ZdbEmbeddedClient(addon, handle, defaultId);
  }

  static valueCompare(a: ZdbValue, b: ZdbValue, addonPath?: string): -1 | 0 | 1 {
    const addon = loadAddon(addonPath);
    const ab = Buffer.from(encodeValue(a));
    const bb = Buffer.from(encodeValue(b));
    return addon.valueCompare(ab, bb) as -1 | 0 | 1;
  }

  static bucketFnv1a(id: string | Uint8Array, n: number, addonPath?: string): number {
    const addon = loadAddon(addonPath);
    const arg = typeof id === "string" ? id : Buffer.from(id);
    return addon.bucketFnv1a(arg, n);
  }

  private ensureOpen(): unknown {
    if (this.handle === null) {
      throw new Error("ZdbEmbeddedClient handle is closed");
    }
    return this.handle;
  }

  close(): void {
    if (this.handle !== null) {
      this.addon.close(this.handle);
      this.handle = null;
      this.identity = undefined;
    }
  }

  async authenticate(token: string): Promise<AuthResp> {
    this.identity = undefined;
    this.authFailed = true;
    const raw = this.addon.validateAuth(this.ensureOpen(), token);
    const auth = parseResponseFrame(raw, MsgType.AUTH_RESP, decodeAuthResp);
    if (!auth.authenticated) throw new ZdbError(ErrorCode.PERMISSION_DENIED, "Authentication failed");
    this.identity = token;
    this.authFailed = false;
    return auth;
  }

  private operationIdentity(explicit?: string | Buffer): string | Buffer | undefined {
    if (this.authFailed || (explicit !== undefined && explicit.length === 0)) {
      throw new ZdbError(ErrorCode.PERMISSION_DENIED, "A valid identity is required");
    }
    return explicit ?? this.identity;
  }

  nextMutationId(): string {
    const uid =
      typeof globalThis.crypto?.randomUUID === "function"
        ? globalThis.crypto.randomUUID()
        : `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`;
    return `${this.defaultClientId}-m${this.nextMutSeq++}-${uid}`;
  }

  at<T = ZdbValue>(docPath: string): ZdbBuilder<T> {
    return new ZdbBuilder<T>(this, docPath);
  }

  collection<T = Record<string, ZdbValue>>(collectionPath: string): ZdbCollectionRef<T> {
    return new ZdbCollectionRef<T>(this, collectionPath);
  }

  doc<T = Record<string, ZdbValue>>(docPath: string): ZdbDocRef<T> {
    return new ZdbDocRef<T>(this, docPath);
  }

  ensureIndex(def: EnsureIndexInput): void {
    const normalized = normalizeEnsureIndexInput(def);
    this.registerIndex({ ...normalized, id: normalized.id || 1 });
  }

  getDirect(docPath: string, authCtx?: string | Uint8Array): ZdbValue {
    const h = this.ensureOpen();
    const authArg = authCtx === undefined ? undefined : typeof authCtx === "string" ? authCtx : Buffer.from(authCtx);
    const buf = this.addon.get(h, docPath, this.operationIdentity(authArg));
    return decodeValue(buf);
  }

  /** Retire the index and reclaim a bounded page. Repeat while true. */
  dropIndexPage(indexId: number): boolean {
    return this.addon.dropIndexPage(this.ensureOpen(), indexId);
  }

  registerIndex(def: IndexDef): void {
    const h = this.ensureOpen();
    const kind = normalizeIndexKindStr(def.kind);
    const state = normalizeIndexStateStr(def.state);
    const payload: Record<string, unknown> = {
      id: def.id,
      name: def.name,
      collection_pattern: def.collectionPattern,
      kind,
      state,
      max_array_index_elements: def.maxArrayIndexElements ?? 64,
      fields: def.fields.map((f) => ({
        name: f.name,
        direction: f.direction === 1 || f.direction === "desc" ? "desc" : "asc",
      })),
    };
    if (kind === "vector") {
      if (def.dimensions !== undefined) payload.dimensions = def.dimensions;
      if (def.metric !== undefined) payload.metric = normalizeVectorMetricStr(def.metric);
      if (def.m !== undefined) payload.m = def.m;
      if (def.efConstruction !== undefined) payload.ef_construction = def.efConstruction;
    }
    if (kind === "geo") {
      if (def.geoCurve !== undefined) payload.geo_curve = normalizeGeoCurveStr(def.geoCurve);
      if (def.geoMinLevel !== undefined) payload.geo_min_level = def.geoMinLevel;
      if (def.geoMaxLevel !== undefined) payload.geo_max_level = def.geoMaxLevel;
    }
    if (def.collectionGroup !== undefined) {
      payload.collection_group = Boolean(def.collectionGroup);
    }
    this.addon.registerIndex(h, JSON.stringify(payload));
  }

  registerPolicy(pattern: string, policy: PolicyDef): void {
    const h = this.ensureOpen();
    const payload: Record<string, unknown> = {};
    if (policy.canGet !== undefined) payload.can_get = policy.canGet;
    if (policy.canList !== undefined) payload.can_list = policy.canList;
    if (policy.canCreate !== undefined) payload.can_create = policy.canCreate;
    if (policy.canUpdate !== undefined) payload.can_update = policy.canUpdate;
    if (policy.canDelete !== undefined) payload.can_delete = policy.canDelete;
    if (policy.memberships !== undefined) {
      payload.memberships = policy.memberships.map((m) => ({
        org_id: m.orgId,
        uid: m.uid,
        role: m.role,
      }));
    }
    this.addon.registerPolicy(h, pattern, JSON.stringify(payload));
  }

  pullChanges(
    partitionId: string,
    afterRevision: bigint | number,
    expectedEpoch?: bigint | number,
    afterOrdinal?: number,
    authCtx?: string | Buffer,
  ): SyncPullResp {
    const h = this.ensureOpen();
    const after = syncCursorValue(afterRevision);
    const epoch = expectedEpoch === undefined ? undefined : syncCursorValue(expectedEpoch);
    validateSyncOrdinal(afterOrdinal);
    const bytes = this.addon.pullChanges(h, partitionId, after, this.operationIdentity(authCtx), afterOrdinal, epoch, 1);
    const page = parseResponseFrame(bytes, MsgType.SYNC_PULL_RESP, decodeSyncPullResp);
    if (epoch !== undefined && page.databaseEpoch !== epoch) {
      throw new ZdbError(ErrorCode.FORCE_RESYNC, "Database epoch changed");
    }
    return page;
  }

  stats(): Record<string, number> {
    const h = this.ensureOpen();
    return JSON.parse(this.addon.statsJson(h)) as Record<string, number>;
  }

  async executeQuery(req: QueryRequest, authCtx?: string | Buffer): Promise<QueryResponse> {
    const h = this.ensureOpen();
    const reqId = this.nextReqId++;
    const reqBuf = Buffer.from(encodeQueryReq(reqId, req));
    const respBuf = this.addon.query(h, reqBuf, this.operationIdentity(authCtx));
    return parseResponseFrame(respBuf, MsgType.QUERY_RESP, decodeQueryResp);
  }

  async executeExplain(req: QueryRequest, authCtx?: string | Buffer): Promise<ExplainReport> {
    const h = this.ensureOpen();
    const reqId = this.nextReqId++;
    const reqBuf = Buffer.from(encodeExplainReq(reqId, req));
    const respBuf = this.addon.explain(h, reqBuf, this.operationIdentity(authCtx));
    return parseResponseFrame(respBuf, MsgType.EXPLAIN_RESP, decodeExplainResp);
  }

  async executeMutate(env: MutationEnvelope, authCtx?: string | Buffer): Promise<MutationReceipt> {
    const h = this.ensureOpen();
    const reqId = this.nextReqId++;
    const reqBuf = Buffer.from(encodeMutateReq(reqId, env));
    const respBuf = this.addon.mutate(h, reqBuf, this.operationIdentity(authCtx));
    return parseResponseFrame(respBuf, MsgType.MUTATE_RESP, decodeMutationReceipt);
  }

  async executeTx(tx: TxRequest, authCtx?: string | Buffer): Promise<MutationReceipt> {
    const h = this.ensureOpen();
    const reqId = this.nextReqId++;
    const reqBuf = Buffer.from(encodeTxReq(reqId, tx));
    const respBuf = this.addon.mutate(h, reqBuf, this.operationIdentity(authCtx));
    return parseResponseFrame(respBuf, MsgType.TX_RESP, decodeMutationReceipt);
  }
}

export * from "./types.ts";
export * from "./wire.ts";
export * from "./builder.ts";

export { ZdbEmbeddedClient as HemefoxEmbeddedClient };
