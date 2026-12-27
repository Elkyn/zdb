import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import path from "node:path";
import { ZdbBuilder, ZdbCollectionRef, ZdbDocRef, type ZdbTransport } from "./builder.ts";
import { normalizeEnsureIndexInput } from "./client.ts";
import type {
  EnsureIndexInput,
  ExplainReport,
  IndexDef,
  MutationEnvelope,
  MutationReceipt,
  PolicyDef,
  QueryRequest,
  QueryResponse,
  SyncPullResp,
  TxRequest,
  ZdbValue,
} from "./types.ts";
import {
  MsgType,
  decodeExplainResp,
  decodeMutationReceipt,
  decodeQueryResp,
  decodeSyncPullResp,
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
  mutate(handle: unknown, wireReq: Buffer): Buffer;
  query(handle: unknown, wireReq: Buffer): Buffer;
  explain(handle: unknown, wireReq: Buffer): Buffer;
  get(handle: unknown, path: string, authCtx?: string | Buffer): Buffer;
  registerIndex(handle: unknown, defJsonOrBuffer: string | Buffer): number;
  registerPolicy(handle: unknown, pattern: string, rulesJson: string): number;
  pullChanges(handle: unknown, partitionId: string, afterRev: number | bigint): Buffer;
  statsJson(handle: unknown): string;
  valueCompare(aBuf: Buffer, bBuf: Buffer): number;
  bucketFnv1a(id: string | Buffer, n: number): number;
}

export interface EmbeddedOpenOptions {
  allowAnonymous?: boolean;
  messageBuckets?: number;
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
  const defaultAddon = path.resolve(here, "../../../zig-out/lib/zdb_napi.node");
  return require(defaultAddon) as NativeNapiAddon;
}

export class ZdbEmbeddedClient implements ZdbTransport {
  private readonly addon: NativeNapiAddon;
  private handle: unknown | null;
  readonly defaultClientId: string;
  private nextReqId = 1;
  private nextMutSeq = 1;

  private constructor(addon: NativeNapiAddon, handle: unknown, clientId: string) {
    this.addon = addon;
    this.handle = handle;
    this.defaultClientId = clientId;
  }

  static open(dataDir: string, opts: EmbeddedOpenOptions = {}): ZdbEmbeddedClient {
    const addon = loadAddon(opts.addonPath);
    const cfgPayload: Record<string, unknown> = {};
    if (opts.allowAnonymous !== undefined) cfgPayload.allow_anonymous = opts.allowAnonymous;
    if (opts.messageBuckets !== undefined) cfgPayload.message_buckets = opts.messageBuckets;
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
    }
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
    const buf = this.addon.get(h, docPath, authArg);
    return decodeValue(buf);
  }

  registerIndex(def: IndexDef): void {
    const h = this.ensureOpen();
    const payload = {
      id: def.id,
      name: def.name,
      collection_pattern: def.collectionPattern,
      kind: def.kind ?? "scalar",
      state: def.state ?? "ready",
      max_array_index_elements: def.maxArrayIndexElements ?? 64,
      fields: def.fields.map((f) => ({
        name: f.name,
        direction: f.direction === 1 || f.direction === "desc" ? "desc" : "asc",
      })),
    };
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

  pullChanges(partitionId: string, afterRevision: bigint | number): SyncPullResp {
    const h = this.ensureOpen();
    const after = typeof afterRevision === "bigint" ? afterRevision : BigInt(afterRevision);
    const respBuf = this.addon.pullChanges(h, partitionId, after);
    return parseResponseFrame(respBuf, MsgType.SYNC_PULL_RESP, decodeSyncPullResp);
  }

  stats(): Record<string, number> {
    const h = this.ensureOpen();
    return JSON.parse(this.addon.statsJson(h)) as Record<string, number>;
  }

  async executeQuery(req: QueryRequest): Promise<QueryResponse> {
    const h = this.ensureOpen();
    const reqId = this.nextReqId++;
    const reqBuf = Buffer.from(encodeQueryReq(reqId, req));
    const respBuf = this.addon.query(h, reqBuf);
    return parseResponseFrame(respBuf, MsgType.QUERY_RESP, decodeQueryResp);
  }

  async executeExplain(req: QueryRequest): Promise<ExplainReport> {
    const h = this.ensureOpen();
    const reqId = this.nextReqId++;
    const reqBuf = Buffer.from(encodeExplainReq(reqId, req));
    const respBuf = this.addon.explain(h, reqBuf);
    return parseResponseFrame(respBuf, MsgType.EXPLAIN_RESP, decodeExplainResp);
  }

  async executeMutate(env: MutationEnvelope): Promise<MutationReceipt> {
    const h = this.ensureOpen();
    const reqId = this.nextReqId++;
    const reqBuf = Buffer.from(encodeMutateReq(reqId, env));
    const respBuf = this.addon.mutate(h, reqBuf);
    return parseResponseFrame(respBuf, MsgType.MUTATE_RESP, decodeMutationReceipt);
  }

  async executeTx(tx: TxRequest): Promise<MutationReceipt> {
    const h = this.ensureOpen();
    const reqId = this.nextReqId++;
    const reqBuf = Buffer.from(encodeTxReq(reqId, tx));
    const respBuf = this.addon.mutate(h, reqBuf);
    return parseResponseFrame(respBuf, MsgType.TX_RESP, decodeMutationReceipt);
  }
}

export * from "./types.ts";
export * from "./wire.ts";
export * from "./builder.ts";
