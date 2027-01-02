import {
  ZdbBuilder,
  ZdbCollectionGroupRef,
  ZdbCollectionRef,
  ZdbDocRef,
  type AuthChangeListener,
  type AuthChangePhase,
  type WatchCallback,
  type ZdbTransport,
} from "./builder.ts";
import type { WebSocketCloseEvent, WebSocketLike, WebSocketMessageEvent } from "./node_ws.ts";
import {
  ABSENT,
  ErrorCode,
  IndexKind,
  IndexState,
  SortDirection,
  ZdbError,
  type AuthResp,
  type CollectionGroupOptions,
  type ConnectionState,
  type ConnectionStateListener,
  type Cursor,
  type EnsureIndexInput,
  type ExplainReport,
  type IndexDef,
  type MutationEnvelope,
  type MutationReceipt,
  type QueryRequest,
  type QueryResponse,
  type ReconnectOptions,
  type SubscribeAck,
  type SubscribeQuerySpec,
  type SubscriptionKind,
  type SyncPullResp,
  type TxRequest,
  type ZdbValue,
} from "./types.ts";
import {
  ByteWriter,
  MsgType,
  decodeAdminIndexResp,
  decodeAuthResp,
  decodeErrorResp,
  decodeExactGetPayload,
  decodeExplainResp,
  decodeFrame,
  decodeMutationReceipt,
  decodeQueryResp,
  decodeSubscribeAck,
  decodeSubscribeDelta,
  decodeSubscribeResync,
  decodeSyncPullResp,
  encodeAdminIndexReqInto,
  encodeAuthReqInto,
  encodeExactGetReqInto,
  encodeExplainReqInto,
  encodeFrameInto,
  encodeMutateReqInto,
  encodeQueryReqInto,
  encodeSubscribeReqInto,
  encodeSyncPullReqInto,
  syncCursorValue,
  encodeTxReqInto,
  encodeUnsubscribeReqInto,
} from "./wire.ts";

export type { WebSocketCloseEvent, WebSocketLike, WebSocketMessageEvent };

export type ZdbTransportMode = "auto" | "node" | "websocket";
export type WebSocketConstructor = new (url: string) => WebSocketLike;

export interface ZdbClientOptions {
  url: string;
  clientId?: string;
  token?: string;
  /** Ordinary RPC timeout in milliseconds. Defaults to 15 seconds. */
  requestTimeoutMs?: number;
  /** Index RPC timeout. Uses an explicit requestTimeoutMs, otherwise 75 seconds. */
  maintenanceTimeoutMs?: number;
  /** Maximum time to wait for the WebSocket upgrade handshake before failing (default: 10000ms). */
  handshakeTimeoutMs?: number;
  onError?: (err: Error) => void;
  autoReconnect?: boolean | ReconnectOptions;
  /** Transport selection: "auto" (default: native node:net/tls on Node.js, WebSocket elsewhere), "node", or "websocket". */
  transport?: ZdbTransportMode;
  /** Optional custom WebSocket constructor (overrides automatic transport selection). */
  WebSocket?: WebSocketConstructor;
}

const WS_CONNECTING = 0;
const WS_OPEN = 1;
const WS_CLOSED = 3;
const EMPTY_PAYLOAD = new Uint8Array(0);

function isNativeNodeRuntime(): boolean {
  const g = globalThis as Record<string, unknown>;
  if (typeof g.Deno !== "undefined" || typeof g.Bun !== "undefined" || typeof g.WebSocketPair !== "undefined") {
    return false;
  }
  return (
    typeof process !== "undefined" &&
    typeof process.versions === "object" &&
    process.versions !== null &&
    typeof process.versions.node === "string"
  );
}

type NodeWebSocketCtor = typeof import("./node_ws.ts").NodeWebSocket;

let cachedNodeWsCtor: Promise<NodeWebSocketCtor> | null = null;
function loadNodeWsCtor(): Promise<NodeWebSocketCtor> {
  if (cachedNodeWsCtor === null) {
    cachedNodeWsCtor = import("./node_ws.ts").then((m) => m.NodeWebSocket);
  }
  return cachedNodeWsCtor;
}

function copyPayloadAsUint8Array(payload: Uint8Array): Uint8Array {
  const out = new Uint8Array(payload.length);
  if (payload.length > 0) {
    out.set(payload);
  }
  return out;
}

function noopDecoder(): void {
  return undefined;
}

export function computeReconnectDelayMs(
  attempt: number,
  opts?: ReconnectOptions,
  rng: () => number = Math.random,
): number {
  const initial = opts?.initialDelayMs ?? 250;
  const maxDelay = opts?.maxDelayMs ?? 30_000;
  const mult = opts?.multiplier ?? 2;
  const jitter = Math.max(0, Math.min(1, opts?.jitterFactor ?? 0.25));
  const base = Math.min(maxDelay, initial * Math.pow(mult, Math.max(0, attempt)));
  const spread = base * jitter;
  const delta = (rng() * 2 - 1) * spread;
  return Math.max(0, Math.round(base + delta));
}

function normalizeStateNum(state: IndexDef["state"]): IndexState {
  if (state === undefined || state === "ready") return IndexState.READY;
  if (state === "building") return IndexState.BUILDING;
  if (state === "dropping") return IndexState.DROPPING;
  return state;
}

/**
 * Normalizes an `EnsureIndexInput` (either an `IndexDef` without `id` or an `err.suggestedIndex`)
 * into a canonical `IndexDef`. Defaults `id` to `0` for atomic server-side ID allocation and
 * defaults `state` to `IndexState.READY` unless callers explicitly pass `{ state: "building" }`
 * (or `IndexState.BUILDING`) for non-blocking online index backfill.
 */
export function normalizeEnsureIndexInput(def: EnsureIndexInput): IndexDef {
  const collectionPattern = "collectionPattern" in def ? def.collectionPattern : def.collection_pattern;
  const kind =
    def.kind !== undefined
      ? def.kind
      : def.fields.length > 1
        ? IndexKind.COMPOSITE
        : IndexKind.SCALAR;
  const collectionGroup =
    ("collectionGroup" in def && typeof def.collectionGroup === "boolean" ? def.collectionGroup : undefined) ??
    ("collection_group" in def && typeof def.collection_group === "boolean" ? def.collection_group : undefined);
  return {
    id: def.id ?? 0,
    name: def.name,
    collectionPattern,
    kind,
    state: normalizeStateNum(def.state),
    maxArrayIndexElements: def.maxArrayIndexElements,
    dimensions: def.dimensions,
    metric: def.metric,
    m: "m" in def ? def.m : undefined,
    efConstruction: "efConstruction" in def ? def.efConstruction : undefined,
    geoCurve: "geoCurve" in def ? def.geoCurve : undefined,
    geoMinLevel: "geoMinLevel" in def ? def.geoMinLevel : undefined,
    geoMaxLevel: "geoMaxLevel" in def ? def.geoMaxLevel : undefined,
    ...(collectionGroup !== undefined ? { collectionGroup } : {}),
    fields: def.fields.map((f) => ({
      name: f.name,
      direction: f.direction ?? "asc",
    })),
  };
}

function normalizeKindNum(kind: IndexDef["kind"]): IndexKind {
  if (kind === undefined || kind === "scalar") return IndexKind.SCALAR;
  if (kind === "composite") return IndexKind.COMPOSITE;
  if (kind === "array_contains") return IndexKind.ARRAY_CONTAINS;
  if (kind === "fulltext") return IndexKind.FULLTEXT;
  if (kind === "vector") return IndexKind.VECTOR;
  if (kind === "geo") return IndexKind.GEO;
  return kind;
}

function normalizeDirNum(dir: "asc" | "desc" | SortDirection | undefined): SortDirection {
  return dir === "desc" || dir === SortDirection.DESC ? SortDirection.DESC : SortDirection.ASC;
}

function normalizeVectorMetricNum(metric: IndexDef["metric"]): number {
  if (metric === undefined || metric === "cosine") return 0;
  if (metric === "l2") return 1;
  if (metric === "dot") return 2;
  return metric;
}

function normalizeGeoCurveNum(curve: IndexDef["geoCurve"]): number {
  if (curve === undefined || curve === "hilbert64") return 0;
  return curve;
}

function indexMatchesDef(existing: IndexDef, target: IndexDef): boolean {
  if (normalizeStateNum(existing.state) === IndexState.DROPPING || normalizeStateNum(target.state) === IndexState.DROPPING) return false;
  if (existing.collectionPattern !== target.collectionPattern) return false;
  const existingKind = normalizeKindNum(existing.kind);
  const targetKind = normalizeKindNum(target.kind);
  if (existingKind !== targetKind) return false;
  if (Boolean(existing.collectionGroup) !== Boolean(target.collectionGroup)) return false;
  if (existing.fields.length !== target.fields.length) return false;
  for (let i = 0; i < existing.fields.length; i++) {
    if (existing.fields[i].name !== target.fields[i].name) return false;
    if (normalizeDirNum(existing.fields[i].direction) !== normalizeDirNum(target.fields[i].direction)) {
      return false;
    }
  }
  if (targetKind === IndexKind.ARRAY_CONTAINS &&
      (existing.maxArrayIndexElements ?? 64) !== (target.maxArrayIndexElements ?? 64)) return false;
  if (targetKind === IndexKind.VECTOR) {
    if ((existing.dimensions ?? 0) !== (target.dimensions ?? 0)) return false;
    if (normalizeVectorMetricNum(existing.metric) !== normalizeVectorMetricNum(target.metric)) return false;
    if ((existing.m ?? 16) !== (target.m ?? 16)) return false;
    if ((existing.efConstruction ?? 100) !== (target.efConstruction ?? 100)) return false;
  }
  if (targetKind === IndexKind.GEO) {
    if (normalizeGeoCurveNum(existing.geoCurve) !== normalizeGeoCurveNum(target.geoCurve)) return false;
    if ((existing.geoMinLevel ?? 4) !== (target.geoMinLevel ?? 4)) return false;
    if ((existing.geoMaxLevel ?? 20) !== (target.geoMaxLevel ?? 20)) return false;
  }
  return true;
}

interface PendingRpc {
  expectedMsgType: MsgType | 0;
  decode: (payload: Uint8Array) => unknown;
  onDecoded?: (decoded: unknown) => void;
  resolve: (value: unknown) => void;
  reject: (err: Error) => void;
  deadlineMs: number;
  allowResync: boolean;
  indexChange: boolean;
  connGen: number;
}

function lostReply(entry: PendingRpc, err: Error): Error {
  if (entry.indexChange) {
    return new ZdbError(ErrorCode.OUTCOME_UNKNOWN,
      err.message + ". Check listIndexes() before retrying the index change.");
  }
  if (entry.expectedMsgType !== MsgType.MUTATE_RESP && entry.expectedMsgType !== MsgType.TX_RESP) return err;
  return new ZdbError(ErrorCode.OUTCOME_UNKNOWN,
    err.message + ". Check the receipt or retry with the same client ID and mutation ID.");
}

const MAX_ABANDONED_WATCHES = 4096;
const ENTROPY_POOL_BYTES = 4096;
const MUTATION_ENTROPY_BYTES = 8; // 64 bits of per-mutation CSPRNG entropy (16 hex chars)
let entropyPool: Uint8Array | null = null;
let entropyPoolOffset = ENTROPY_POOL_BYTES;
const HEX_TABLE: readonly string[] = Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, "0"));

function generateMutationEntropy(): string {
  const g = globalThis as {
    crypto?: { randomUUID?: () => string; getRandomValues?: (buf: Uint8Array) => Uint8Array };
  };
  if (typeof g.crypto?.getRandomValues === "function") {
    if (entropyPool === null) {
      entropyPool = new Uint8Array(ENTROPY_POOL_BYTES);
      entropyPoolOffset = ENTROPY_POOL_BYTES;
    }
    if (entropyPoolOffset + MUTATION_ENTROPY_BYTES > entropyPool.length) {
      g.crypto.getRandomValues(entropyPool);
      entropyPoolOffset = 0;
    }
    const o = entropyPoolOffset;
    entropyPoolOffset += MUTATION_ENTROPY_BYTES;
    return (
      HEX_TABLE[entropyPool[o]] +
      HEX_TABLE[entropyPool[o + 1]] +
      HEX_TABLE[entropyPool[o + 2]] +
      HEX_TABLE[entropyPool[o + 3]] +
      HEX_TABLE[entropyPool[o + 4]] +
      HEX_TABLE[entropyPool[o + 5]] +
      HEX_TABLE[entropyPool[o + 6]] +
      HEX_TABLE[entropyPool[o + 7]]
    );
  }
  if (typeof g.crypto?.randomUUID === "function") {
    return g.crypto.randomUUID().replace(/-/g, "").slice(0, 16);
  }
  return `${Math.random().toString(36).slice(2, 10)}${Math.random().toString(36).slice(2, 10)}`.slice(0, 16);
}

function generateUniqueToken(): string {
  const g = globalThis as {
    crypto?: { randomUUID?: () => string; getRandomValues?: (buf: Uint8Array) => Uint8Array };
  };
  if (typeof g.crypto?.randomUUID === "function") {
    return g.crypto.randomUUID().replace(/-/g, "");
  }
  if (typeof g.crypto?.getRandomValues === "function") {
    const bytes = new Uint8Array(16);
    g.crypto.getRandomValues(bytes);
    let hex = "";
    for (let i = 0; i < bytes.length; i++) {
      hex += bytes[i].toString(16).padStart(2, "0");
    }
    return hex;
  }
  return `${Date.now().toString(36)}${Math.random().toString(36).slice(2, 10)}${Math.random().toString(36).slice(2, 10)}${Math.random().toString(36).slice(2, 10)}`.slice(
    0,
    32,
  );
}

export class ZdbClient implements ZdbTransport {
  readonly url: string;
  readonly defaultClientId: string;
  private readonly requestTimeoutMs: number;
  private readonly maintenanceTimeoutMs: number;
  private readonly handshakeTimeoutMs: number;
  private initialToken?: string;
  private readonly onError?: (err: Error) => void;
  private readonly reconnectOpts: ReconnectOptions;
  private readonly transportMode: ZdbTransportMode;
  private readonly customWebSocket?: WebSocketConstructor;
  private lastAuthResp: AuthResp | null = null;

  private ws: WebSocketLike | null = null;
  private connectingWs: WebSocketLike | null = null;
  private cancelConnecting: (() => void) | null = null;
  private connGen = 0;
  private wsCopiesOnSend = false;
  private nextReqId = 1;
  private readonly mutPrefix: string;
  private mutSeq = 0;
  private readonly frameWriter = new ByteWriter(512);
  private readonly pending = new Map<number, PendingRpc>();
  // Retain only request numbers, never callbacks or token data. The socket
  // owns each route until a late ACK lets us explicitly unsubscribe.
  private readonly abandonedWatches = new Map<number, number>();
  private timeoutSweepTimer: ReturnType<typeof setInterval> | null = null;
  private readonly watchers = new Map<bigint, {
    deliver: WatchCallback<ZdbValue>;
    retire: () => Promise<void>;
  }>();
  private authGeneration = 0;
  private readonly authListeners = new Set<AuthChangeListener>();
  private _connectionState: ConnectionState = "disconnected";
  private readonly connectionListeners = new Set<ConnectionStateListener>();
  private intentionallyClosed = false;
  private reconnectAttempt = 0;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;

  constructor(opts: ZdbClientOptions) {
    this.url = opts.url;
    this.defaultClientId = opts.clientId ?? `ts-${generateUniqueToken().slice(0, 12)}`;
    // Keep mutation IDs <= 64 bytes (server max_mutation_id_bytes) regardless of clientId length:
    // 32-char (128-bit) instance prefix + monotonic seq + 16-char (64-bit) per-mutation CSPRNG entropy.
    this.mutPrefix = generateUniqueToken();
    this.requestTimeoutMs = opts.requestTimeoutMs ?? 15_000;
    this.maintenanceTimeoutMs = opts.maintenanceTimeoutMs ?? opts.requestTimeoutMs ?? 75_000;
    this.handshakeTimeoutMs = opts.handshakeTimeoutMs ?? 10_000;
    this.initialToken = opts.token;
    this.onError = opts.onError;
    this.transportMode = opts.transport ?? "auto";
    this.customWebSocket = opts.WebSocket;
    if (typeof opts.autoReconnect === "boolean") {
      this.reconnectOpts = { enabled: opts.autoReconnect };
    } else if (opts.autoReconnect) {
      this.reconnectOpts = { enabled: opts.autoReconnect.enabled ?? true, ...opts.autoReconnect };
    } else {
      this.reconnectOpts = { enabled: false };
    }
  }

  get connectionState(): ConnectionState {
    return this._connectionState;
  }

  getConnectionState(): ConnectionState {
    return this._connectionState;
  }

  onConnectionStateChange(listener: ConnectionStateListener): () => void {
    this.connectionListeners.add(listener);
    return () => {
      this.connectionListeners.delete(listener);
    };
  }

  private setConnectionState(next: ConnectionState): void {
    if (this._connectionState === next) return;
    this._connectionState = next;
    for (const listener of [...this.connectionListeners]) {
      try {
        listener(next);
      } catch {
        // ignore listener errors
      }
    }
  }

  private clearReconnectTimer(): void {
    if (this.reconnectTimer !== null) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
  }

  private ensureTimeoutSweep(): void {
    if (this.timeoutSweepTimer !== null) return;
    const intervalMs = Math.max(10, Math.min(250, Math.floor(this.requestTimeoutMs / 4)));
    const timer = setInterval(() => {
      this.sweepTimeouts();
    }, intervalMs);
    (timer as { unref?: () => void }).unref?.();
    this.timeoutSweepTimer = timer;
  }

  private stopTimeoutSweep(): void {
    if (this.timeoutSweepTimer !== null) {
      clearInterval(this.timeoutSweepTimer);
      this.timeoutSweepTimer = null;
    }
  }

  private sweepTimeouts(): void {
    if (this.pending.size === 0) {
      this.stopTimeoutSweep();
      return;
    }
    const now = Date.now();
    for (const [reqId, entry] of this.pending) {
      if (now >= entry.deadlineMs) {
        this.pending.delete(reqId);
        entry.reject(lostReply(entry, new ZdbError(ErrorCode.INTERNAL_ERROR, "RPC timeout for request " + reqId)));
        if (entry.expectedMsgType === MsgType.SUBSCRIBE_ACK && entry.connGen === this.connGen) {
          if (this.abandonedWatches.size >= MAX_ABANDONED_WATCHES) {
            // Retiring the entire session bounds outstanding cleanup state.
            this.ws?.close(4000, "Too many unanswered subscriptions");
            return;
          }
          this.abandonedWatches.set(reqId, entry.connGen);
        }
      }
    }
    if (this.pending.size === 0) {
      this.stopTimeoutSweep();
    }
  }

  private scheduleAutoReconnect(): void {
    if (!this.reconnectOpts.enabled || this.intentionallyClosed) {
      this.setConnectionState("disconnected");
      return;
    }
    const maxAttempts = this.reconnectOpts.maxAttempts ?? Infinity;
    if (this.reconnectAttempt >= maxAttempts) {
      this.setConnectionState("disconnected");
      return;
    }
    this.clearReconnectTimer();
    this.setConnectionState("reconnecting");
    const delayMs = computeReconnectDelayMs(this.reconnectAttempt, this.reconnectOpts);
    this.reconnectAttempt += 1;
    const timer = setTimeout(() => {
      this.reconnectTimer = null;
      if (this.intentionallyClosed) return;
      void this.connectInternal(true).catch(() => {
        if (!this.intentionallyClosed) {
          this.scheduleAutoReconnect();
        }
      });
    }, delayMs);
    (timer as { unref?: () => void }).unref?.();
    this.reconnectTimer = timer;
  }

  getLastAuthResp(): AuthResp | null {
    return this.lastAuthResp;
  }

  getAuthGeneration(): number {
    return this.authGeneration;
  }

  onAuthChange(listener: AuthChangeListener): () => void {
    this.authListeners.add(listener);
    return () => {
      this.authListeners.delete(listener);
    };
  }

  private emitAuthChange(phase: AuthChangePhase): number {
    this.authGeneration += 1;
    const gen = this.authGeneration;
    for (const listener of [...this.authListeners]) {
      try {
        listener(gen, phase);
      } catch {
        // Listener error must not block auth transition
      }
    }
    return gen;
  }

  private allocReqId(): number {
    const maxAttempts = this.pending.size + this.abandonedWatches.size + 2;
    let attempts = 0;
    while (this.nextReqId === 0 || this.pending.has(this.nextReqId) || this.abandonedWatches.has(this.nextReqId)) {
      this.nextReqId = (this.nextReqId + 1) >>> 0;
      if (++attempts > maxAttempts) {
        throw new ZdbError(ErrorCode.INTERNAL_ERROR, "No free request IDs available");
      }
    }
    const id = this.nextReqId;
    this.nextReqId = (this.nextReqId + 1) >>> 0;
    if (this.nextReqId === 0) this.nextReqId = 1;
    return id;
  }

  nextMutationId(): string {
    return `${this.mutPrefix}-${++this.mutSeq}-${generateMutationEntropy()}`;
  }

  private shouldUseNativeNodeWs(): boolean {
    if (this.customWebSocket !== undefined) return false;
    if (this.transportMode === "websocket") return false;
    if (this.transportMode === "node") return true;
    return isNativeNodeRuntime();
  }

  private async createSocket(): Promise<{ ws: WebSocketLike; copiesOnSend: boolean }> {
    if (this.shouldUseNativeNodeWs()) {
      const NodeWs = await loadNodeWsCtor();
      return {
        ws: new NodeWs(this.url, { handshakeTimeoutMs: this.handshakeTimeoutMs }),
        copiesOnSend: true,
      };
    }
    const WsCtor =
      this.customWebSocket ?? (globalThis.WebSocket as unknown as WebSocketConstructor | undefined);
    if (!WsCtor) {
      throw new Error("No WebSocket implementation available in this runtime");
    }
    const ws = new WsCtor(this.url);
    ws.binaryType = "arraybuffer";
    return { ws, copiesOnSend: false };
  }

  private closeSocketQuietly(ws: WebSocketLike): void {
    if (this.ws === ws) {
      this.ws = null;
    }
    try {
      if (ws.readyState === WS_OPEN || ws.readyState === WS_CONNECTING) {
        ws.close();
      }
    } catch {
      // ignore close errors
    }
  }

  private reportCallbackError(err: unknown): void {
    if (!this.onError) return;
    try {
      this.onError(err instanceof Error ? err : new Error(String(err)));
    } catch {
      // ignore user error callback failures
    }
  }

  async connect(): Promise<void> {
    this.intentionallyClosed = false;
    this.clearReconnectTimer();
    return this.connectInternal(false);
  }

  private async connectInternal(isReconnect: boolean): Promise<void> {
    if (this.ws && this.ws.readyState === WS_OPEN) {
      this.setConnectionState("connected");
      return;
    }

    this.watchers.clear();
    const myGen = ++this.connGen;
    if (this.cancelConnecting) {
      const prevCancel = this.cancelConnecting;
      this.cancelConnecting = null;
      prevCancel();
    } else if (this.connectingWs) {
      const prevWs = this.connectingWs;
      this.connectingWs = null;
      try {
        prevWs.close();
      } catch {
        // ignore
      }
    }

    this.setConnectionState(isReconnect ? "reconnecting" : "connecting");

    try {
      const { ws, copiesOnSend } = await this.createSocket();
      if (this.intentionallyClosed || this.connGen !== myGen) {
        this.closeSocketQuietly(ws);
        throw new Error("WebSocket connection cancelled");
      }

      this.connectingWs = ws;
      await new Promise<void>((resolve, reject) => {
        let settled = false;
        let handshakeTimer: ReturnType<typeof setTimeout> | null = null;

        const cleanup = () => {
          if (handshakeTimer !== null) {
            clearTimeout(handshakeTimer);
            handshakeTimer = null;
          }
          ws.onopen = null;
          ws.onerror = null;
          ws.onclose = null;
          if (this.connectingWs === ws) {
            this.connectingWs = null;
          }
          if (this.cancelConnecting === cancel) {
            this.cancelConnecting = null;
          }
        };

        const cancel = () => {
          if (settled) return;
          settled = true;
          cleanup();
          this.closeSocketQuietly(ws);
          reject(new Error("WebSocket connection cancelled"));
        };

        this.cancelConnecting = cancel;

        if (this.handshakeTimeoutMs > 0 && Number.isFinite(this.handshakeTimeoutMs)) {
          handshakeTimer = setTimeout(() => {
            if (settled) return;
            settled = true;
            cleanup();
            this.closeSocketQuietly(ws);
            reject(new Error(`WebSocket handshake timed out after ${this.handshakeTimeoutMs}ms`));
          }, this.handshakeTimeoutMs);
          (handshakeTimer as { unref?: () => void }).unref?.();
        }

        const onOpen = () => {
          if (settled) return;
          settled = true;
          cleanup();
          if (this.intentionallyClosed || this.connGen !== myGen) {
            this.closeSocketQuietly(ws);
            reject(new Error("WebSocket connection cancelled"));
            return;
          }
          this.ws = ws;
          this.wsCopiesOnSend = copiesOnSend;
          this.attachHandlers(ws, myGen);
          resolve();
        };

        const onFail = (ev?: unknown) => {
          if (settled) return;
          settled = true;
          cleanup();
          if (this.intentionallyClosed || this.connGen !== myGen) {
            reject(new Error("WebSocket connection cancelled"));
            return;
          }
          const detail = ev instanceof Error ? `: ${ev.message}` : "";
          reject(new Error(`Failed to connect WebSocket to ${this.url}${detail}`));
        };

        ws.onopen = onOpen;
        ws.onerror = onFail;
        ws.onclose = onFail;
        if (ws.readyState === WS_OPEN) {
          onOpen();
        }
      });

      if (this.intentionallyClosed || this.connGen !== myGen) {
        this.closeSocketQuietly(ws);
        throw new Error("WebSocket connection cancelled");
      }

      if (this.initialToken) {
        try {
          await this.authenticate(this.initialToken);
        } catch (authErr) {
          this.closeSocketQuietly(ws);
          throw authErr;
        }
      }

      if (this.intentionallyClosed || this.connGen !== myGen) {
        this.closeSocketQuietly(ws);
        throw new Error("WebSocket connection cancelled");
      }

      this.reconnectAttempt = 0;
      this.setConnectionState("connected");
    } catch (err) {
      if (!isReconnect) {
        this.setConnectionState("disconnected");
      }
      throw err;
    }
  }

  private forgetAbandoned(socketGen: number): void {
    for (const [id, gen] of this.abandonedWatches) {
      if (gen === socketGen) this.abandonedWatches.delete(id);
    }
  }

  private attachHandlers(ws: WebSocketLike, socketGen: number): void {
    ws.onmessage = (event) => {
      if (socketGen !== this.connGen || this.ws !== ws) return;
      try {
        const bytes = toUint8Array(event.data);
        if (!bytes) return;
        this.handleIncomingFrame(bytes, socketGen);
      } catch (err) {
        this.handleProtocolError(ws, socketGen, err);
      }
    };

    ws.onerror = (event) => {
      if (socketGen !== this.connGen || this.ws !== ws) return;
      const err =
        event instanceof Error
          ? event
          : typeof event === "object" &&
              event !== null &&
              "error" in event &&
              (event as { error: unknown }).error instanceof Error
            ? (event as { error: Error }).error
            : typeof event === "object" &&
                event !== null &&
                "message" in event &&
                typeof (event as { message: unknown }).message === "string"
              ? new Error((event as { message: string }).message)
              : new Error("WebSocket transport error");
      this.reportCallbackError(err);
    };

    ws.onclose = () => {
      this.forgetAbandoned(socketGen);
      const closeErr = new ZdbError(ErrorCode.INTERNAL_ERROR, "WebSocket connection closed");
      for (const [reqId, p] of this.pending) {
        if (p.connGen === socketGen) {
          this.pending.delete(reqId);
          p.reject(lostReply(p, closeErr));
        }
      }
      if (this.pending.size === 0) {
        this.stopTimeoutSweep();
      }
      const wasCurrent = this.ws === ws;
      if (wasCurrent) {
        this.watchers.clear();
        this.ws = null;
      }
      if (this.intentionallyClosed) {
        if (wasCurrent || !this.ws) {
          this.setConnectionState("disconnected");
        }
      } else if (wasCurrent) {
        this.scheduleAutoReconnect();
      }
    };
  }

  private handleProtocolError(ws: WebSocketLike, socketGen: number, err: unknown): void {
    this.forgetAbandoned(socketGen);
    const zdbErr =
      err instanceof ZdbError
        ? err
        : new ZdbError(
            ErrorCode.INVALID_ARGUMENT,
            err instanceof Error ? `Malformed wire frame: ${err.message}` : `Malformed wire frame: ${String(err)}`,
          );

    for (const [reqId, p] of this.pending) {
      if (p.connGen === socketGen) {
        this.pending.delete(reqId);
        p.reject(lostReply(p, zdbErr));
      }
    }
    if (this.pending.size === 0) {
      this.stopTimeoutSweep();
    }

    const wasCurrent = this.ws === ws;
    if (wasCurrent) {
      this.watchers.clear();
      this.ws = null;
      this.setConnectionState("disconnected");
    }

    this.reportCallbackError(zdbErr);

    try {
      if (ws.readyState === WS_OPEN || ws.readyState === WS_CONNECTING) {
        ws.close(1002, "Protocol error");
      }
    } catch {
      // ignore close failures
    }
  }

  private handleIncomingFrame(bytes: Uint8Array, socketGen = this.connGen): void {
    const { header, payload } = decodeFrame(bytes);
    const msgType = header.msgType;

    if (msgType === MsgType.SUBSCRIBE_DELTA) {
      const delta = decodeSubscribeDelta(payload);
      const cb = this.watchers.get(delta.subscriptionId)?.deliver;
      if (cb) {
        try {
          cb({
            type: "delta",
            subscriptionId: delta.subscriptionId,
            deltas: delta.deltas,
          });
        } catch (err) {
          this.reportCallbackError(err);
        }
      }
      return;
    }

    const entry = this.pending.get(header.requestId);
    if (!entry || entry.connGen !== socketGen) {
      if (!entry && this.abandonedWatches.get(header.requestId) === socketGen) {
        this.abandonedWatches.delete(header.requestId);
        if (msgType === MsgType.SUBSCRIBE_ACK) {
          const { subscriptionId } = decodeSubscribeAck(payload);
          if (!this.watchers.has(subscriptionId)) {
            this.retireWatcher({ retire: () => this.releaseSubscription(subscriptionId, socketGen) });
          }
        }
        return;
      }
      if (!entry && header.requestId === 0 && msgType === MsgType.SUBSCRIBE_RESYNC) {
        const resync = decodeSubscribeResync(payload);
        const watcher = this.watchers.get(resync.subscriptionId);
        if (watcher) {
          // Remove the old route synchronously, before a callback can
          // start a new watch or throw. Late deltas cannot reach it.
          this.retireWatcher(watcher);
          try {
            watcher.deliver({
              type: "resync",
              subscriptionId: resync.subscriptionId,
              resync,
            });
          } catch (err) {
            this.reportCallbackError(err);
          }
        }
      }
      return;
    }

    this.pending.delete(header.requestId);
    if (this.pending.size === 0) {
      this.stopTimeoutSweep();
    }

    try {
      if (msgType === MsgType.ERROR_RESP) {
        entry.reject(decodeErrorResp(payload));
        return;
      }

      if (entry.allowResync && msgType === MsgType.SUBSCRIBE_RESYNC) {
        const resync = decodeSubscribeResync(payload);
        entry.reject(new ZdbError(resync.code, resync.message));
        return;
      }

      if (entry.expectedMsgType !== 0 && msgType !== entry.expectedMsgType) {
        entry.reject(lostReply(entry,
          new ZdbError(
            ErrorCode.INTERNAL_ERROR,
            `Unexpected msgType ${msgType} (expected ${entry.expectedMsgType})`,
          ),
        ));
        return;
      }

      const decoded = entry.decode(payload);
      entry.onDecoded?.(decoded);
      entry.resolve(decoded);
    } catch (err) {
      entry.reject(lostReply(entry, err instanceof Error ? err : new Error(String(err))));
    }
  }

  async close(): Promise<void> {
    this.intentionallyClosed = true;
    this.watchers.clear();
    this.connGen++;
    this.clearReconnectTimer();

    if (this.cancelConnecting) {
      const cancel = this.cancelConnecting;
      this.cancelConnecting = null;
      cancel();
    } else if (this.connectingWs) {
      const cws = this.connectingWs;
      this.connectingWs = null;
      this.closeSocketQuietly(cws);
    }

    const ws = this.ws;
    if (!ws) {
      if (this.pending.size === 0) {
        this.stopTimeoutSweep();
      }
      this.setConnectionState("disconnected");
      return;
    }
    this.ws = null;
    await new Promise<void>((resolve) => {
      if (ws.readyState === WS_CLOSED) {
        const prevClose = ws.onclose;
        ws.onclose = null;
        prevClose?.({ code: 1000, reason: "", wasClean: true });
        resolve();
        return;
      }
      const prevClose = ws.onclose;
      ws.onclose = (ev) => {
        ws.onclose = null;
        prevClose?.(ev);
        resolve();
      };
      ws.close();
    });
    if (this.pending.size === 0) {
      this.stopTimeoutSweep();
    }
    this.setConnectionState("disconnected");
  }

  private sendTypedRpc<T>(
    requestId: number,
    frame: Uint8Array,
    expectedMsgType: MsgType | 0,
    decode: (payload: Uint8Array) => T,
    allowResync = false,
    onDecoded?: (decoded: T) => void,
    indexChange = false,
  ): Promise<T> {
    const ws = this.ws;
    if (!ws || ws.readyState !== WS_OPEN) {
      return Promise.reject(new ZdbError(ErrorCode.INTERNAL_ERROR, "WebSocket is not connected"));
    }

    const wireFrame = this.wsCopiesOnSend ? frame : frame.slice();
    const socketGen = this.connGen;
    return new Promise<T>((resolve, reject) => {
      const timeout = expectedMsgType === MsgType.ADMIN_INDEX_RESP ? this.maintenanceTimeoutMs : this.requestTimeoutMs;
      const deadlineMs = Date.now() + timeout;
      this.pending.set(requestId, {
        expectedMsgType,
        indexChange,
        decode,
        onDecoded: onDecoded ? (decoded: unknown) => onDecoded(decoded as T) : undefined,
        resolve: (value: unknown) => resolve(value as T),
        reject,
        deadlineMs,
        allowResync,
        connGen: socketGen,
      });
      if (this.pending.size === 1) {
        this.ensureTimeoutSweep();
      }
      try {
        ws.send(wireFrame);
      } catch (err) {
        this.pending.delete(requestId);
        if (this.pending.size === 0) {
          this.stopTimeoutSweep();
        }
        reject(err instanceof Error ? err : new Error(String(err)));
      }
    });
  }

  async authenticate(token: string): Promise<AuthResp> {
    const prevAuth = this.lastAuthResp;
    const prevToken = this.initialToken;
    this.initialToken = token;
    // Advance auth generation & clear prior watchers synchronously BEFORE sending AuthReq so
    // cached UI stores (e.g., ZdbReactiveStore) purge prior-account data immediately.
    if (prevAuth !== null || prevToken !== token) {
      for (const watcher of [...this.watchers.values()]) this.retireWatcher(watcher);
      this.emitAuthChange("pending");
    }
    if (!this.ws || this.ws.readyState !== WS_OPEN) {
      throw new ZdbError(ErrorCode.INTERNAL_ERROR, "WebSocket is not connected");
    }
    const reqId = this.allocReqId();
    const frame = encodeAuthReqInto(this.frameWriter, reqId, token);
    const auth = await this.sendTypedRpc(reqId, frame, MsgType.AUTH_RESP, decodeAuthResp);
    this.lastAuthResp = auth;
    this.emitAuthChange("ready");
    return auth;
  }

  ping(payload = EMPTY_PAYLOAD): Promise<Uint8Array> {
    if (!this.ws || this.ws.readyState !== WS_OPEN) {
      return Promise.reject(new ZdbError(ErrorCode.INTERNAL_ERROR, "WebSocket is not connected"));
    }
    try {
      const reqId = this.allocReqId();
      const frame = encodeFrameInto(this.frameWriter, MsgType.PING, reqId, payload);
      return this.sendTypedRpc(reqId, frame, MsgType.PONG, copyPayloadAsUint8Array);
    } catch (err) {
      return Promise.reject(err instanceof Error ? err : new Error(String(err)));
    }
  }

  at<T = ZdbValue>(path: string): ZdbBuilder<T> {
    return new ZdbBuilder<T>(this, path);
  }

  collection<T = Record<string, ZdbValue>>(path: string): ZdbCollectionRef<T> {
    return new ZdbCollectionRef<T>(this, path);
  }

  collectionGroup<T = Record<string, ZdbValue>>(
    collectionId: string,
    opts: CollectionGroupOptions = {},
  ): ZdbCollectionGroupRef<T> {
    return new ZdbCollectionGroupRef<T>(this, collectionId, opts);
  }

  doc<T = Record<string, ZdbValue>>(path: string): ZdbDocRef<T> {
    return new ZdbDocRef<T>(this, path);
  }

  executeQuery(req: QueryRequest): Promise<QueryResponse> {
    if (!this.ws || this.ws.readyState !== WS_OPEN) {
      return Promise.reject(new ZdbError(ErrorCode.INTERNAL_ERROR, "WebSocket is not connected"));
    }
    try {
      const reqId = this.allocReqId();
      const frame = encodeQueryReqInto(this.frameWriter, reqId, req);
      return this.sendTypedRpc(reqId, frame, MsgType.QUERY_RESP, decodeQueryResp);
    } catch (err) {
      return Promise.reject(err instanceof Error ? err : new Error(String(err)));
    }
  }

  executeExactGet<T = ZdbValue>(path: string): Promise<T | typeof ABSENT> {
    if (!this.ws || this.ws.readyState !== WS_OPEN) {
      return Promise.reject(new ZdbError(ErrorCode.INTERNAL_ERROR, "WebSocket is not connected"));
    }
    try {
      const reqId = this.allocReqId();
      const frame = encodeExactGetReqInto(this.frameWriter, reqId, path);
      return this.sendTypedRpc(
        reqId,
        frame,
        MsgType.QUERY_RESP,
        decodeExactGetPayload as (payload: Uint8Array) => T | typeof ABSENT,
      );
    } catch (err) {
      return Promise.reject(err instanceof Error ? err : new Error(String(err)));
    }
  }

  executeExplain(req: QueryRequest): Promise<ExplainReport> {
    if (!this.ws || this.ws.readyState !== WS_OPEN) {
      return Promise.reject(new ZdbError(ErrorCode.INTERNAL_ERROR, "WebSocket is not connected"));
    }
    try {
      const reqId = this.allocReqId();
      const frame = encodeExplainReqInto(this.frameWriter, reqId, req);
      return this.sendTypedRpc(reqId, frame, MsgType.EXPLAIN_RESP, decodeExplainResp);
    } catch (err) {
      return Promise.reject(err instanceof Error ? err : new Error(String(err)));
    }
  }

  executeMutate(env: MutationEnvelope): Promise<MutationReceipt> {
    if (!this.ws || this.ws.readyState !== WS_OPEN) {
      return Promise.reject(new ZdbError(ErrorCode.INTERNAL_ERROR, "WebSocket is not connected"));
    }
    try {
      const reqId = this.allocReqId();
      const frame = encodeMutateReqInto(this.frameWriter, reqId, env);
      return this.sendTypedRpc(reqId, frame, MsgType.MUTATE_RESP, decodeMutationReceipt);
    } catch (err) {
      return Promise.reject(err instanceof Error ? err : new Error(String(err)));
    }
  }

  executeTx(tx: TxRequest): Promise<MutationReceipt> {
    if (!this.ws || this.ws.readyState !== WS_OPEN) {
      return Promise.reject(new ZdbError(ErrorCode.INTERNAL_ERROR, "WebSocket is not connected"));
    }
    try {
      const reqId = this.allocReqId();
      const frame = encodeTxReqInto(this.frameWriter, reqId, tx);
      return this.sendTypedRpc(reqId, frame, MsgType.TX_RESP, decodeMutationReceipt);
    } catch (err) {
      return Promise.reject(err instanceof Error ? err : new Error(String(err)));
    }
  }

  private async releaseSubscription(id: bigint, generation: number): Promise<void> {
    if (this.connGen !== generation || !this.ws || this.ws.readyState !== WS_OPEN) return;
    const request = this.allocReqId();
    const frame = encodeUnsubscribeReqInto(this.frameWriter, request, id);
    await this.sendTypedRpc(request, frame, 0, noopDecoder);
  }

  private retireWatcher(watcher: { retire: () => Promise<void> }): void {
    void watcher.retire().catch((err: unknown) => {
      // The server may already have retired the route when it sent resync.
      if (!(err instanceof ZdbError && err.code === ErrorCode.NOT_FOUND)) this.reportCallbackError(err);
    });
  }

  async subscribe(
    path: string,
    kind: SubscriptionKind,
    cb: WatchCallback<ZdbValue>,
    cursor?: Cursor,
    querySpec?: SubscribeQuerySpec,
  ): Promise<{ ack: SubscribeAck; unsubscribe: () => Promise<void> }> {
    if (!this.ws || this.ws.readyState !== WS_OPEN) {
      throw new ZdbError(ErrorCode.INTERNAL_ERROR, "WebSocket is not connected");
    }
    const generation = this.connGen;
    const auth = this.authGeneration;
    let id: bigint | undefined;
    const unsubscribe = async (): Promise<void> => {
      if (id === undefined || this.watchers.get(id) !== watcher) return;
      this.watchers.delete(id);
      await this.releaseSubscription(id, generation);
    };
    const watcher = { deliver: cb, retire: unsubscribe };
    const reqId = this.allocReqId();
    const frame = encodeSubscribeReqInto(this.frameWriter, reqId, path, kind, cursor, querySpec);
    const ack = await this.sendTypedRpc(
      reqId,
      frame,
      MsgType.SUBSCRIBE_ACK,
      decodeSubscribeAck,
      true,
      (decodedAck) => {
        id = decodedAck.subscriptionId;
        if (this.watchers.has(id)) {
          throw new ZdbError(ErrorCode.INTERNAL_ERROR, "Duplicate active subscription ID");
        }
        this.watchers.set(id, watcher);
        if (generation !== this.connGen || auth !== this.authGeneration) {
          this.retireWatcher(watcher);
          throw new ZdbError(ErrorCode.PERMISSION_DENIED, "Authentication changed during subscription");
        }
      },
    );
    if (generation !== this.connGen || auth !== this.authGeneration) {
      this.retireWatcher(watcher);
      throw new ZdbError(ErrorCode.PERMISSION_DENIED, "Authentication changed during subscription");
    }
    return { ack, unsubscribe };
  }

  pullChanges(
    partitionId: string,
    afterRevision: bigint | number,
    expectedEpoch?: bigint | number,
    afterOrdinal?: number,
  ): Promise<SyncPullResp> {
    if (!this.ws || this.ws.readyState !== WS_OPEN) {
      return Promise.reject(new ZdbError(ErrorCode.INTERNAL_ERROR, "WebSocket is not connected"));
    }
    try {
      const reqId = this.allocReqId();
      const after = syncCursorValue(afterRevision);
      const epoch = expectedEpoch === undefined ? undefined : syncCursorValue(expectedEpoch);
      const frame = encodeSyncPullReqInto(this.frameWriter, reqId, partitionId, after, epoch, afterOrdinal, true);
      return this.sendTypedRpc(reqId, frame, MsgType.SYNC_PULL_RESP, decodeSyncPullResp);
    } catch (err) {
      return Promise.reject(err instanceof Error ? err : new Error(String(err)));
    }
  }

  registerIndex(def: IndexDef): Promise<IndexDef[]> {
    if (!this.ws || this.ws.readyState !== WS_OPEN) {
      return Promise.reject(new ZdbError(ErrorCode.INTERNAL_ERROR, "WebSocket is not connected"));
    }
    try {
      const reqId = this.allocReqId();
      const frame = encodeAdminIndexReqInto(this.frameWriter, reqId, 0, def);
      return this.sendTypedRpc(reqId, frame, MsgType.ADMIN_INDEX_RESP, decodeAdminIndexResp, false, undefined, true);
    } catch (err) {
      return Promise.reject(err instanceof Error ? err : new Error(String(err)));
    }
  }

  /**
   * Idempotently creates an index (accepting either an `IndexDef` or an `err.suggestedIndex`
   * directly). Always sends `id = def.id ?? 0` so the server allocates IDs atomically without
   * client-side ID races, and transparently handles already-existing indexes.
   *
   * **Online creation**: pass `{ state: "building" }` (or `{ state: IndexState.BUILDING }`)
   * to create the index asynchronously via background backfill without blocking concurrent
   * writers, then poll `listIndexes()` until `state === IndexState.READY`. Omitting `state`
   * defaults to `IndexState.READY` for synchronous creation.
   */
  async ensureIndex(def: EnsureIndexInput): Promise<IndexDef[]> {
    const normalized = normalizeEnsureIndexInput(def);
    try {
      return await this.registerIndex(normalized);
    } catch (err) {
      if (!(err instanceof ZdbError) || err.code === ErrorCode.OUTCOME_UNKNOWN) throw err;
      const msgLower = err.message.toLowerCase();
      const maybeExists =
        err.code === ErrorCode.INVALID_ARGUMENT ||
        err.code === ErrorCode.CAS_CONFLICT ||
        msgLower.includes("exist") ||
        msgLower.includes("duplicate");
      if (!maybeExists) throw err;

      const existing = await this.listIndexes();
      if (existing.some((idx) => indexMatchesDef(idx, normalized))) {
        return existing;
      }
      throw err;
    }
  }

  listIndexes(): Promise<IndexDef[]> {
    if (!this.ws || this.ws.readyState !== WS_OPEN) {
      return Promise.reject(new ZdbError(ErrorCode.INTERNAL_ERROR, "WebSocket is not connected"));
    }
    try {
      const reqId = this.allocReqId();
      const frame = encodeAdminIndexReqInto(this.frameWriter, reqId, 3, { id: 0 });
      return this.sendTypedRpc(reqId, frame, MsgType.ADMIN_INDEX_RESP, decodeAdminIndexResp);
    } catch (err) {
      return Promise.reject(err instanceof Error ? err : new Error(String(err)));
    }
  }
}

function toUint8Array(data: unknown): Uint8Array | null {
  if (data instanceof Uint8Array) return data;
  if (data instanceof ArrayBuffer) return new Uint8Array(data);
  if (ArrayBuffer.isView(data)) return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  return null;
}

export * from "./types.ts";
export * from "./wire.ts";
export * from "./builder.ts";

export { ZdbClient as HemefoxClient };
export type HemefoxClientOptions = ZdbClientOptions;
