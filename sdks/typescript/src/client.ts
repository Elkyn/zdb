import {
  ZdbBuilder,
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
  requestTimeoutMs?: number;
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

let cachedNodeWsCtor: Promise<WebSocketConstructor> | null = null;
function loadNodeWsCtor(): Promise<WebSocketConstructor> {
  if (cachedNodeWsCtor === null) {
    cachedNodeWsCtor = import("./node_ws.ts").then((m) => m.NodeWebSocket as unknown as WebSocketConstructor);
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
  return {
    id: def.id ?? 0,
    name: def.name,
    collectionPattern,
    kind,
    state: normalizeStateNum(def.state),
    maxArrayIndexElements: def.maxArrayIndexElements,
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
  return kind;
}

function normalizeDirNum(dir: "asc" | "desc" | SortDirection | undefined): SortDirection {
  return dir === "desc" || dir === SortDirection.DESC ? SortDirection.DESC : SortDirection.ASC;
}

function indexMatchesDef(existing: IndexDef, target: IndexDef): boolean {
  if (target.name && existing.name === target.name) return true;
  if (existing.collectionPattern !== target.collectionPattern) return false;
  if (normalizeKindNum(existing.kind) !== normalizeKindNum(target.kind)) return false;
  if (existing.fields.length !== target.fields.length) return false;
  for (let i = 0; i < existing.fields.length; i++) {
    if (existing.fields[i].name !== target.fields[i].name) return false;
    if (normalizeDirNum(existing.fields[i].direction) !== normalizeDirNum(target.fields[i].direction)) {
      return false;
    }
  }
  return true;
}

interface PendingRpc {
  expectedMsgType: MsgType | 0;
  decode: (payload: Uint8Array) => unknown;
  resolve: (value: any) => void;
  reject: (err: Error) => void;
  deadlineMs: number;
  allowResync: boolean;
}

function generateUniqueToken(): string {
  const g = globalThis as { crypto?: { randomUUID?: () => string } };
  if (typeof g.crypto?.randomUUID === "function") {
    return g.crypto.randomUUID();
  }
  return `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}-${Math.random().toString(36).slice(2, 10)}`;
}

export class ZdbClient implements ZdbTransport {
  readonly url: string;
  readonly defaultClientId: string;
  private readonly requestTimeoutMs: number;
  private initialToken?: string;
  private readonly onError?: (err: Error) => void;
  private readonly reconnectOpts: ReconnectOptions;
  private readonly transportMode: ZdbTransportMode;
  private readonly customWebSocket?: WebSocketConstructor;
  private lastAuthResp: AuthResp | null = null;

  private ws: WebSocketLike | null = null;
  private nextReqId = 1;
  private readonly mutPrefix: string;
  private mutSeq = 0;
  private readonly frameWriter = new ByteWriter(512);
  private readonly pending = new Map<number, PendingRpc>();
  private timeoutSweepTimer: ReturnType<typeof setInterval> | null = null;
  private readonly watchers = new Map<bigint, WatchCallback<ZdbValue>>();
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
    this.mutPrefix = `${this.defaultClientId}-${generateUniqueToken().slice(0, 12)}`;
    this.requestTimeoutMs = opts.requestTimeoutMs ?? 15_000;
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
        entry.reject(new ZdbError(ErrorCode.INTERNAL_ERROR, `RPC timeout for request ${reqId}`));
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

  nextMutationId(): string {
    return `${this.mutPrefix}-${++this.mutSeq}`;
  }

  private shouldUseNativeNodeWs(): boolean {
    if (this.customWebSocket !== undefined) return false;
    if (this.transportMode === "websocket") return false;
    if (this.transportMode === "node") return true;
    return isNativeNodeRuntime();
  }

  private async createSocket(): Promise<WebSocketLike> {
    if (this.shouldUseNativeNodeWs()) {
      const NodeWs = await loadNodeWsCtor();
      return new NodeWs(this.url);
    }
    const WsCtor =
      this.customWebSocket ?? (globalThis.WebSocket as unknown as WebSocketConstructor | undefined);
    if (!WsCtor) {
      throw new Error("No WebSocket implementation available in this runtime");
    }
    const ws = new WsCtor(this.url);
    ws.binaryType = "arraybuffer";
    return ws;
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

    this.setConnectionState(isReconnect ? "reconnecting" : "connecting");

    try {
      const ws = await this.createSocket();
      await new Promise<void>((resolve, reject) => {
        let settled = false;
        const onOpen = () => {
          if (settled) return;
          settled = true;
          ws.onopen = null;
          ws.onerror = null;
          ws.onclose = null;
          this.ws = ws;
          this.attachHandlers(ws);
          resolve();
        };
        const onFail = () => {
          if (settled) return;
          settled = true;
          ws.onopen = null;
          ws.onerror = null;
          ws.onclose = null;
          reject(new Error(`Failed to connect WebSocket to ${this.url}`));
        };

        ws.onopen = onOpen;
        ws.onerror = onFail;
        ws.onclose = onFail;
        if (ws.readyState === WS_OPEN) {
          onOpen();
        }
      });

      if (this.initialToken) {
        await this.authenticate(this.initialToken);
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

  private attachHandlers(ws: WebSocketLike): void {
    ws.onmessage = (event) => {
      try {
        const bytes = toUint8Array(event.data);
        if (!bytes) return;
        this.handleIncomingFrame(bytes);
      } catch (err) {
        this.handleProtocolError(ws, err);
      }
    };

    ws.onclose = () => {
      this.stopTimeoutSweep();
      for (const [, p] of this.pending) {
        p.reject(new ZdbError(ErrorCode.INTERNAL_ERROR, "WebSocket connection closed"));
      }
      this.pending.clear();
      const wasCurrent = this.ws === ws;
      if (wasCurrent) {
        this.ws = null;
      }
      if (this.intentionallyClosed) {
        this.setConnectionState("disconnected");
      } else if (wasCurrent) {
        this.scheduleAutoReconnect();
      }
    };
  }

  private handleProtocolError(ws: WebSocketLike, err: unknown): void {
    const zdbErr =
      err instanceof ZdbError
        ? err
        : new ZdbError(
            ErrorCode.INVALID_ARGUMENT,
            err instanceof Error ? `Malformed wire frame: ${err.message}` : `Malformed wire frame: ${String(err)}`,
          );

    this.stopTimeoutSweep();
    for (const [, p] of this.pending) {
      p.reject(zdbErr);
    }
    this.pending.clear();

    if (this.ws === ws) {
      this.ws = null;
    }
    this.setConnectionState("disconnected");

    try {
      this.onError?.(zdbErr);
    } catch {
      // ignore user error callback failures
    }

    try {
      if (ws.readyState === WS_OPEN || ws.readyState === WS_CONNECTING) {
        ws.close(1002, "Protocol error");
      }
    } catch {
      // ignore close failures
    }
  }

  private handleIncomingFrame(bytes: Uint8Array): void {
    const { header, payload } = decodeFrame(bytes);
    const msgType = header.msgType;

    if (msgType === MsgType.SUBSCRIBE_DELTA) {
      const delta = decodeSubscribeDelta(payload);
      const cb = this.watchers.get(delta.subscriptionId);
      if (cb) {
        cb({
          type: "delta",
          subscriptionId: delta.subscriptionId,
          deltas: delta.deltas,
        });
      }
      return;
    }

    const entry = this.pending.get(header.requestId);
    if (!entry) {
      if (msgType === MsgType.SUBSCRIBE_RESYNC) {
        const resync = decodeSubscribeResync(payload);
        const cb = this.watchers.get(resync.subscriptionId);
        if (cb) {
          cb({
            type: "resync",
            subscriptionId: resync.subscriptionId,
            resync,
          });
        }
      }
      return;
    }

    this.pending.delete(header.requestId);
    if (this.pending.size === 0) {
      this.stopTimeoutSweep();
    }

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
      entry.reject(
        new ZdbError(
          ErrorCode.INTERNAL_ERROR,
          `Unexpected msgType ${msgType} (expected ${entry.expectedMsgType})`,
        ),
      );
      return;
    }

    try {
      entry.resolve(entry.decode(payload));
    } catch (err) {
      entry.reject(err instanceof Error ? err : new Error(String(err)));
    }
  }

  async close(): Promise<void> {
    this.intentionallyClosed = true;
    this.clearReconnectTimer();
    this.stopTimeoutSweep();
    const ws = this.ws;
    if (!ws) {
      this.setConnectionState("disconnected");
      return;
    }
    this.ws = null;
    await new Promise<void>((resolve) => {
      if (ws.readyState === WS_CLOSED) {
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
    this.setConnectionState("disconnected");
  }

  private sendTypedRpc<T>(
    requestId: number,
    frame: Uint8Array,
    expectedMsgType: MsgType | 0,
    decode: (payload: Uint8Array) => T,
    allowResync = false,
  ): Promise<T> {
    const ws = this.ws;
    if (!ws || ws.readyState !== WS_OPEN) {
      return Promise.reject(new ZdbError(ErrorCode.INTERNAL_ERROR, "WebSocket is not connected"));
    }

    const wireFrame = this.customWebSocket !== undefined ? frame.slice() : frame;
    return new Promise<T>((resolve, reject) => {
      const deadlineMs = Date.now() + this.requestTimeoutMs;
      this.pending.set(requestId, {
        expectedMsgType,
        decode,
        resolve,
        reject,
        deadlineMs,
        allowResync,
      });
      if (this.pending.size === 1) {
        this.ensureTimeoutSweep();
      }
      ws.send(wireFrame);
    });
  }

  async authenticate(token: string): Promise<AuthResp> {
    const prevAuth = this.lastAuthResp;
    const prevToken = this.initialToken;
    this.initialToken = token;
    // Advance auth generation & clear prior watchers synchronously BEFORE sending AuthReq so
    // cached UI stores (e.g., ZdbReactiveStore) purge prior-account data immediately.
    if (prevAuth !== null || prevToken !== token) {
      this.watchers.clear();
      this.emitAuthChange("pending");
    }
    const reqId = this.nextReqId++;
    const frame = encodeAuthReqInto(this.frameWriter, reqId, token);
    const auth = await this.sendTypedRpc(reqId, frame, MsgType.AUTH_RESP, decodeAuthResp);
    this.lastAuthResp = auth;
    this.emitAuthChange("ready");
    return auth;
  }

  ping(payload = EMPTY_PAYLOAD): Promise<Uint8Array> {
    const reqId = this.nextReqId++;
    const frame = encodeFrameInto(this.frameWriter, MsgType.PING, reqId, payload);
    return this.sendTypedRpc(reqId, frame, MsgType.PONG, copyPayloadAsUint8Array);
  }

  at<T = ZdbValue>(path: string): ZdbBuilder<T> {
    return new ZdbBuilder<T>(this, path);
  }

  collection<T = Record<string, ZdbValue>>(path: string): ZdbCollectionRef<T> {
    return new ZdbCollectionRef<T>(this, path);
  }

  doc<T = Record<string, ZdbValue>>(path: string): ZdbDocRef<T> {
    return new ZdbDocRef<T>(this, path);
  }

  executeQuery(req: QueryRequest): Promise<QueryResponse> {
    const reqId = this.nextReqId++;
    const frame = encodeQueryReqInto(this.frameWriter, reqId, req);
    return this.sendTypedRpc(reqId, frame, MsgType.QUERY_RESP, decodeQueryResp);
  }

  executeExactGet<T = ZdbValue>(path: string): Promise<T | typeof ABSENT> {
    const reqId = this.nextReqId++;
    const frame = encodeExactGetReqInto(this.frameWriter, reqId, path);
    return this.sendTypedRpc(
      reqId,
      frame,
      MsgType.QUERY_RESP,
      decodeExactGetPayload as (payload: Uint8Array) => T | typeof ABSENT,
    );
  }

  executeExplain(req: QueryRequest): Promise<ExplainReport> {
    const reqId = this.nextReqId++;
    const frame = encodeExplainReqInto(this.frameWriter, reqId, req);
    return this.sendTypedRpc(reqId, frame, MsgType.EXPLAIN_RESP, decodeExplainResp);
  }

  executeMutate(env: MutationEnvelope): Promise<MutationReceipt> {
    const reqId = this.nextReqId++;
    const frame = encodeMutateReqInto(this.frameWriter, reqId, env);
    return this.sendTypedRpc(reqId, frame, MsgType.MUTATE_RESP, decodeMutationReceipt);
  }

  executeTx(tx: TxRequest): Promise<MutationReceipt> {
    const reqId = this.nextReqId++;
    const frame = encodeTxReqInto(this.frameWriter, reqId, tx);
    return this.sendTypedRpc(reqId, frame, MsgType.TX_RESP, decodeMutationReceipt);
  }

  async subscribe(
    path: string,
    kind: SubscriptionKind,
    cb: WatchCallback<ZdbValue>,
    cursor?: Cursor,
    querySpec?: SubscribeQuerySpec,
  ): Promise<{ ack: SubscribeAck; unsubscribe: () => Promise<void> }> {
    const reqId = this.nextReqId++;
    const frame = encodeSubscribeReqInto(this.frameWriter, reqId, path, kind, cursor, querySpec);
    const ack = await this.sendTypedRpc(reqId, frame, MsgType.SUBSCRIBE_ACK, decodeSubscribeAck, true);
    this.watchers.set(ack.subscriptionId, cb);

    const unsubscribe = async (): Promise<void> => {
      this.watchers.delete(ack.subscriptionId);
      if (!this.ws || this.ws.readyState !== WS_OPEN) return;
      const uReqId = this.nextReqId++;
      const uFrame = encodeUnsubscribeReqInto(this.frameWriter, uReqId, ack.subscriptionId);
      await this.sendTypedRpc(uReqId, uFrame, 0, noopDecoder);
    };

    return { ack, unsubscribe };
  }

  pullChanges(
    partitionId: string,
    afterRevision: bigint | number,
    expectedEpoch?: bigint | number,
    afterOrdinal?: number,
  ): Promise<SyncPullResp> {
    const reqId = this.nextReqId++;
    const after = typeof afterRevision === "bigint" ? afterRevision : BigInt(afterRevision);
    const epoch =
      expectedEpoch === undefined
        ? undefined
        : typeof expectedEpoch === "bigint"
          ? expectedEpoch
          : BigInt(expectedEpoch);
    const frame = encodeSyncPullReqInto(this.frameWriter, reqId, partitionId, after, epoch, afterOrdinal);
    return this.sendTypedRpc(reqId, frame, MsgType.SYNC_PULL_RESP, decodeSyncPullResp);
  }

  registerIndex(def: IndexDef): Promise<IndexDef[]> {
    const reqId = this.nextReqId++;
    const frame = encodeAdminIndexReqInto(this.frameWriter, reqId, 0, def);
    return this.sendTypedRpc(reqId, frame, MsgType.ADMIN_INDEX_RESP, decodeAdminIndexResp);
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
      if (!(err instanceof ZdbError)) throw err;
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
    const reqId = this.nextReqId++;
    const frame = encodeAdminIndexReqInto(this.frameWriter, reqId, 3, { id: 0 });
    return this.sendTypedRpc(reqId, frame, MsgType.ADMIN_INDEX_RESP, decodeAdminIndexResp);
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
