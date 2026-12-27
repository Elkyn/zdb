import {
  ZdbBuilder,
  ZdbCollectionRef,
  ZdbDocRef,
  type AuthChangeListener,
  type AuthChangePhase,
  type WatchCallback,
  type ZdbTransport,
} from "./builder.ts";
import {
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
  MsgType,
  decodeAdminIndexResp,
  decodeAuthResp,
  decodeErrorResp,
  decodeExplainResp,
  decodeFrame,
  decodeMutationReceipt,
  decodeQueryResp,
  decodeSubscribeAck,
  decodeSubscribeDelta,
  decodeSubscribeResync,
  decodeSyncPullResp,
  encodeAdminIndexReq,
  encodeAuthReq,
  encodeExplainReq,
  encodeFrame,
  encodeMutateReq,
  encodeQueryReq,
  encodeSubscribeReq,
  encodeSyncPullReq,
  encodeTxReq,
  encodeUnsubscribeReq,
} from "./wire.ts";

export interface ZdbClientOptions {
  url: string;
  clientId?: string;
  token?: string;
  requestTimeoutMs?: number;
  onError?: (err: Error) => void;
  autoReconnect?: boolean | ReconnectOptions;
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
  resolve: (frame: { msgType: MsgType; payload: Uint8Array }) => void;
  reject: (err: Error) => void;
  timer: ReturnType<typeof setTimeout>;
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
  private lastAuthResp: AuthResp | null = null;

  private ws: WebSocket | null = null;
  private nextReqId = 1;
  private nextMutSeq = 1;
  private readonly pending = new Map<number, PendingRpc>();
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
    this.requestTimeoutMs = opts.requestTimeoutMs ?? 15_000;
    this.initialToken = opts.token;
    this.onError = opts.onError;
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
    return `${this.defaultClientId}-m${this.nextMutSeq++}-${generateUniqueToken()}`;
  }

  async connect(): Promise<void> {
    this.intentionallyClosed = false;
    this.clearReconnectTimer();
    return this.connectInternal(false);
  }

  private async connectInternal(isReconnect: boolean): Promise<void> {
    if (this.ws && this.ws.readyState === WebSocket.OPEN) {
      this.setConnectionState("connected");
      return;
    }

    this.setConnectionState(isReconnect ? "reconnecting" : "connecting");

    try {
      await new Promise<void>((resolve, reject) => {
        const ws = new WebSocket(this.url);
        ws.binaryType = "arraybuffer";

        const onOpen = () => {
          cleanup();
          this.ws = ws;
          this.attachHandlers(ws);
          resolve();
        };
        const onError = () => {
          cleanup();
          reject(new Error(`Failed to connect WebSocket to ${this.url}`));
        };
        const cleanup = () => {
          ws.removeEventListener("open", onOpen);
          ws.removeEventListener("error", onError);
        };

        ws.addEventListener("open", onOpen);
        ws.addEventListener("error", onError);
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

  private attachHandlers(ws: WebSocket): void {
    ws.addEventListener("message", (event) => {
      try {
        const bytes = toUint8Array(event.data);
        if (!bytes) return;
        this.handleIncomingFrame(bytes);
      } catch (err) {
        this.handleProtocolError(ws, err);
      }
    });

    ws.addEventListener("close", () => {
      for (const [, p] of this.pending) {
        clearTimeout(p.timer);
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
    });
  }

  private handleProtocolError(ws: WebSocket, err: unknown): void {
    const zdbErr =
      err instanceof ZdbError
        ? err
        : new ZdbError(
            ErrorCode.INVALID_ARGUMENT,
            err instanceof Error ? `Malformed wire frame: ${err.message}` : `Malformed wire frame: ${String(err)}`,
          );

    for (const [, p] of this.pending) {
      clearTimeout(p.timer);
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
      if (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING) {
        ws.close(1002, "Protocol error");
      }
    } catch {
      // ignore close failures
    }
  }

  private handleIncomingFrame(bytes: Uint8Array): void {
    const { header, payload } = decodeFrame(bytes);

    if (header.msgType === MsgType.SUBSCRIBE_DELTA) {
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

    if (header.msgType === MsgType.SUBSCRIBE_RESYNC && !this.pending.has(header.requestId)) {
      const resync = decodeSubscribeResync(payload);
      const cb = this.watchers.get(resync.subscriptionId);
      if (cb) {
        cb({
          type: "resync",
          subscriptionId: resync.subscriptionId,
          resync,
        });
      }
      return;
    }

    const entry = this.pending.get(header.requestId);
    if (!entry) return;
    this.pending.delete(header.requestId);
    clearTimeout(entry.timer);

    if (header.msgType === MsgType.ERROR_RESP) {
      entry.reject(decodeErrorResp(payload));
      return;
    }
    entry.resolve({ msgType: header.msgType, payload });
  }

  async close(): Promise<void> {
    this.intentionallyClosed = true;
    this.clearReconnectTimer();
    const ws = this.ws;
    if (!ws) {
      this.setConnectionState("disconnected");
      return;
    }
    this.ws = null;
    await new Promise<void>((resolve) => {
      if (ws.readyState === WebSocket.CLOSED) {
        resolve();
        return;
      }
      ws.addEventListener("close", () => resolve(), { once: true });
      ws.close();
    });
    this.setConnectionState("disconnected");
  }

  private sendRpc(requestId: number, frame: Uint8Array): Promise<{ msgType: MsgType; payload: Uint8Array }> {
    const ws = this.ws;
    if (!ws || ws.readyState !== WebSocket.OPEN) {
      return Promise.reject(new ZdbError(ErrorCode.INTERNAL_ERROR, "WebSocket is not connected"));
    }

    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(requestId);
        reject(new ZdbError(ErrorCode.INTERNAL_ERROR, `RPC timeout for request ${requestId}`));
      }, this.requestTimeoutMs);

      this.pending.set(requestId, { resolve, reject, timer });
      ws.send(frame);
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
    const resp = await this.sendRpc(reqId, encodeAuthReq(reqId, token));
    if (resp.msgType !== MsgType.AUTH_RESP) {
      throw new ZdbError(ErrorCode.INTERNAL_ERROR, `Unexpected msgType ${resp.msgType} for AuthReq`);
    }
    const auth = decodeAuthResp(resp.payload);
    this.lastAuthResp = auth;
    this.emitAuthChange("ready");
    return auth;
  }

  async ping(payload = new Uint8Array(0)): Promise<Uint8Array> {
    const reqId = this.nextReqId++;
    const resp = await this.sendRpc(reqId, encodeFrame(MsgType.PING, reqId, payload));
    if (resp.msgType !== MsgType.PONG) {
      throw new ZdbError(ErrorCode.INTERNAL_ERROR, `Unexpected msgType ${resp.msgType} for Ping`);
    }
    return resp.payload;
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

  async executeQuery(req: QueryRequest): Promise<QueryResponse> {
    const reqId = this.nextReqId++;
    const resp = await this.sendRpc(reqId, encodeQueryReq(reqId, req));
    if (resp.msgType !== MsgType.QUERY_RESP) {
      throw new ZdbError(ErrorCode.INTERNAL_ERROR, `Unexpected msgType ${resp.msgType} for QueryReq`);
    }
    return decodeQueryResp(resp.payload);
  }

  async executeExplain(req: QueryRequest): Promise<ExplainReport> {
    const reqId = this.nextReqId++;
    const resp = await this.sendRpc(reqId, encodeExplainReq(reqId, req));
    if (resp.msgType !== MsgType.EXPLAIN_RESP) {
      throw new ZdbError(ErrorCode.INTERNAL_ERROR, `Unexpected msgType ${resp.msgType} for ExplainReq`);
    }
    return decodeExplainResp(resp.payload);
  }

  async executeMutate(env: MutationEnvelope): Promise<MutationReceipt> {
    const reqId = this.nextReqId++;
    const resp = await this.sendRpc(reqId, encodeMutateReq(reqId, env));
    if (resp.msgType !== MsgType.MUTATE_RESP) {
      throw new ZdbError(ErrorCode.INTERNAL_ERROR, `Unexpected msgType ${resp.msgType} for MutateReq`);
    }
    return decodeMutationReceipt(resp.payload);
  }

  async executeTx(tx: TxRequest): Promise<MutationReceipt> {
    const reqId = this.nextReqId++;
    const resp = await this.sendRpc(reqId, encodeTxReq(reqId, tx));
    if (resp.msgType !== MsgType.TX_RESP) {
      throw new ZdbError(ErrorCode.INTERNAL_ERROR, `Unexpected msgType ${resp.msgType} for TxReq`);
    }
    return decodeMutationReceipt(resp.payload);
  }

  async subscribe(
    path: string,
    kind: SubscriptionKind,
    cb: WatchCallback<ZdbValue>,
    cursor?: Cursor,
    querySpec?: SubscribeQuerySpec,
  ): Promise<{ ack: SubscribeAck; unsubscribe: () => Promise<void> }> {
    const reqId = this.nextReqId++;
    const resp = await this.sendRpc(reqId, encodeSubscribeReq(reqId, path, kind, cursor, querySpec));
    if (resp.msgType === MsgType.SUBSCRIBE_RESYNC) {
      const resync = decodeSubscribeResync(resp.payload);
      throw new ZdbError(resync.code, resync.message);
    }
    if (resp.msgType !== MsgType.SUBSCRIBE_ACK) {
      throw new ZdbError(ErrorCode.INTERNAL_ERROR, `Unexpected msgType ${resp.msgType} for SubscribeReq`);
    }
    const ack = decodeSubscribeAck(resp.payload);
    this.watchers.set(ack.subscriptionId, cb);

    const unsubscribe = async (): Promise<void> => {
      this.watchers.delete(ack.subscriptionId);
      if (!this.ws || this.ws.readyState !== WebSocket.OPEN) return;
      const uReqId = this.nextReqId++;
      await this.sendRpc(uReqId, encodeUnsubscribeReq(uReqId, ack.subscriptionId));
    };

    return { ack, unsubscribe };
  }

  async pullChanges(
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
    const resp = await this.sendRpc(reqId, encodeSyncPullReq(reqId, partitionId, after, epoch, afterOrdinal));
    if (resp.msgType !== MsgType.SYNC_PULL_RESP) {
      throw new ZdbError(ErrorCode.INTERNAL_ERROR, `Unexpected msgType ${resp.msgType} for SyncPullReq`);
    }
    return decodeSyncPullResp(resp.payload);
  }

  async registerIndex(def: IndexDef): Promise<IndexDef[]> {
    const reqId = this.nextReqId++;
    const resp = await this.sendRpc(reqId, encodeAdminIndexReq(reqId, 0, def));
    if (resp.msgType !== MsgType.ADMIN_INDEX_RESP) {
      throw new ZdbError(ErrorCode.INTERNAL_ERROR, `Unexpected msgType ${resp.msgType} for AdminIndexReq`);
    }
    return decodeAdminIndexResp(resp.payload);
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

  async listIndexes(): Promise<IndexDef[]> {
    const reqId = this.nextReqId++;
    const resp = await this.sendRpc(reqId, encodeAdminIndexReq(reqId, 3, { id: 0 }));
    if (resp.msgType !== MsgType.ADMIN_INDEX_RESP) {
      throw new ZdbError(ErrorCode.INTERNAL_ERROR, `Unexpected msgType ${resp.msgType} for AdminIndexReq`);
    }
    return decodeAdminIndexResp(resp.payload);
  }
}

function toUint8Array(data: unknown): Uint8Array | null {
  if (data instanceof ArrayBuffer) return new Uint8Array(data);
  if (ArrayBuffer.isView(data)) return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  return null;
}

export * from "./types.ts";
export * from "./wire.ts";
export * from "./builder.ts";
