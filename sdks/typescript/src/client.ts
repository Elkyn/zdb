import { ZdbBuilder, type AuthChangeListener, type AuthChangePhase, type WatchCallback, type ZdbTransport } from "./builder.ts";
import {
  ErrorCode,
  ZdbError,
  type AuthResp,
  type Cursor,
  type ExplainReport,
  type IndexDef,
  type MutationEnvelope,
  type MutationReceipt,
  type QueryRequest,
  type QueryResponse,
  type SubscribeAck,
  type SubscriptionKind,
  type SyncPullResp,
  type TxRequest,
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
  private lastAuthResp: AuthResp | null = null;

  private ws: WebSocket | null = null;
  private nextReqId = 1;
  private nextMutSeq = 1;
  private readonly pending = new Map<number, PendingRpc>();
  private readonly watchers = new Map<bigint, WatchCallback>();
  private authGeneration = 0;
  private readonly authListeners = new Set<AuthChangeListener>();

  constructor(opts: ZdbClientOptions) {
    this.url = opts.url;
    this.defaultClientId = opts.clientId ?? `ts-${generateUniqueToken().slice(0, 12)}`;
    this.requestTimeoutMs = opts.requestTimeoutMs ?? 15_000;
    this.initialToken = opts.token;
    this.onError = opts.onError;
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
    if (this.ws && this.ws.readyState === WebSocket.OPEN) return;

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
      if (this.ws === ws) {
        this.ws = null;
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
    const ws = this.ws;
    if (!ws) return;
    this.ws = null;
    await new Promise<void>((resolve) => {
      if (ws.readyState === WebSocket.CLOSED) {
        resolve();
        return;
      }
      ws.addEventListener("close", () => resolve(), { once: true });
      ws.close();
    });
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

  at(path: string): ZdbBuilder {
    return new ZdbBuilder(this, path);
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
    cb: WatchCallback,
    cursor?: Cursor,
  ): Promise<{ ack: SubscribeAck; unsubscribe: () => Promise<void> }> {
    const reqId = this.nextReqId++;
    const resp = await this.sendRpc(reqId, encodeSubscribeReq(reqId, path, kind, cursor));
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
  ): Promise<SyncPullResp> {
    const reqId = this.nextReqId++;
    const after = typeof afterRevision === "bigint" ? afterRevision : BigInt(afterRevision);
    const epoch =
      expectedEpoch === undefined
        ? undefined
        : typeof expectedEpoch === "bigint"
          ? expectedEpoch
          : BigInt(expectedEpoch);
    const resp = await this.sendRpc(reqId, encodeSyncPullReq(reqId, partitionId, after, epoch));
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
