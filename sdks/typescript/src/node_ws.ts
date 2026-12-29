import type * as Crypto from "node:crypto";
import type * as Net from "node:net";
import type * as Tls from "node:tls";
import { HEADER_SIZE, MAX_FRAME_BYTES } from "./wire.ts";

export const WS_CONNECTING = 0;
export const WS_OPEN = 1;
export const WS_CLOSING = 2;
export const WS_CLOSED = 3;

export interface WebSocketCloseEvent {
  code: number;
  reason: string;
  wasClean: boolean;
}

export interface WebSocketMessageEvent {
  data: unknown;
}

export interface WebSocketEventMap {
  open: unknown;
  message: WebSocketMessageEvent;
  error: unknown;
  close: WebSocketCloseEvent;
}

export type WebSocketEventListener = (event: unknown) => void;

export interface WebSocketLike {
  readonly readyState: number;
  binaryType?: string;
  onopen?: ((event: unknown) => void) | null;
  onmessage?: ((event: WebSocketMessageEvent) => void) | null;
  onerror?: ((event: unknown) => void) | null;
  onclose?: ((event: WebSocketCloseEvent) => void) | null;
  send(data: Uint8Array | string): void;
  close(code?: number, reason?: string): void;
  addEventListener?(type: string, listener: WebSocketEventListener, options?: { once?: boolean }): void;
  removeEventListener?(type: string, listener: WebSocketEventListener): void;
}

export interface NodeWebSocketOptions {
  maxFrameBytes?: number;
  rejectUnauthorized?: boolean;
  headers?: Record<string, string>;
  handshakeTimeoutMs?: number;
}

const WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_HANDSHAKE_BYTES = 16 * 1024;
const MASK_POOL_SIZE = 4096;
const DEFAULT_MAX_FRAME_BYTES = HEADER_SIZE + MAX_FRAME_BYTES;
const DEFAULT_HANDSHAKE_TIMEOUT_MS = 10_000;
const STASH_COPY_THRESHOLD = 4096;
const utf8FatalDecoder = new TextDecoder("utf-8", { fatal: true });

function decodeUtf8Strict(bytes: Uint8Array): string {
  return utf8FatalDecoder.decode(bytes);
}

function isValidWireCloseCode(code: number): boolean {
  if (code < 1000 || code >= 5000) return false;
  if (code === 1004 || code === 1005 || code === 1006 || code === 1015) return false;
  if (code >= 1016 && code < 3000) return false;
  return true;
}

function truncateUtf8Bytes(buf: Buffer, maxBytes: number): number {
  if (buf.length <= maxBytes) return buf.length;
  let end = maxBytes;
  // Walk back past any trailing UTF-8 continuation bytes (10xxxxxx)
  while (end > 0 && (buf[end] & 0xc0) === 0x80) {
    end--;
  }
  return end;
}

interface NodeMods {
  net: typeof Net;
  tls: typeof Tls;
  crypto: typeof Crypto;
}

let nodeModsPromise: Promise<NodeMods> | null = null;
let cachedMods: NodeMods | null = null;

function loadNodeMods(): Promise<NodeMods> {
  if (cachedMods !== null) {
    return Promise.resolve(cachedMods);
  }
  if (nodeModsPromise === null) {
    const netSpec = "node:net";
    const tlsSpec = "node:tls";
    const cryptoSpec = "node:crypto";
    nodeModsPromise = Promise.all([
      import(/* @vite-ignore */ netSpec) as Promise<typeof Net>,
      import(/* @vite-ignore */ tlsSpec) as Promise<typeof Tls>,
      import(/* @vite-ignore */ cryptoSpec) as Promise<typeof Crypto>,
    ]).then(([net, tls, crypto]) => {
      cachedMods = { net, tls, crypto };
      return cachedMods;
    });
  }
  return nodeModsPromise;
}

let maskPool: Buffer | null = null;
let maskPoolOffset = MASK_POOL_SIZE;

function fillMaskKey(cryptoMod: typeof Crypto, out: Buffer, outOff: number): number {
  if (maskPool === null) {
    maskPool = Buffer.allocUnsafe(MASK_POOL_SIZE);
    maskPoolOffset = MASK_POOL_SIZE;
  }
  if (maskPoolOffset + 4 > MASK_POOL_SIZE) {
    cryptoMod.randomFillSync(maskPool);
    maskPoolOffset = 0;
  }
  const off = maskPoolOffset;
  maskPoolOffset = off + 4;
  out[outOff] = maskPool[off];
  out[outOff + 1] = maskPool[off + 1];
  out[outOff + 2] = maskPool[off + 2];
  out[outOff + 3] = maskPool[off + 3];
  return off;
}

interface ListenerEntry {
  fn: WebSocketEventListener;
  once: boolean;
}

export class NodeWebSocket implements WebSocketLike {
  static readonly CONNECTING = WS_CONNECTING;
  static readonly OPEN = WS_OPEN;
  static readonly CLOSING = WS_CLOSING;
  static readonly CLOSED = WS_CLOSED;

  readonly url: string;
  binaryType = "arraybuffer";
  private _readyState: number = WS_CONNECTING;

  onopen: ((event: unknown) => void) | null = null;
  onmessage: ((event: WebSocketMessageEvent) => void) | null = null;
  onerror: ((event: unknown) => void) | null = null;
  onclose: ((event: WebSocketCloseEvent) => void) | null = null;

  private readonly listeners = new Map<string, ListenerEntry[]>();
  private readonly maxFrameBytes: number;
  private readonly rejectUnauthorized?: boolean;
  private readonly extraHeaders?: Record<string, string>;
  private readonly handshakeTimeoutMs: number;

  private readonly isTls: boolean;
  private readonly host: string;
  private readonly port: number;
  private readonly reqPath: string;
  private readonly hostHeader: string;

  private mods: NodeMods | null = null;
  private socket: Net.Socket | Tls.TLSSocket | null = null;
  private handshakeDone = false;
  private expectedAccept = "";
  private handshakeChunks: Buffer[] = [];
  private handshakeBytes = 0;
  private handshakeTimer: ReturnType<typeof setTimeout> | null = null;

  // Incoming frame reassembly state (zero-copy fast path when pendingChunks is empty)
  private pendingChunks: Buffer[] = [];
  private pendingBytes = 0;
  private neededFrameBytes = 0;

  // Fragmented RFC 6455 message reassembly state
  private fragOpcode = 0;
  private fragChunks: Buffer[] | null = null;
  private fragBytes = 0;

  private closeEmitted = false;
  private closeCode = 1006;
  private closeReason = "";
  private closeWasClean = false;
  private closeTimer: ReturnType<typeof setTimeout> | null = null;

  constructor(url: string, opts: NodeWebSocketOptions = {}) {
    const parsed = new URL(url);
    if (parsed.protocol !== "ws:" && parsed.protocol !== "wss:") {
      throw new Error(`Unsupported WebSocket URL protocol: ${parsed.protocol}`);
    }
    this.url = url;
    this.isTls = parsed.protocol === "wss:";
    let hostname = parsed.hostname;
    if (hostname.startsWith("[") && hostname.endsWith("]")) {
      hostname = hostname.slice(1, -1);
    }
    this.host = hostname;
    this.port = parsed.port ? Number(parsed.port) : this.isTls ? 443 : 80;
    this.reqPath = (parsed.pathname || "/") + parsed.search;
    this.hostHeader = parsed.host;
    this.maxFrameBytes = opts.maxFrameBytes ?? DEFAULT_MAX_FRAME_BYTES;
    this.rejectUnauthorized = opts.rejectUnauthorized;
    this.handshakeTimeoutMs = opts.handshakeTimeoutMs ?? DEFAULT_HANDSHAKE_TIMEOUT_MS;
    if (opts.headers) {
      const validated: Record<string, string> = {};
      for (const [k, v] of Object.entries(opts.headers)) {
        if (k.length === 0 || /[\r\n:]/.test(k) || /[\r\n]/.test(v)) {
          throw new Error(`Invalid WebSocket header (CRLF or malformed name/value): ${JSON.stringify(k)}`);
        }
        validated[k] = v;
      }
      this.extraHeaders = validated;
    }

    void this.initiateConnection();
  }

  get readyState(): number {
    return this._readyState;
  }

  addEventListener(type: string, listener: WebSocketEventListener, options?: { once?: boolean }): void {
    let list = this.listeners.get(type);
    if (!list) {
      list = [];
      this.listeners.set(type, list);
    }
    list.push({ fn: listener, once: options?.once === true });
  }

  removeEventListener(type: string, listener: WebSocketEventListener): void {
    const list = this.listeners.get(type);
    if (!list) return;
    for (let i = list.length - 1; i >= 0; i--) {
      if (list[i].fn === listener) {
        list.splice(i, 1);
      }
    }
  }

  private dispatch<K extends keyof WebSocketEventMap>(type: K, event: WebSocketEventMap[K]): void {
    if (type === "open") {
      this.onopen?.(event);
    } else if (type === "message") {
      this.onmessage?.(event as WebSocketMessageEvent);
    } else if (type === "error") {
      this.onerror?.(event);
    } else if (type === "close") {
      this.onclose?.(event as WebSocketCloseEvent);
    }

    const list = this.listeners.get(type);
    if (!list || list.length === 0) return;
    const copy = list.slice();
    for (let i = 0; i < copy.length; i++) {
      const entry = copy[i];
      if (entry.once) {
        const idx = list.indexOf(entry);
        if (idx !== -1) list.splice(idx, 1);
      }
      entry.fn(event);
    }
  }

  private async initiateConnection(): Promise<void> {
    if (this.handshakeTimeoutMs > 0 && Number.isFinite(this.handshakeTimeoutMs)) {
      this.clearHandshakeTimer();
      this.handshakeTimer = setTimeout(() => {
        this.handshakeTimer = null;
        if (!this.handshakeDone && this._readyState === WS_CONNECTING) {
          this.failWithError(new Error("WebSocket handshake timed out"));
        }
      }, this.handshakeTimeoutMs);
      (this.handshakeTimer as { unref?: () => void }).unref?.();
    }

    let mods: NodeMods;
    try {
      mods = await loadNodeMods();
    } catch (err) {
      this.failWithError(err instanceof Error ? err : new Error(String(err)));
      return;
    }
    if (this._readyState !== WS_CONNECTING) {
      this.clearHandshakeTimer();
      this.emitCloseOnce();
      return;
    }
    this.mods = mods;

    const wsKey = mods.crypto.randomBytes(16).toString("base64");
    this.expectedAccept = mods.crypto
      .createHash("sha1")
      .update(wsKey + WS_GUID)
      .digest("base64");

    const socket = this.isTls
      ? mods.tls.connect({
          host: this.host,
          port: this.port,
          servername: mods.net.isIP(this.host) ? undefined : this.host,
          ...(this.rejectUnauthorized !== undefined ? { rejectUnauthorized: this.rejectUnauthorized } : {}),
        })
      : mods.net.connect({
          host: this.host,
          port: this.port,
        });

    this.socket = socket;
    socket.setNoDelay(true);

    const onConnect = () => {
      if (this._readyState !== WS_CONNECTING) {
        socket.destroy();
        return;
      }
      let req =
        `GET ${this.reqPath} HTTP/1.1\r\n` +
        `Host: ${this.hostHeader}\r\n` +
        `Upgrade: websocket\r\n` +
        `Connection: Upgrade\r\n` +
        `Sec-WebSocket-Key: ${wsKey}\r\n` +
        `Sec-WebSocket-Version: 13\r\n`;
      if (this.extraHeaders) {
        for (const [k, v] of Object.entries(this.extraHeaders)) {
          req += `${k}: ${v}\r\n`;
        }
      }
      req += "\r\n";
      socket.write(req);
    };

    socket.once(this.isTls ? "secureConnect" : "connect", onConnect);

    socket.on("data", (chunk: Buffer) => {
      if (!this.handshakeDone) {
        this.onHandshakeData(chunk);
      } else {
        this.onFrameData(chunk);
      }
    });

    socket.on("error", (err: Error) => {
      if (this._readyState !== WS_CLOSED) {
        this.dispatch("error", err);
      }
    });

    socket.on("close", () => {
      this.clearHandshakeTimer();
      this.clearCloseTimer();
      this.socket = null;
      this.emitCloseOnce();
    });
  }

  private onHandshakeData(chunk: Buffer): void {
    if (this._readyState !== WS_CONNECTING) return;
    this.handshakeBytes += chunk.length;
    this.handshakeChunks.push(chunk);
    const combined =
      this.handshakeChunks.length === 1
        ? this.handshakeChunks[0]
        : Buffer.concat(this.handshakeChunks, this.handshakeBytes);

    const searchLimit = Math.min(combined.length, MAX_HANDSHAKE_BYTES + 4);
    const headerEnd =
      searchLimit < combined.length
        ? combined.subarray(0, searchLimit).indexOf("\r\n\r\n")
        : combined.indexOf("\r\n\r\n");
    if ((headerEnd === -1 && this.handshakeBytes > MAX_HANDSHAKE_BYTES) || headerEnd > MAX_HANDSHAKE_BYTES) {
      this.failWithError(new Error("WebSocket handshake response headers exceed 16 KiB limit"));
      return;
    }
    if (headerEnd === -1) return;

    const headerText = combined.toString("latin1", 0, headerEnd);
    const lines = headerText.split("\r\n");
    const statusLine = lines[0] ?? "";
    if (!/^HTTP\/1\.1\s+101\b/i.test(statusLine)) {
      this.failWithError(new Error(`WebSocket upgrade failed: ${statusLine || "empty status"}`));
      return;
    }

    let upgrade = "";
    let connection = "";
    let accept = "";
    for (let i = 1; i < lines.length; i++) {
      const line = lines[i];
      const colon = line.indexOf(":");
      if (colon <= 0) continue;
      const name = line.slice(0, colon).trim().toLowerCase();
      const val = line.slice(colon + 1).trim();
      if (name === "upgrade") upgrade = val.toLowerCase();
      else if (name === "connection") connection = connection ? `${connection}, ${val}` : val;
      else if (name === "sec-websocket-accept") accept = val;
    }

    const connTokens = connection
      .split(",")
      .map((tok) => tok.trim().toLowerCase())
      .filter((tok) => tok.length > 0);
    if (upgrade !== "websocket" || !connTokens.includes("upgrade") || accept !== this.expectedAccept) {
      this.failWithError(new Error("WebSocket upgrade response failed RFC 6455 Sec-WebSocket-Accept verification"));
      return;
    }

    this.handshakeDone = true;
    this.clearHandshakeTimer();
    this.handshakeChunks = [];
    this.handshakeBytes = 0;
    this._readyState = WS_OPEN;

    this.dispatch("open", {});

    // Process any WebSocket frame bytes that arrived coalesced with the HTTP 101 response
    const leftoverOffset = headerEnd + 4;
    if (leftoverOffset < combined.length && this._readyState === WS_OPEN) {
      this.onFrameData(combined.subarray(leftoverOffset));
    }
  }

  private onFrameData(chunk: Buffer): void {
    if (this._readyState !== WS_OPEN && this._readyState !== WS_CLOSING) return;

    let buf: Buffer;
    if (this.pendingChunks.length === 0) {
      buf = chunk;
    } else {
      this.pendingChunks.push(chunk);
      this.pendingBytes += chunk.length;
      if (this.neededFrameBytes > 0 && this.pendingBytes < this.neededFrameBytes) {
        return;
      }
      buf = Buffer.concat(this.pendingChunks, this.pendingBytes);
      this.pendingChunks = [];
      this.pendingBytes = 0;
      this.neededFrameBytes = 0;
    }

    let offset = 0;
    const totalLen = buf.length;

    while (offset < totalLen) {
      if (this._readyState !== WS_OPEN && this._readyState !== WS_CLOSING) return;

      const avail = totalLen - offset;
      if (avail < 2) {
        this.stashRemainder(buf, offset, 2);
        return;
      }

      const b0 = buf[offset];
      const b1 = buf[offset + 1];
      const fin = (b0 & 0x80) !== 0;
      const rsv = b0 & 0x70;
      const opcode = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      const len7 = b1 & 0x7f;

      if (rsv !== 0) {
        this.protocolFail(1002, "Non-zero RSV bits in WebSocket frame");
        return;
      }
      if (masked) {
        this.protocolFail(1002, "Server sent masked WebSocket frame");
        return;
      }

      let hdrLen = 2;
      let payloadLen = len7;
      if (len7 === 126) {
        if (avail < 4) {
          this.stashRemainder(buf, offset, 4);
          return;
        }
        hdrLen = 4;
        payloadLen = (buf[offset + 2] << 8) | buf[offset + 3];
        if (payloadLen < 126) {
          this.protocolFail(1002, `Non-minimal 16-bit WebSocket payload length: ${payloadLen}`);
          return;
        }
      } else if (len7 === 127) {
        if (avail < 10) {
          this.stashRemainder(buf, offset, 10);
          return;
        }
        hdrLen = 10;
        const hi =
          ((buf[offset + 2] << 24) |
            (buf[offset + 3] << 16) |
            (buf[offset + 4] << 8) |
            buf[offset + 5]) >>>
          0;
        if ((hi & 0x80000000) !== 0) {
          this.protocolFail(1002, "Invalid 64-bit WebSocket frame length MSB");
          return;
        }
        const lo =
          ((buf[offset + 6] << 24) |
            (buf[offset + 7] << 16) |
            (buf[offset + 8] << 8) |
            buf[offset + 9]) >>>
          0;
        payloadLen = hi * 0x100000000 + lo;
        if (payloadLen < 65536) {
          this.protocolFail(1002, `Non-minimal 64-bit WebSocket payload length: ${payloadLen}`);
          return;
        }
      }

      if (payloadLen > this.maxFrameBytes) {
        this.protocolFail(1009, `WebSocket frame payload exceeds maxFrameBytes (${payloadLen} > ${this.maxFrameBytes})`);
        return;
      }

      const frameTotal = hdrLen + payloadLen;
      if (avail < frameTotal) {
        this.stashRemainder(buf, offset, frameTotal);
        return;
      }

      const payloadStart = offset + hdrLen;
      const payloadEnd = payloadStart + payloadLen;
      offset = payloadEnd;

      // Control frames (0x8..0xF)
      if (opcode >= 0x8) {
        if (!fin || payloadLen > 125) {
          this.protocolFail(1002, "Invalid fragmented or oversized control frame");
          return;
        }
        if (opcode === 0x9) {
          // Ping -> auto-Pong with identical payload
          if (this._readyState === WS_OPEN) {
            this.sendControlFrame(0x0a, buf.subarray(payloadStart, payloadEnd));
          }
          continue;
        }
        if (opcode === 0x0a) {
          // Pong -> ignore
          continue;
        }
        if (opcode === 0x08) {
          // Close
          let hasWireCode = false;
          let code = 1005;
          let reason = "";
          if (payloadLen === 1) {
            this.protocolFail(1002, "Invalid 1-byte Close frame");
            return;
          }
          if (payloadLen >= 2) {
            hasWireCode = true;
            code = (buf[payloadStart] << 8) | buf[payloadStart + 1];
            if (!isValidWireCloseCode(code)) {
              this.protocolFail(1002, `Invalid WebSocket Close status code: ${code}`);
              return;
            }
            if (payloadLen > 2) {
              try {
                reason = decodeUtf8Strict(buf.subarray(payloadStart + 2, payloadEnd));
              } catch {
                this.protocolFail(1007, "Invalid UTF-8 in WebSocket Close reason");
                return;
              }
            }
          }
          this.closeCode = code;
          this.closeReason = reason;
          this.closeWasClean = true;
          if (this._readyState === WS_OPEN) {
            this._readyState = WS_CLOSING;
            if (hasWireCode) {
              this.sendCloseFrame(code, reason);
            } else {
              // RFC 6455 §7.4.1: NEVER send status code 1005 on the wire; echo an empty Close frame
              this.sendCloseFrame(undefined, "");
            }
            this.socket?.end();
            this.armCloseTimer();
          } else {
            this.socket?.end();
            this.armCloseTimer();
          }
          return;
        }
        this.protocolFail(1002, `Unknown WebSocket control opcode: ${opcode}`);
        return;
      }

      // Data frames (0x0 continuation, 0x1 text, 0x2 binary)
      if (opcode === 0x02 || opcode === 0x01) {
        if (this.fragChunks !== null) {
          this.protocolFail(1002, "Received new data frame while fragmented message in progress");
          return;
        }
        const payload = buf.subarray(payloadStart, payloadEnd);
        if (fin) {
          // Zero-copy fast path for unfragmented binary/text frames!
          if (opcode === 0x02) {
            this.dispatch("message", { data: payload });
          } else {
            let text: string;
            try {
              text = decodeUtf8Strict(payload);
            } catch {
              this.protocolFail(1007, "Invalid UTF-8 in WebSocket text frame");
              return;
            }
            this.dispatch("message", { data: text });
          }
        } else {
          this.fragOpcode = opcode;
          this.fragChunks = [Buffer.from(payload)];
          this.fragBytes = payloadLen;
        }
        continue;
      }

      if (opcode === 0x00) {
        if (this.fragChunks === null) {
          this.protocolFail(1002, "Unexpected WebSocket continuation frame");
          return;
        }
        if (this.fragBytes + payloadLen > this.maxFrameBytes) {
          this.protocolFail(1009, `Fragmented WebSocket message exceeds maxFrameBytes (${this.maxFrameBytes})`);
          return;
        }
        if (payloadLen > 0) {
          this.fragChunks.push(Buffer.from(buf.subarray(payloadStart, payloadEnd)));
          this.fragBytes += payloadLen;
        }
        if (fin) {
          const full = Buffer.concat(this.fragChunks, this.fragBytes);
          const op = this.fragOpcode;
          this.fragChunks = null;
          this.fragBytes = 0;
          this.fragOpcode = 0;
          if (op === 0x02) {
            this.dispatch("message", { data: full });
          } else {
            let text: string;
            try {
              text = decodeUtf8Strict(full);
            } catch {
              this.protocolFail(1007, "Invalid UTF-8 in fragmented WebSocket text frame");
              return;
            }
            this.dispatch("message", { data: text });
          }
        }
        continue;
      }

      this.protocolFail(1002, `Unsupported WebSocket opcode: ${opcode}`);
      return;
    }
  }

  private stashRemainder(buf: Buffer, offset: number, needed: number): void {
    const remLen = buf.length - offset;
    const slice = buf.subarray(offset);
    this.pendingChunks = [remLen <= STASH_COPY_THRESHOLD ? Buffer.from(slice) : slice];
    this.pendingBytes = remLen;
    this.neededFrameBytes = needed;
  }

  send(data: Uint8Array | string): void {
    if (this._readyState !== WS_OPEN || !this.socket || !this.mods) {
      throw new Error("NodeWebSocket is not open");
    }
    if (typeof data === "string") {
      const payload = Buffer.from(data, "utf8");
      this.writeMaskedFrame(0x01, payload);
      return;
    }
    this.writeMaskedFrame(0x02, data);
  }

  private sendControlFrame(opcode: number, payload: Uint8Array): void {
    if (!this.socket || !this.mods) return;
    this.writeMaskedFrame(opcode, payload);
  }

  private sendCloseFrame(code?: number, reason?: string): void {
    if (!this.socket || !this.mods) return;
    if (code === undefined) {
      this.writeMaskedFrame(0x08, Buffer.alloc(0));
      return;
    }
    const reasonBuf = reason ? Buffer.from(reason, "utf8") : Buffer.alloc(0);
    const maxReason = truncateUtf8Bytes(reasonBuf, 123);
    const payload = Buffer.allocUnsafe(2 + maxReason);
    payload[0] = (code >>> 8) & 0xff;
    payload[1] = code & 0xff;
    if (maxReason > 0) {
      reasonBuf.copy(payload, 2, 0, maxReason);
    }
    this.writeMaskedFrame(0x08, payload);
  }

  private writeMaskedFrame(opcode: number, payload: Uint8Array): void {
    const socket = this.socket;
    const mods = this.mods;
    if (!socket || !mods) return;

    const payloadLen = payload.length;
    let hdrLen: number;
    if (payloadLen < 126) {
      hdrLen = 2;
    } else if (payloadLen < 65536) {
      hdrLen = 4;
    } else {
      hdrLen = 10;
    }

    const out = Buffer.allocUnsafe(hdrLen + 4 + payloadLen);
    out[0] = 0x80 | (opcode & 0x0f);
    if (payloadLen < 126) {
      out[1] = 0x80 | payloadLen;
    } else if (payloadLen < 65536) {
      out[1] = 0x80 | 126;
      out[2] = (payloadLen >>> 8) & 0xff;
      out[3] = payloadLen & 0xff;
    } else {
      out[1] = 0x80 | 127;
      const hi = Math.floor(payloadLen / 0x100000000);
      const lo = payloadLen >>> 0;
      out[2] = (hi >>> 24) & 0xff;
      out[3] = (hi >>> 16) & 0xff;
      out[4] = (hi >>> 8) & 0xff;
      out[5] = hi & 0xff;
      out[6] = (lo >>> 24) & 0xff;
      out[7] = (lo >>> 16) & 0xff;
      out[8] = (lo >>> 8) & 0xff;
      out[9] = lo & 0xff;
    }

    const maskOff = fillMaskKey(mods.crypto, out, hdrLen);
    const pool = maskPool!;
    const m0 = pool[maskOff];
    const m1 = pool[maskOff + 1];
    const m2 = pool[maskOff + 2];
    const m3 = pool[maskOff + 3];

    let dst = hdrLen + 4;
    let i = 0;
    const len4 = payloadLen - 3;
    for (; i < len4; i += 4) {
      out[dst] = payload[i] ^ m0;
      out[dst + 1] = payload[i + 1] ^ m1;
      out[dst + 2] = payload[i + 2] ^ m2;
      out[dst + 3] = payload[i + 3] ^ m3;
      dst += 4;
    }
    if (i < payloadLen) out[dst++] = payload[i++] ^ m0;
    if (i < payloadLen) out[dst++] = payload[i++] ^ m1;
    if (i < payloadLen) out[dst++] = payload[i++] ^ m2;

    socket.write(out);
  }

  close(code?: number, reason?: string): void {
    if (this._readyState === WS_CLOSED || this._readyState === WS_CLOSING) return;
    const wasOpen = this._readyState === WS_OPEN;
    this.clearHandshakeTimer();
    this._readyState = WS_CLOSING;
    this.closeCode = code ?? 1000;
    this.closeReason = reason ?? "";
    // Derive closeWasClean strictly from completed peer Close handshake, never optimistically
    this.closeWasClean = false;

    if (!this.socket) {
      queueMicrotask(() => this.emitCloseOnce());
      return;
    }

    if (wasOpen) {
      try {
        this.sendCloseFrame(code, reason);
      } catch {
        // ignore write errors during close
      }
      try {
        this.socket.end();
      } catch {
        // ignore end errors
      }
      this.armCloseTimer();
    } else {
      this.socket.destroy();
    }
  }

  private armCloseTimer(): void {
    this.clearCloseTimer();
    this.closeTimer = setTimeout(() => {
      this.closeTimer = null;
      this.socket?.destroy();
    }, 200);
    (this.closeTimer as { unref?: () => void }).unref?.();
  }

  private protocolFail(code: number, message: string): void {
    const err = new Error(message);
    this.clearHandshakeTimer();
    this.closeCode = code;
    this.closeReason = message;
    this.closeWasClean = false;
    const wasOpen = this._readyState === WS_OPEN;
    this._readyState = WS_CLOSING;
    if (wasOpen) {
      try {
        this.sendCloseFrame(code, message);
      } catch {
        // ignore
      }
    }
    this.dispatch("error", err);
    this.socket?.destroy();
  }

  private failWithError(err: Error): void {
    if (this._readyState === WS_CLOSED) return;
    this.clearHandshakeTimer();
    this.closeWasClean = false;
    this._readyState = WS_CLOSING;
    this.dispatch("error", err);
    if (this.socket) {
      this.socket.destroy();
    } else {
      this.emitCloseOnce();
    }
  }

  private clearHandshakeTimer(): void {
    if (this.handshakeTimer !== null) {
      clearTimeout(this.handshakeTimer);
      this.handshakeTimer = null;
    }
  }

  private clearCloseTimer(): void {
    if (this.closeTimer !== null) {
      clearTimeout(this.closeTimer);
      this.closeTimer = null;
    }
  }

  private emitCloseOnce(): void {
    if (this.closeEmitted) return;
    this.closeEmitted = true;
    this.clearHandshakeTimer();
    this.clearCloseTimer();
    this._readyState = WS_CLOSED;
    this.handshakeChunks = [];
    this.handshakeBytes = 0;
    this.pendingChunks = [];
    this.pendingBytes = 0;
    this.neededFrameBytes = 0;
    this.fragChunks = null;
    this.fragBytes = 0;
    this.dispatch("close", {
      code: this.closeCode,
      reason: this.closeReason,
      wasClean: this.closeWasClean,
    });
  }
}
