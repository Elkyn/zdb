import {
  ABSENT,
  AggOp,
  ChangeOp,
  ErrorCode,
  FilterOp,
  FulltextMatchMode,
  GeoCurve,
  GeoQueryKind,
  IndexKind,
  IndexState,
  MutationOp,
  SortDirection,
  ValueTag,
  VectorMetric,
  ZdbError,
  defineOwnField,
  isZdbFloat64,
  isZdbInt64,
  isZdbRef,
  isZdbTimestamp,
  zdbRef,
  zdbTimestamp,
  type AggOpInput,
  type AggregateGroup,
  type AuthResp,
  type ChangeEvent,
  type Cursor,
  type ExplainReport,
  type FulltextMatchModeInput,
  type GeoCurveInput,
  type IndexDef,
  type MutationEnvelope,
  type MutationReceipt,
  type PageCursor,
  type PartitionRevision,
  type QueryRequest,
  type QueryResponse,
  type RecordEnvelope,
  type RefResult,
  type RefStatus,
  type SubscribeAck,
  type SubscribeDelta,
  type SubscribeQuerySpec,
  type SubscribeResync,
  type SubscribeResyncReason,
  type SubscriptionKind,
  type SyncPullResp,
  type TxRequest,
  type VectorMetricInput,
  type ZdbValue,
} from "./types.ts";

export const MAGIC_BYTES = 0x5a44;
export const PROTOCOL_VERSION = 1;
export const HEADER_SIZE = 16;

export const MAX_FRAME_BYTES = 8 * 1024 * 1024;
export const MAX_DEPTH = 64;
export const MAX_DECODE_NODES = 100_000;
export const MAX_DECODED_BYTES = 32 * 1024 * 1024;

export const MsgType = {
  AUTH_REQ: 1,
  AUTH_RESP: 2,
  QUERY_REQ: 3,
  QUERY_RESP: 4,
  MUTATE_REQ: 5,
  MUTATE_RESP: 6,
  TX_REQ: 7,
  TX_RESP: 8,
  SUBSCRIBE_REQ: 9,
  SUBSCRIBE_ACK: 10,
  SUBSCRIBE_DELTA: 11,
  SUBSCRIBE_RESYNC: 12,
  UNSUBSCRIBE_REQ: 13,
  SYNC_PULL_REQ: 14,
  SYNC_PULL_RESP: 15,
  EXPLAIN_REQ: 16,
  EXPLAIN_RESP: 17,
  ADMIN_INDEX_REQ: 18,
  ADMIN_INDEX_RESP: 19,
  ADMIN_BACKUP_REQ: 20,
  ADMIN_BACKUP_RESP: 21,
  PING: 22,
  PONG: 23,
  ERROR_RESP: 255,
} as const;
export type MsgType = (typeof MsgType)[keyof typeof MsgType];

export interface FrameHeader {
  magic: number;
  version: number;
  msgType: MsgType;
  flags: number;
  reserved: number;
  requestId: number;
  payloadLen: number;
}

export interface DecodedFrame {
  header: FrameHeader;
  payload: Uint8Array;
}

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const hasNodeBuffer = typeof Buffer !== "undefined" && typeof Buffer.isBuffer === "function";
const EMPTY_BYTES = new Uint8Array(0);
const REUSABLE_WRITER_MAX_RETAIN = 64 * 1024;
const REUSABLE_WRITER_RESET_CAP = 4096;

function decodeUtf8Fast(buf: Uint8Array, start: number, len: number): string {
  if (len === 0) return "";
  if (len <= 48) {
    const end = start + len;
    let acc = 0;
    for (let i = start; i < end; i++) {
      acc |= buf[i];
    }
    if ((acc & 0x80) === 0) {
      if (hasNodeBuffer && Buffer.isBuffer(buf)) {
        return buf.toString("latin1", start, end);
      }
      let out = "";
      let i = start;
      while (i + 4 <= end) {
        out += String.fromCharCode(buf[i], buf[i + 1], buf[i + 2], buf[i + 3]);
        i += 4;
      }
      while (i < end) {
        out += String.fromCharCode(buf[i++]);
      }
      return out;
    }
  }
  return textDecoder.decode(buf.subarray(start, start + len));
}

function isAsciiString(s: string): boolean {
  for (let i = 0; i < s.length; i++) {
    if (s.charCodeAt(i) >= 0x80) return false;
  }
  return true;
}

// --- Response-Local String Interning Cache (bounded 64 entries, zero alloc on hit) ---

const INTERN_SLOTS = 128; // power-of-2 table, max 64 entries (<= 50% load factor)
const INTERN_MASK = INTERN_SLOTS - 1;
const INTERN_MAX_ENTRIES = 64;
const INTERN_MAX_STR_LEN = 64;

class ResponseStringInterner {
  private readonly offsets = new Int32Array(INTERN_SLOTS); // offset + 1; 0 = empty
  private readonly lens = new Int32Array(INTERN_SLOTS);
  private readonly hashes = new Uint32Array(INTERN_SLOTS);
  private readonly strings: Array<string | undefined> = new Array(INTERN_SLOTS);
  private readonly usedSlots = new Uint8Array(INTERN_MAX_ENTRIES);
  private count = 0;
  private buf: Uint8Array = EMPTY_BYTES;

  bind(buf: Uint8Array): void {
    this.buf = buf;
  }

  reset(): void {
    const count = this.count;
    const used = this.usedSlots;
    const offsets = this.offsets;
    const strings = this.strings;
    for (let i = 0; i < count; i++) {
      const slot = used[i];
      offsets[slot] = 0;
      strings[slot] = undefined;
    }
    this.count = 0;
    this.buf = EMPTY_BYTES;
  }

  getOrDecode(start: number, len: number): string {
    if (len === 0) return "";
    const buf = this.buf;
    if (len > INTERN_MAX_STR_LEN) {
      return decodeUtf8Fast(buf, start, len);
    }

    // FNV-1a 32-bit over raw UTF-8 bytes
    let h = 2166136261;
    const end = start + len;
    for (let i = start; i < end; i++) {
      h ^= buf[i];
      h = Math.imul(h, 16777619);
    }
    h >>>= 0;

    let slot = h & INTERN_MASK;
    const offsets = this.offsets;
    const lens = this.lens;
    const hashes = this.hashes;
    const strings = this.strings;

    while (true) {
      const storedOffPlus1 = offsets[slot];
      if (storedOffPlus1 === 0) {
        const decoded = decodeUtf8Fast(buf, start, len);
        if (this.count < INTERN_MAX_ENTRIES) {
          offsets[slot] = start + 1;
          lens[slot] = len;
          hashes[slot] = h;
          strings[slot] = decoded;
          this.usedSlots[this.count++] = slot;
        }
        return decoded;
      }
      if (hashes[slot] === h && lens[slot] === len) {
        const cachedStart = storedOffPlus1 - 1;
        let match = true;
        for (let i = 0; i < len; i++) {
          if (buf[cachedStart + i] !== buf[start + i]) {
            match = false;
            break;
          }
        }
        if (match) {
          return strings[slot]!;
        }
      }
      slot = (slot + 1) & INTERN_MASK;
    }
  }
}

const sharedInterner = new ResponseStringInterner();
let sharedInternerInUse = false;

function acquireInterner(buf: Uint8Array): ResponseStringInterner {
  if (!sharedInternerInUse) {
    sharedInternerInUse = true;
    sharedInterner.bind(buf);
    return sharedInterner;
  }
  const fresh = new ResponseStringInterner();
  fresh.bind(buf);
  return fresh;
}

function releaseInterner(interner: ResponseStringInterner): void {
  interner.reset();
  if (interner === sharedInterner) {
    sharedInternerInUse = false;
  }
}

export class ByteWriter {
  private buf: Uint8Array;
  private view: DataView | null = null;
  private pos = 0;

  constructor(initialCap = 256) {
    this.buf = new Uint8Array(Math.max(32, initialCap));
  }

  private ensure(extra: number): void {
    const needed = this.pos + extra;
    if (needed <= this.buf.length) return;
    let nextCap = this.buf.length * 2;
    while (nextCap < needed) nextCap *= 2;
    const next = new Uint8Array(nextCap);
    next.set(this.buf.subarray(0, this.pos));
    this.buf = next;
    this.view = null;
  }

  private getView(): DataView {
    let v = this.view;
    if (v === null) {
      v = new DataView(this.buf.buffer, this.buf.byteOffset, this.buf.byteLength);
      this.view = v;
    }
    return v;
  }

  beginFrame(): void {
    if (this.buf.length > REUSABLE_WRITER_MAX_RETAIN) {
      this.buf = new Uint8Array(REUSABLE_WRITER_RESET_CAP);
      this.view = null;
    }
    this.pos = HEADER_SIZE;
  }

  finishFrame(msgType: MsgType, requestId: number, flags = 0): Uint8Array {
    const payloadLen = this.pos - HEADER_SIZE;
    const b = this.buf;
    b[0] = MAGIC_BYTES & 0xff;
    b[1] = (MAGIC_BYTES >>> 8) & 0xff;
    b[2] = PROTOCOL_VERSION;
    b[3] = msgType;
    b[4] = flags & 0xff;
    b[5] = (flags >>> 8) & 0xff;
    b[6] = 0;
    b[7] = 0;
    b[8] = requestId & 0xff;
    b[9] = (requestId >>> 8) & 0xff;
    b[10] = (requestId >>> 16) & 0xff;
    b[11] = (requestId >>> 24) & 0xff;
    b[12] = payloadLen & 0xff;
    b[13] = (payloadLen >>> 8) & 0xff;
    b[14] = (payloadLen >>> 16) & 0xff;
    b[15] = (payloadLen >>> 24) & 0xff;
    return b.subarray(0, this.pos);
  }

  writeU8(v: number): void {
    this.ensure(1);
    this.buf[this.pos++] = v & 0xff;
  }

  writeU16Le(v: number): void {
    this.ensure(2);
    const p = this.pos;
    const b = this.buf;
    b[p] = v & 0xff;
    b[p + 1] = (v >>> 8) & 0xff;
    this.pos = p + 2;
  }

  writeU32Le(v: number): void {
    this.ensure(4);
    const p = this.pos;
    const b = this.buf;
    b[p] = v & 0xff;
    b[p + 1] = (v >>> 8) & 0xff;
    b[p + 2] = (v >>> 16) & 0xff;
    b[p + 3] = (v >>> 24) & 0xff;
    this.pos = p + 4;
  }

  writeU64Le(v: bigint): void {
    this.ensure(8);
    const u = BigInt.asUintN(64, v);
    const lo = Number(u & 0xffffffffn);
    const hi = Number(u >> 32n);
    const p = this.pos;
    const b = this.buf;
    b[p] = lo & 0xff;
    b[p + 1] = (lo >>> 8) & 0xff;
    b[p + 2] = (lo >>> 16) & 0xff;
    b[p + 3] = (lo >>> 24) & 0xff;
    b[p + 4] = hi & 0xff;
    b[p + 5] = (hi >>> 8) & 0xff;
    b[p + 6] = (hi >>> 16) & 0xff;
    b[p + 7] = (hi >>> 24) & 0xff;
    this.pos = p + 8;
  }

  writeI64Le(v: bigint): void {
    this.writeU64Le(v);
  }

  writeSafeInt64Le(v: number): void {
    this.ensure(8);
    const hi = Math.floor(v / 0x100000000);
    const lo = (v - hi * 0x100000000) >>> 0;
    const hiU = hi >>> 0;
    const p = this.pos;
    const b = this.buf;
    b[p] = lo & 0xff;
    b[p + 1] = (lo >>> 8) & 0xff;
    b[p + 2] = (lo >>> 16) & 0xff;
    b[p + 3] = (lo >>> 24) & 0xff;
    b[p + 4] = hiU & 0xff;
    b[p + 5] = (hiU >>> 8) & 0xff;
    b[p + 6] = (hiU >>> 16) & 0xff;
    b[p + 7] = (hiU >>> 24) & 0xff;
    this.pos = p + 8;
  }

  writeF32Le(v: number): void {
    this.ensure(4);
    this.getView().setFloat32(this.pos, v, true);
    this.pos += 4;
  }

  writeF64Le(v: number): void {
    this.ensure(8);
    this.getView().setFloat64(this.pos, v, true);
    this.pos += 8;
  }

  writeRaw(bytes: Uint8Array): void {
    this.ensure(bytes.length);
    this.buf.set(bytes, this.pos);
    this.pos += bytes.length;
  }

  writeBytes(bytes: Uint8Array): void {
    this.writeU32Le(bytes.length);
    this.writeRaw(bytes);
  }

  writeString(str: string): void {
    const strLen = str.length;
    this.ensure(4 + strLen);
    const lenPos = this.pos;
    let outPos = lenPos + 4;
    const buf = this.buf;
    for (let i = 0; i < strLen; i++) {
      const c = str.charCodeAt(i);
      if (c >= 0x80) {
        const rem = str.slice(i);
        this.pos = outPos;
        this.ensure(rem.length * 3);
        const { written } = textEncoder.encodeInto(rem, this.buf.subarray(outPos));
        const totalByteLen = i + written;
        this.pos = outPos + written;
        const b = this.buf;
        b[lenPos] = totalByteLen & 0xff;
        b[lenPos + 1] = (totalByteLen >>> 8) & 0xff;
        b[lenPos + 2] = (totalByteLen >>> 16) & 0xff;
        b[lenPos + 3] = (totalByteLen >>> 24) & 0xff;
        return;
      }
      buf[outPos++] = c;
    }
    buf[lenPos] = strLen & 0xff;
    buf[lenPos + 1] = (strLen >>> 8) & 0xff;
    buf[lenPos + 2] = (strLen >>> 16) & 0xff;
    buf[lenPos + 3] = (strLen >>> 24) & 0xff;
    this.pos = outPos;
  }

  finish(): Uint8Array {
    return this.buf.slice(0, this.pos);
  }
}

class ByteReader {
  private buf: Uint8Array;
  private view: DataView | null = null;
  private interner: ResponseStringInterner | null;
  pos = 0;
  private nodes = 0;
  private decodedBytes = 0;

  constructor(buf: Uint8Array, interner: ResponseStringInterner | null = null) {
    if (buf.length > MAX_FRAME_BYTES) {
      throw new ZdbError(
        ErrorCode.INVALID_ARGUMENT,
        `Wire payload exceeds MAX_FRAME_BYTES (${buf.length} > ${MAX_FRAME_BYTES})`,
      );
    }
    this.buf = buf;
    this.interner = interner;
  }

  private getView(): DataView {
    let v = this.view;
    if (v === null) {
      v = new DataView(this.buf.buffer, this.buf.byteOffset, this.buf.byteLength);
      this.view = v;
    }
    return v;
  }

  get remaining(): number {
    return this.buf.length - this.pos;
  }

  chargeNodes(n: number): void {
    if (n < 0 || n > MAX_DECODE_NODES - this.nodes) {
      throw new ZdbError(
        ErrorCode.INVALID_ARGUMENT,
        `Wire decode node budget exceeded (limit ${MAX_DECODE_NODES})`,
      );
    }
    this.nodes += n;
  }

  chargeBytes(n: number): void {
    if (n < 0 || n > MAX_DECODED_BYTES - this.decodedBytes) {
      throw new ZdbError(
        ErrorCode.INVALID_ARGUMENT,
        `Wire decode byte budget exceeded (limit ${MAX_DECODED_BYTES})`,
      );
    }
    this.decodedBytes += n;
  }

  validateCount(count: number, minElemBytes: number, estDecodedElemBytes = 16): void {
    if (!Number.isSafeInteger(count) || count < 0) {
      throw new ZdbError(ErrorCode.INVALID_ARGUMENT, `Invalid wire collection count: ${count}`);
    }
    const maxByBytes = Math.floor(this.remaining / minElemBytes);
    if (count > maxByBytes) {
      throw new ZdbError(
        ErrorCode.INVALID_ARGUMENT,
        `Wire collection count ${count} exceeds remaining payload capacity (${this.remaining} bytes, min ${minElemBytes}/elem)`,
      );
    }
    if (count > MAX_DECODE_NODES - this.nodes) {
      throw new ZdbError(
        ErrorCode.INVALID_ARGUMENT,
        `Wire collection count ${count} exceeds MAX_DECODE_NODES (${MAX_DECODE_NODES})`,
      );
    }
    if (count * estDecodedElemBytes > MAX_DECODED_BYTES - this.decodedBytes) {
      throw new ZdbError(
        ErrorCode.INVALID_ARGUMENT,
        `Wire collection count ${count} exceeds MAX_DECODED_BYTES (${MAX_DECODED_BYTES})`,
      );
    }
  }

  private need(n: number): void {
    if (n < 0 || n > this.buf.length - this.pos) {
      throw new ZdbError(
        ErrorCode.INVALID_ARGUMENT,
        `Unexpected EOF at offset ${this.pos} (need ${n}, have ${this.remaining})`,
      );
    }
  }

  skip(n: number): void {
    this.need(n);
    this.pos += n;
  }

  skipString(): void {
    const len = this.readU32Le();
    this.need(len);
    this.chargeBytes(len * 2 + 16);
    this.pos += len;
  }

  readU8(): number {
    this.need(1);
    return this.buf[this.pos++];
  }

  readU16Le(): number {
    this.need(2);
    const p = this.pos;
    const b = this.buf;
    this.pos = p + 2;
    return b[p] | (b[p + 1] << 8);
  }

  readU32Le(): number {
    this.need(4);
    const p = this.pos;
    const b = this.buf;
    this.pos = p + 4;
    return (b[p] | (b[p + 1] << 8) | (b[p + 2] << 16) | (b[p + 3] << 24)) >>> 0;
  }

  readI32Le(): number {
    this.need(4);
    const p = this.pos;
    const b = this.buf;
    this.pos = p + 4;
    return b[p] | (b[p + 1] << 8) | (b[p + 2] << 16) | (b[p + 3] << 24);
  }

  readU64Le(): bigint {
    this.need(8);
    const p = this.pos;
    const b = this.buf;
    this.pos = p + 8;
    const lo = (b[p] | (b[p + 1] << 8) | (b[p + 2] << 16) | (b[p + 3] << 24)) >>> 0;
    const hi = (b[p + 4] | (b[p + 5] << 8) | (b[p + 6] << 16) | (b[p + 7] << 24)) >>> 0;
    if (hi === 0) return BigInt(lo);
    return (BigInt(hi) << 32n) | BigInt(lo);
  }

  readI64Le(): bigint {
    this.need(8);
    const p = this.pos;
    const b = this.buf;
    this.pos = p + 8;
    const lo = (b[p] | (b[p + 1] << 8) | (b[p + 2] << 16) | (b[p + 3] << 24)) >>> 0;
    const hi = b[p + 4] | (b[p + 5] << 8) | (b[p + 6] << 16) | (b[p + 7] << 24);
    if (hi === 0) return BigInt(lo);
    return (BigInt(hi) << 32n) | BigInt(lo);
  }

  readInt64Value(): number | bigint {
    this.need(8);
    const p = this.pos;
    const b = this.buf;
    this.pos = p + 8;
    const lo = (b[p] | (b[p + 1] << 8) | (b[p + 2] << 16) | (b[p + 3] << 24)) >>> 0;
    const hi = b[p + 4] | (b[p + 5] << 8) | (b[p + 6] << 16) | (b[p + 7] << 24);
    if ((hi > -0x200000 && hi < 0x200000) || (hi === -0x200000 && lo !== 0)) {
      return hi * 0x100000000 + lo;
    }
    return (BigInt(hi) << 32n) | BigInt(lo);
  }

  readF32Le(): number {
    this.need(4);
    const v = this.getView().getFloat32(this.pos, true);
    this.pos += 4;
    return v;
  }

  readF64Le(): number {
    this.need(8);
    const v = this.getView().getFloat64(this.pos, true);
    this.pos += 8;
    return v;
  }

  readBytes(): Uint8Array {
    const len = this.readU32Le();
    this.need(len);
    this.chargeBytes(len + 16);
    const out = new Uint8Array(len);
    if (len > 0) {
      out.set(this.buf.subarray(this.pos, this.pos + len));
    }
    this.pos += len;
    return out;
  }

  readString(): string {
    const len = this.readU32Le();
    this.need(len);
    this.chargeBytes(len * 2 + 16);
    const start = this.pos;
    this.pos = start + len;
    return decodeUtf8Fast(this.buf, start, len);
  }

  readInternedString(): string {
    const len = this.readU32Le();
    this.need(len);
    this.chargeBytes(len * 2 + 16);
    const start = this.pos;
    this.pos = start + len;
    if (this.interner !== null) {
      return this.interner.getOrDecode(start, len);
    }
    return decodeUtf8Fast(this.buf, start, len);
  }
}

// --- Frame Header & Framing ---

export function encodeFrame(
  msgType: MsgType,
  requestId: number,
  payload: Uint8Array = EMPTY_BYTES,
  flags = 0,
): Uint8Array {
  const payloadLen = payload.length;
  const out = new Uint8Array(HEADER_SIZE + payloadLen);
  out[0] = MAGIC_BYTES & 0xff;
  out[1] = (MAGIC_BYTES >>> 8) & 0xff;
  out[2] = PROTOCOL_VERSION;
  out[3] = msgType;
  out[4] = flags & 0xff;
  out[5] = (flags >>> 8) & 0xff;
  out[6] = 0;
  out[7] = 0;
  out[8] = requestId & 0xff;
  out[9] = (requestId >>> 8) & 0xff;
  out[10] = (requestId >>> 16) & 0xff;
  out[11] = (requestId >>> 24) & 0xff;
  out[12] = payloadLen & 0xff;
  out[13] = (payloadLen >>> 8) & 0xff;
  out[14] = (payloadLen >>> 16) & 0xff;
  out[15] = (payloadLen >>> 24) & 0xff;
  if (payloadLen > 0) {
    out.set(payload, HEADER_SIZE);
  }
  return out;
}

export function encodeFrameInto(
  w: ByteWriter,
  msgType: MsgType,
  requestId: number,
  payload: Uint8Array = EMPTY_BYTES,
  flags = 0,
): Uint8Array {
  w.beginFrame();
  if (payload.length > 0) {
    w.writeRaw(payload);
  }
  return w.finishFrame(msgType, requestId, flags);
}

export function decodeFrameHeader(buf: Uint8Array): FrameHeader {
  if (buf.length < HEADER_SIZE) {
    throw new ZdbError(ErrorCode.INVALID_ARGUMENT, "Frame too short for 16-byte header");
  }
  if (buf.length > HEADER_SIZE + MAX_FRAME_BYTES) {
    throw new ZdbError(
      ErrorCode.INVALID_ARGUMENT,
      `Frame exceeds MAX_FRAME_BYTES (${buf.length - HEADER_SIZE} > ${MAX_FRAME_BYTES})`,
    );
  }
  const magic = buf[0] | (buf[1] << 8);
  if (magic !== MAGIC_BYTES) {
    throw new ZdbError(ErrorCode.INVALID_ARGUMENT, `Invalid ZDB frame magic: 0x${magic.toString(16)}`);
  }
  const version = buf[2];
  if (version !== PROTOCOL_VERSION) {
    throw new ZdbError(ErrorCode.INVALID_ARGUMENT, `Unsupported ZDB protocol version: ${version}`);
  }
  const payloadLen = (buf[12] | (buf[13] << 8) | (buf[14] << 16) | (buf[15] << 24)) >>> 0;
  if (payloadLen > MAX_FRAME_BYTES) {
    throw new ZdbError(
      ErrorCode.INVALID_ARGUMENT,
      `Frame payloadLen exceeds MAX_FRAME_BYTES (${payloadLen} > ${MAX_FRAME_BYTES})`,
    );
  }
  return {
    magic,
    version,
    msgType: buf[3] as MsgType,
    flags: buf[4] | (buf[5] << 8),
    reserved: buf[6] | (buf[7] << 8),
    requestId: (buf[8] | (buf[9] << 8) | (buf[10] << 16) | (buf[11] << 24)) >>> 0,
    payloadLen,
  };
}

export function decodeFrame(buf: Uint8Array): DecodedFrame {
  const header = decodeFrameHeader(buf);
  if (header.payloadLen > buf.length - HEADER_SIZE) {
    throw new ZdbError(
      ErrorCode.INVALID_ARGUMENT,
      `Truncated frame payload: expected ${header.payloadLen}, got ${buf.length - HEADER_SIZE}`,
    );
  }
  const end = HEADER_SIZE + header.payloadLen;
  return {
    header,
    payload: buf.subarray(HEADER_SIZE, end),
  };
}

// --- Value Codec ---

function writeValue(w: ByteWriter, val: ZdbValue, preserveTopLevelAbsent = false): void {
  if (val === ABSENT || val === undefined) {
    w.writeU8(ValueTag.ABSENT);
    return;
  }
  if (val === null) {
    w.writeU8(ValueTag.NULL);
    return;
  }
  const t = typeof val;
  if (t === "string") {
    w.writeU8(ValueTag.STRING);
    w.writeString(val as string);
    return;
  }
  if (t === "number") {
    const n = val as number;
    if (Number.isInteger(n) && Number.isSafeInteger(n) && !Object.is(n, -0)) {
      w.writeU8(ValueTag.INT64);
      w.writeSafeInt64Le(n);
      return;
    }
    w.writeU8(ValueTag.FLOAT64);
    w.writeF64Le(n);
    return;
  }
  if (t === "boolean") {
    w.writeU8(ValueTag.BOOLEAN);
    w.writeU8(val ? 1 : 0);
    return;
  }
  if (t === "bigint") {
    w.writeU8(ValueTag.INT64);
    w.writeI64Le(val as bigint);
    return;
  }
  if (t === "object") {
    if (Array.isArray(val)) {
      w.writeU8(ValueTag.ARRAY);
      w.writeU32Le(val.length);
      for (let i = 0; i < val.length; i++) {
        writeValue(w, val[i]);
      }
      return;
    }
    if (val instanceof Uint8Array) {
      w.writeU8(ValueTag.BYTES);
      w.writeBytes(val);
      return;
    }
    if (isZdbInt64(val)) {
      w.writeU8(ValueTag.INT64);
      w.writeI64Le(val.value);
      return;
    }
    if (isZdbFloat64(val)) {
      w.writeU8(ValueTag.FLOAT64);
      w.writeF64Le(val.value);
      return;
    }
    if (isZdbTimestamp(val)) {
      w.writeU8(ValueTag.TIMESTAMP);
      w.writeI64Le(val.micros);
      return;
    }
    if (isZdbRef(val)) {
      w.writeU8(ValueTag.REFERENCE);
      w.writeString(val.path);
      return;
    }
    const obj = val as Record<string, ZdbValue>;
    const rawKeys = Object.keys(obj);
    let allAscii = true;
    let count = 0;
    for (let i = 0; i < rawKeys.length; i++) {
      const k = rawKeys[i];
      const v = obj[k];
      if (v === undefined) continue;
      if (v === ABSENT && !preserveTopLevelAbsent) continue;
      if (allAscii && !isAsciiString(k)) allAscii = false;
      count++;
    }
    w.writeU8(ValueTag.OBJECT);
    w.writeU32Le(count);
    if (count === 0) return;
    if (allAscii) {
      let keys: string[];
      if (count === rawKeys.length) {
        keys = rawKeys;
      } else {
        keys = new Array(count);
        let j = 0;
        for (let i = 0; i < rawKeys.length; i++) {
          const k = rawKeys[i];
          const v = obj[k];
          if (v === undefined) continue;
          if (v === ABSENT && !preserveTopLevelAbsent) continue;
          keys[j++] = k;
        }
      }
      if (count > 1) {
        keys.sort();
      }
      for (let i = 0; i < count; i++) {
        const k = keys[i];
        w.writeString(k);
        writeValue(w, obj[k], false);
      }
      return;
    }
    const entries: Array<{ keyBytes: Uint8Array; value: ZdbValue }> = new Array(count);
    let j = 0;
    for (let i = 0; i < rawKeys.length; i++) {
      const k = rawKeys[i];
      const v = obj[k];
      if (v === undefined) continue;
      if (v === ABSENT && !preserveTopLevelAbsent) continue;
      entries[j++] = { keyBytes: textEncoder.encode(k), value: v };
    }
    if (count > 1) {
      entries.sort((a, b) => compareUint8Arrays(a.keyBytes, b.keyBytes));
    }
    for (let i = 0; i < count; i++) {
      w.writeBytes(entries[i].keyBytes);
      writeValue(w, entries[i].value, false);
    }
    return;
  }
  throw new Error(`Unsupported ZdbValue: ${String(val)}`);
}

function readValue(r: ByteReader, depth = 0): ZdbValue {
  if (depth > MAX_DEPTH) {
    throw new ZdbError(
      ErrorCode.INVALID_ARGUMENT,
      `Wire value nesting depth exceeded (max ${MAX_DEPTH})`,
    );
  }
  r.chargeNodes(1);
  r.chargeBytes(16);
  const tag = r.readU8();
  switch (tag) {
    case ValueTag.ABSENT:
      return ABSENT;
    case ValueTag.NULL:
      return null;
    case ValueTag.BOOLEAN: {
      const b = r.readU8();
      if (b !== 0 && b !== 1) throw new ZdbError(ErrorCode.INVALID_ARGUMENT, `Invalid boolean byte: ${b}`);
      return b === 1;
    }
    case ValueTag.INT64:
      return r.readInt64Value();
    case ValueTag.FLOAT64:
      return r.readF64Le();
    case ValueTag.TIMESTAMP:
      return zdbTimestamp(r.readI64Le());
    case ValueTag.STRING:
      return r.readString();
    case ValueTag.BYTES:
      return r.readBytes();
    case ValueTag.REFERENCE:
      return zdbRef(r.readString());
    case ValueTag.ARRAY: {
      const len = r.readU32Le();
      r.validateCount(len, 1, 16);
      const arr: ZdbValue[] = new Array(len);
      for (let i = 0; i < len; i++) {
        arr[i] = readValue(r, depth + 1);
      }
      return arr;
    }
    case ValueTag.OBJECT: {
      const count = r.readU32Le();
      r.validateCount(count, 5, 32);
      const obj: Record<string, ZdbValue> = {};
      for (let i = 0; i < count; i++) {
        const k = r.readInternedString();
        const v = readValue(r, depth + 1);
        if (k === "__proto__") {
          defineOwnField(obj, k, v);
        } else {
          obj[k] = v;
        }
      }
      return obj;
    }
    default:
      throw new ZdbError(ErrorCode.INVALID_ARGUMENT, `Invalid ZdbValue tag: ${tag}`);
  }
}

export function encodeValue(val: ZdbValue, opts?: { preserveAbsent?: boolean }): Uint8Array {
  const w = new ByteWriter(64);
  writeValue(w, val, opts?.preserveAbsent ?? false);
  return w.finish();
}

export function decodeValue(bytes: Uint8Array): ZdbValue {
  const r = new ByteReader(bytes);
  const val = readValue(r);
  if (r.remaining !== 0) {
    throw new Error(`Trailing bytes after Value decode: ${r.remaining}`);
  }
  return val;
}

// --- Canonical Total Ordering & FNV-1a Bucketing ---

function compareUint8Arrays(a: Uint8Array, b: Uint8Array): -1 | 0 | 1 {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) {
    if (a[i] < b[i]) return -1;
    if (a[i] > b[i]) return 1;
  }
  if (a.length < b.length) return -1;
  if (a.length > b.length) return 1;
  return 0;
}

function valueTypeRank(v: ZdbValue): number {
  if (v === ABSENT || v === undefined) return 0;
  if (v === null) return 1;
  if (typeof v === "boolean") return 2;
  if (typeof v === "bigint" || typeof v === "number" || isZdbInt64(v) || isZdbFloat64(v)) return 3;
  if (isZdbTimestamp(v)) return 4;
  if (typeof v === "string") return 5;
  if (v instanceof Uint8Array) return 6;
  if (isZdbRef(v)) return 7;
  if (Array.isArray(v)) return 8;
  return 9;
}

function floatClassRank(f: number): number {
  if (Number.isNaN(f)) return 3;
  if (!Number.isFinite(f)) return f < 0 ? 0 : 2;
  return 1;
}

function compareFloatFloat(a: number, b: number): -1 | 0 | 1 {
  const ca = floatClassRank(a);
  const cb = floatClassRank(b);
  if (ca !== cb) return ca < cb ? -1 : 1;
  if (ca !== 1) return 0;
  if (a === 0 && b === 0) return 0;
  return a < b ? -1 : a > b ? 1 : 0;
}

function compareIntFloat(i: bigint, f: number): -1 | 0 | 1 {
  const cf = floatClassRank(f);
  if (cf === 0) return 1; // i > -Inf
  if (cf >= 2) return -1; // i < +Inf < NaN
  if (f < -9223372036854775808.0) return 1;
  if (f >= 9223372036854775808.0) return -1;
  const truncF = Math.trunc(f);
  const ti = BigInt(truncF);
  const frac = f - truncF;
  if (i < ti) return -1;
  if (i > ti) return 1;
  if (frac > 0) return -1;
  if (frac < 0) return 1;
  return 0;
}

export function compareValues(a: ZdbValue, b: ZdbValue): -1 | 0 | 1 {
  const ra = valueTypeRank(a);
  const rb = valueTypeRank(b);
  if (ra !== rb) return ra < rb ? -1 : 1;

  switch (ra) {
    case 0:
    case 1:
      return 0;
    case 2: {
      const ba = a ? 1 : 0;
      const bb = b ? 1 : 0;
      return ba < bb ? -1 : ba > bb ? 1 : 0;
    }
    case 3: {
      const na: bigint | number = isZdbInt64(a) ? a.value : isZdbFloat64(a) ? a.value : (a as bigint | number);
      const nb: bigint | number = isZdbInt64(b) ? b.value : isZdbFloat64(b) ? b.value : (b as bigint | number);
      if (typeof na === "bigint" && typeof nb === "bigint") {
        return na < nb ? -1 : na > nb ? 1 : 0;
      }
      if (typeof na === "bigint" && typeof nb === "number") {
        return compareIntFloat(na, nb);
      }
      if (typeof na === "number" && typeof nb === "bigint") {
        const inv = compareIntFloat(nb, na);
        return inv === 0 ? 0 : inv === -1 ? 1 : -1;
      }
      return compareFloatFloat(na as number, nb as number);
    }
    case 4: {
      const ta = (a as { micros: bigint }).micros;
      const tb = (b as { micros: bigint }).micros;
      return ta < tb ? -1 : ta > tb ? 1 : 0;
    }
    case 5:
      return compareUint8Arrays(textEncoder.encode(a as string), textEncoder.encode(b as string));
    case 6:
      return compareUint8Arrays(a as Uint8Array, b as Uint8Array);
    case 7:
      return compareUint8Arrays(
        textEncoder.encode((a as { path: string }).path),
        textEncoder.encode((b as { path: string }).path),
      );
    case 8: {
      const aa = a as readonly ZdbValue[];
      const ab = b as readonly ZdbValue[];
      const n = Math.min(aa.length, ab.length);
      for (let i = 0; i < n; i++) {
        const c = compareValues(aa[i], ab[i]);
        if (c !== 0) return c;
      }
      return aa.length < ab.length ? -1 : aa.length > ab.length ? 1 : 0;
    }
    default: {
      const oa = Object.entries(a as Record<string, ZdbValue>)
        .filter(([, v]) => v !== ABSENT && v !== undefined)
        .map(([k, v]): { k: string; kb: Uint8Array; v: ZdbValue } => ({ k, kb: textEncoder.encode(k), v }))
        .sort((x, y) => compareUint8Arrays(x.kb, y.kb));
      const ob = Object.entries(b as Record<string, ZdbValue>)
        .filter(([, v]) => v !== ABSENT && v !== undefined)
        .map(([k, v]): { k: string; kb: Uint8Array; v: ZdbValue } => ({ k, kb: textEncoder.encode(k), v }))
        .sort((x, y) => compareUint8Arrays(x.kb, y.kb));
      const n = Math.min(oa.length, ob.length);
      for (let i = 0; i < n; i++) {
        const kc = compareUint8Arrays(oa[i].kb, ob[i].kb);
        if (kc !== 0) return kc;
        const vc = compareValues(oa[i].v, ob[i].v);
        if (vc !== 0) return vc;
      }
      return oa.length < ob.length ? -1 : oa.length > ob.length ? 1 : 0;
    }
  }
}

export function fnv1a64(input: string | Uint8Array): bigint {
  const bytes = typeof input === "string" ? textEncoder.encode(input) : input;
  let h = 0xcbf29ce484222325n;
  const prime = 0x100000001b3n;
  const mask = 0xffffffffffffffffn;
  for (let i = 0; i < bytes.length; i++) {
    h = ((h ^ BigInt(bytes[i])) * prime) & mask;
  }
  return h;
}

export function bucketFnv1a(id: string | Uint8Array, n: number): number {
  if (n <= 1) return 0;
  return Number(fnv1a64(id) % BigInt(n >>> 0));
}

// --- Cursors, Envelopes & Message Codecs ---

function writeCursor(w: ByteWriter, c: Cursor): void {
  w.writeU64Le(c.databaseEpoch);
  w.writeString(c.partitionId);
  w.writeU64Le(c.revision);
  w.writeU64Le(c.queryHash);
  w.writeU64Le(c.securityVersion);
  w.writeU32Le(c.partitionCursors.length);
  for (const pc of c.partitionCursors) {
    w.writeString(pc.partitionId);
    w.writeU64Le(pc.revision);
  }
}

function readCursor(r: ByteReader): Cursor {
  const databaseEpoch = r.readU64Le();
  const partitionId = r.readInternedString();
  const revision = r.readU64Le();
  const queryHash = r.readU64Le();
  const securityVersion = r.readU64Le();
  const len = r.readU32Le();
  r.validateCount(len, 12, 32);
  const partitionCursors: PartitionRevision[] = new Array(len);
  for (let i = 0; i < len; i++) {
    r.chargeNodes(1);
    partitionCursors[i] = {
      partitionId: r.readInternedString(),
      revision: r.readU64Le(),
    };
  }
  return { databaseEpoch, partitionId, revision, queryHash, securityVersion, partitionCursors };
}

function writePageCursor(w: ByteWriter, pc: PageCursor): void {
  w.writeU64Le(pc.databaseEpoch);
  w.writeU64Le(pc.queryHash);
  w.writeU64Le(pc.securityVersion);
  w.writeU64Le(pc.snapshotRevision);
  w.writeU32Le(pc.lastSortTuple.length);
  for (const v of pc.lastSortTuple) {
    writeValue(w, v);
  }
  w.writeString(pc.lastPath);
}

function readPageCursor(r: ByteReader): PageCursor {
  const databaseEpoch = r.readU64Le();
  const queryHash = r.readU64Le();
  const securityVersion = r.readU64Le();
  const snapshotRevision = r.readU64Le();
  const len = r.readU32Le();
  r.validateCount(len, 1, 16);
  const lastSortTuple: ZdbValue[] = new Array(len);
  for (let i = 0; i < len; i++) {
    lastSortTuple[i] = readValue(r, 0);
  }
  const lastPath = r.readString();
  return { databaseEpoch, queryHash, securityVersion, snapshotRevision, lastSortTuple, lastPath };
}

function readRecordEnvelope(r: ByteReader): RecordEnvelope {
  r.chargeNodes(1);
  r.chargeBytes(48);
  const partitionId = r.readInternedString();
  const path = r.readString();
  const revision = r.readU64Le();
  const generation = r.readU64Le();
  const deleted = r.readU8() !== 0;
  const payload = readValue(r, 0);
  return { partitionId, path, revision, generation, deleted, payload };
}

function readChangeEvent(r: ByteReader): ChangeEvent {
  r.chargeNodes(1);
  r.chargeBytes(64);
  const partitionId = r.readInternedString();
  const revision = r.readU64Le();
  const ordinal = r.readU32Le();
  const txId = r.readU64Le();
  const mutationId = r.readString();
  const recordPath = r.readString();
  const rawOp = r.readU8();
  if (rawOp > ChangeOp.VIEW_INVALIDATE) {
    throw new ZdbError(ErrorCode.INVALID_ARGUMENT, `Invalid ChangeOp: ${rawOp}`);
  }
  const op = rawOp as ChangeOp;
  const cfCount = r.readU32Le();
  r.validateCount(cfCount, 4, 24);
  const changedFields: string[] = new Array(cfCount);
  for (let i = 0; i < cfCount; i++) {
    r.chargeNodes(1);
    changedFields[i] = r.readInternedString();
  }
  const beforeIndexedFields = readValue(r, 0);
  const afterOrDelta = readValue(r, 0);
  return {
    partitionId,
    revision,
    ordinal,
    txId,
    mutationId,
    recordPath,
    op,
    changedFields,
    beforeIndexedFields,
    afterOrDelta,
  };
}

export function decodeErrorResp(payload: Uint8Array): ZdbError {
  const r = new ByteReader(payload);
  const code = r.readU16Le() as ErrorCode;
  const message = r.readString();
  const detail = r.remaining > 0 ? r.readString() : "";
  return new ZdbError(code, message, detail);
}

export function encodeAuthReqInto(w: ByteWriter, requestId: number, token: string): Uint8Array {
  w.beginFrame();
  w.writeString(token);
  return w.finishFrame(MsgType.AUTH_REQ, requestId);
}

export function encodeAuthReq(requestId: number, token: string): Uint8Array {
  return encodeAuthReqInto(new ByteWriter(128), requestId, token);
}

export function decodeAuthResp(payload: Uint8Array): AuthResp {
  const r = new ByteReader(payload);
  return {
    authenticated: r.readU8() !== 0,
    subject: r.readString(),
    securityVersion: r.readU64Le(),
  };
}

function assertIntRange(value: number, name: string, min: number, max: number): void {
  if (typeof value !== "number" || !Number.isInteger(value) || value < min || value > max) {
    throw new ZdbError(
      ErrorCode.INVALID_ARGUMENT,
      `${name} must be an integer in ${min}..${max} (got ${String(value)})`,
    );
  }
}

function assertFiniteFloat(value: number, name: string): void {
  if (typeof value !== "number" || !Number.isFinite(value)) {
    throw new ZdbError(
      ErrorCode.INVALID_ARGUMENT,
      `${name} must be a finite number (got ${String(value)})`,
    );
  }
}

function writeQueryPayload(w: ByteWriter, req: QueryRequest): void {
  const effectivePath =
    req.collectionGroup !== undefined && (!req.path || req.path.length === 0)
      ? (req.collectionGroup.scopePrefix ?? "/")
      : req.path;
  w.writeString(effectivePath);
  const orGroups = req.orGroups;
  const hasOrGroups = orGroups !== undefined && orGroups.length > 0;
  const hasFulltext = req.fulltext !== undefined;
  let flags = 0;
  if (req.shallow) flags |= 0x01;
  if (req.countOnly) flags |= 0x02;
  if (req.depth !== undefined) flags |= 0x04;
  if (req.limit !== undefined) flags |= 0x08;
  if (req.pageCursor !== undefined) flags |= 0x10;
  if (req.exactGet) flags |= 0x20;
  if (hasOrGroups) flags |= 0x40;
  if (hasFulltext) flags |= 0x80;
  w.writeU8(flags);
  if (req.depth !== undefined) {
    assertIntRange(req.depth, "depth", 0, 0xffff);
    w.writeU16Le(req.depth);
  }

  const filters = req.filters;
  if (filters !== undefined && filters.length > 0) {
    w.writeU32Le(filters.length);
    for (let i = 0; i < filters.length; i++) {
      const f = filters[i];
      w.writeString(f.field);
      w.writeU8(f.op);
      writeValue(w, f.value);
    }
  } else {
    w.writeU32Le(0);
  }

  const orderBy = req.orderBy;
  if (orderBy !== undefined && orderBy.length > 0) {
    w.writeU32Le(orderBy.length);
    for (let i = 0; i < orderBy.length; i++) {
      const ob = orderBy[i];
      w.writeString(ob.field);
      w.writeU8(ob.direction);
    }
  } else {
    w.writeU32Le(0);
  }

  if (req.limit !== undefined) {
    assertIntRange(req.limit, "limit", 0, 0xffffffff);
    w.writeU32Le(req.limit);
  }
  if (req.pageCursor !== undefined) writePageCursor(w, req.pageCursor);

  const proj = req.projection;
  if (proj !== undefined && proj.length > 0) {
    w.writeU32Le(proj.length);
    for (let i = 0; i < proj.length; i++) w.writeString(proj[i]);
  } else {
    w.writeU32Le(0);
  }

  const refs = req.includeRefs;
  if (refs !== undefined && refs.length > 0) {
    w.writeU32Le(refs.length);
    for (let i = 0; i < refs.length; i++) w.writeString(refs[i]);
  } else {
    w.writeU32Le(0);
  }

  // Backwards-compatible trailing extensions for OR groups & fulltext search
  if (hasOrGroups) {
    w.writeU32Le(orGroups.length);
    for (let i = 0; i < orGroups.length; i++) {
      const group = orGroups[i];
      w.writeU32Le(group.length);
      for (let j = 0; j < group.length; j++) {
        const f = group[j];
        w.writeString(f.field);
        w.writeU8(f.op);
        writeValue(w, f.value);
      }
    }
  }
  if (hasFulltext && req.fulltext) {
    if (req.hybrid === undefined && req.fulltext.matchMode !== undefined) {
      const explicitMode = resolveFulltextMatchMode(req.fulltext.matchMode, FulltextMatchMode.ALL_TERMS);
      if (explicitMode === FulltextMatchMode.ANY_TERM) {
        throw new ZdbError(
          ErrorCode.INVALID_ARGUMENT,
          "fulltext matchMode 'any' requires hybrid() or bm25 scoring",
        );
      }
    }
    w.writeString(req.fulltext.field);
    w.writeString(req.fulltext.query);
  }

  // Backwards-compatible trailing ext_flags block (strict ascending bit order):
  // 0x01 = VectorQuery, 0x02 = HybridRrfSpec, 0x04 = AggregateSpec, 0x08 = GeoQuery, 0x10 = CollectionGroupSpec
  let extFlags = 0;
  if (req.vector !== undefined) extFlags |= 0x01;
  if (req.hybrid !== undefined) extFlags |= 0x02;
  if (req.aggregate !== undefined) extFlags |= 0x04;
  if (req.geo !== undefined) extFlags |= 0x08;
  if (req.collectionGroup !== undefined) extFlags |= 0x10;

  if (extFlags !== 0) {
    w.writeU8(extFlags);
    if (req.vector !== undefined) {
      const vq = req.vector;
      const vals = vq.values;
      if (!vq.field || vq.field.length === 0) {
        throw new ZdbError(ErrorCode.INVALID_ARGUMENT, "Vector query requires a non-empty field name");
      }
      if (vals.length === 0 || vals.length > 4096) {
        throw new ZdbError(
          ErrorCode.INVALID_ARGUMENT,
          `Vector query dimensions must be 1..4096 (got ${vals.length})`,
        );
      }
      const efSearch = vq.efSearch ?? 0;
      assertIntRange(efSearch, "vector.efSearch", 0, 0xffff);
      w.writeString(vq.field);
      w.writeU8(resolveVectorMetric(vq.metric));
      w.writeU16Le(efSearch);
      if (vq.maxDistance !== undefined) {
        assertFiniteFloat(vq.maxDistance, "vector.maxDistance");
        w.writeU8(1);
        w.writeF32Le(vq.maxDistance);
      } else {
        w.writeU8(0);
      }
      w.writeU32Le(vals.length);
      for (let i = 0; i < vals.length; i++) {
        const f = vals[i];
        assertFiniteFloat(f, `vector.values[${i}]`);
        w.writeF32Le(f);
      }
    }
    if (req.hybrid !== undefined) {
      const h = req.hybrid;
      const bm25Only = Boolean(h.bm25Only);
      const configFlags = bm25Only ? 0x01 : 0x00;
      const rrfK = h.rrfK ?? 60;
      const bm25Weight = h.bm25Weight ?? 1.0;
      const vectorWeight = h.vectorWeight ?? (bm25Only ? 0.0 : 1.0);
      const bm25K1 = h.bm25K1 ?? 1.2;
      const bm25B = h.bm25B ?? 0.75;
      const bm25K = h.bm25K ?? 0;
      const vectorK = h.vectorK ?? 0;
      const candidateMultiplier = h.candidateMultiplier ?? 4;
      const ftMatchMode = resolveFulltextMatchMode(
        h.matchMode ?? req.fulltext?.matchMode,
        FulltextMatchMode.ALL_TERMS,
      );
      assertIntRange(rrfK, "hybrid.rrfK", 1, 10000);
      assertIntRange(bm25K, "hybrid.bm25K", 0, 1000);
      assertIntRange(vectorK, "hybrid.vectorK", 0, 1000);
      assertIntRange(candidateMultiplier, "hybrid.candidateMultiplier", 1, 16);
      assertFiniteFloat(bm25Weight, "hybrid.bm25Weight");
      assertFiniteFloat(vectorWeight, "hybrid.vectorWeight");
      assertFiniteFloat(bm25K1, "hybrid.bm25K1");
      assertFiniteFloat(bm25B, "hybrid.bm25B");
      w.writeU8(configFlags);
      w.writeU32Le(rrfK);
      w.writeF32Le(bm25Weight);
      w.writeF32Le(vectorWeight);
      w.writeF32Le(bm25K1);
      w.writeF32Le(bm25B);
      w.writeU32Le(bm25K);
      w.writeU32Le(vectorK);
      w.writeU16Le(candidateMultiplier);
      w.writeU8(ftMatchMode);
    }
    if (req.aggregate !== undefined) {
      const ag = req.aggregate;
      const gb = ag.groupBy ?? [];
      w.writeU32Le(gb.length);
      for (let i = 0; i < gb.length; i++) {
        w.writeString(gb[i]);
      }
      const aggs = ag.aggs;
      if (!aggs || aggs.length === 0) {
        throw new ZdbError(
          ErrorCode.INVALID_ARGUMENT,
          "Aggregate query requires at least one aggregation expression",
        );
      }
      w.writeU32Le(aggs.length);
      for (let i = 0; i < aggs.length; i++) {
        const expr = aggs[i];
        w.writeString(expr.alias);
        w.writeU8(resolveAggOp(expr.op));
        if (expr.field !== undefined && expr.field.length > 0) {
          w.writeU8(1);
          w.writeString(expr.field);
        } else {
          w.writeU8(0);
        }
      }
      if (ag.groupLimit !== undefined) {
        assertIntRange(ag.groupLimit, "aggregate.groupLimit", 1, 0xffffffff);
        w.writeU8(1);
        w.writeU32Le(ag.groupLimit);
      } else {
        w.writeU8(0);
      }
      const gob = ag.groupOrderBy ?? [];
      w.writeU32Le(gob.length);
      for (let i = 0; i < gob.length; i++) {
        w.writeString(gob[i].field);
        w.writeU8(gob[i].direction);
      }
    }
    if (req.geo !== undefined) {
      const gq = req.geo;
      if (!gq.field || gq.field.length === 0) {
        throw new ZdbError(ErrorCode.INVALID_ARGUMENT, "Geo query requires a non-empty field name");
      }
      w.writeString(gq.field);
      w.writeU8(gq.kind);
      if (gq.kind === GeoQueryKind.NEAR) {
        if (!gq.near) {
          throw new ZdbError(ErrorCode.INVALID_ARGUMENT, "Geo NEAR query requires near parameters");
        }
        const { lat, lng, radiusMeters } = gq.near;
        assertFiniteFloat(lat, "geo.near.lat");
        assertFiniteFloat(lng, "geo.near.lng");
        assertFiniteFloat(radiusMeters, "geo.near.radiusMeters");
        if (lat < -90 || lat > 90 || lng < -180 || lng > 180 || radiusMeters < 0) {
          throw new ZdbError(ErrorCode.INVALID_ARGUMENT, "Geo NEAR coordinates or radius out of range");
        }
        w.writeF64Le(lat);
        w.writeF64Le(lng);
        w.writeF64Le(radiusMeters);
      } else if (gq.kind === GeoQueryKind.WITHIN_BOX) {
        if (!gq.box) {
          throw new ZdbError(ErrorCode.INVALID_ARGUMENT, "Geo WITHIN_BOX query requires box parameters");
        }
        const { minLat, minLng, maxLat, maxLng } = gq.box;
        assertFiniteFloat(minLat, "geo.box.minLat");
        assertFiniteFloat(minLng, "geo.box.minLng");
        assertFiniteFloat(maxLat, "geo.box.maxLat");
        assertFiniteFloat(maxLng, "geo.box.maxLng");
        if (
          minLat < -90 ||
          minLat > 90 ||
          maxLat < -90 ||
          maxLat > 90 ||
          minLng < -180 ||
          minLng > 180 ||
          maxLng < -180 ||
          maxLng > 180 ||
          minLat > maxLat
        ) {
          throw new ZdbError(ErrorCode.INVALID_ARGUMENT, "Geo WITHIN_BOX coordinates out of range");
        }
        w.writeF64Le(minLat);
        w.writeF64Le(minLng);
        w.writeF64Le(maxLat);
        w.writeF64Le(maxLng);
      } else {
        throw new ZdbError(ErrorCode.INVALID_ARGUMENT, `Unknown GeoQueryKind: ${String(gq.kind)}`);
      }
    }
    if (req.collectionGroup !== undefined) {
      const cg = req.collectionGroup;
      if (!cg.collectionId || cg.collectionId.length === 0) {
        throw new ZdbError(ErrorCode.INVALID_ARGUMENT, "CollectionGroup query requires a non-empty collectionId");
      }
      if (cg.minDepth !== undefined) {
        assertIntRange(cg.minDepth, "collectionGroup.minDepth", 2, 32);
      }
      if (cg.maxDepth !== undefined) {
        assertIntRange(cg.maxDepth, "collectionGroup.maxDepth", 2, 32);
      }
      if (cg.minDepth !== undefined && cg.maxDepth !== undefined && cg.minDepth > cg.maxDepth) {
        throw new ZdbError(
          ErrorCode.INVALID_ARGUMENT,
          `collectionGroup.minDepth (${cg.minDepth}) must be <= maxDepth (${cg.maxDepth})`,
        );
      }
      w.writeString(cg.collectionId);
      if (cg.scopePrefix !== undefined && cg.scopePrefix.length > 0) {
        w.writeU8(1);
        w.writeString(cg.scopePrefix);
      } else {
        w.writeU8(0);
      }
      if (cg.minDepth !== undefined || cg.maxDepth !== undefined) {
        w.writeU8(1);
        w.writeU16Le(cg.minDepth ?? 0);
        w.writeU16Le(cg.maxDepth ?? 0);
      } else {
        w.writeU8(0);
      }
    }
  }
}

export function encodeQueryReqInto(w: ByteWriter, requestId: number, req: QueryRequest): Uint8Array {
  w.beginFrame();
  writeQueryPayload(w, req);
  return w.finishFrame(MsgType.QUERY_REQ, requestId);
}

export function encodeExactGetReqInto(w: ByteWriter, requestId: number, path: string): Uint8Array {
  w.beginFrame();
  w.writeString(path);
  w.writeU8(0x20); // exactGet flag
  w.writeU32Le(0); // filters
  w.writeU32Le(0); // orderBy
  w.writeU32Le(0); // projection
  w.writeU32Le(0); // includeRefs
  return w.finishFrame(MsgType.QUERY_REQ, requestId);
}

export function encodeQueryReq(requestId: number, req: QueryRequest): Uint8Array {
  return encodeQueryReqInto(new ByteWriter(256), requestId, req);
}

export function encodeExplainReqInto(w: ByteWriter, requestId: number, req: QueryRequest): Uint8Array {
  w.beginFrame();
  writeQueryPayload(w, req);
  return w.finishFrame(MsgType.EXPLAIN_REQ, requestId);
}

export function encodeExplainReq(requestId: number, req: QueryRequest): Uint8Array {
  return encodeExplainReqInto(new ByteWriter(256), requestId, req);
}

export function decodeExactGetPayload(payload: Uint8Array): ZdbValue {
  const interner = acquireInterner(payload);
  try {
    const r = new ByteReader(payload, interner);
    r.skip(24); // snapshotRevision (8) + databaseEpoch (8) + count (8)
    const itemCount = r.readU32Le();
    r.validateCount(itemCount, 26, 64);
    if (itemCount === 0) return ABSENT;
    r.chargeNodes(1);
    r.chargeBytes(48);
    r.skipString(); // partitionId
    r.skipString(); // path
    r.skip(17); // revision (8) + generation (8) + deleted (1)
    return readValue(r, 0);
  } finally {
    releaseInterner(interner);
  }
}

export function decodeQueryResp(payload: Uint8Array): QueryResponse {
  const interner = acquireInterner(payload);
  try {
    const r = new ByteReader(payload, interner);
    const snapshotRevision = r.readU64Le();
    const databaseEpoch = r.readU64Le();
    const count = r.readU64Le();
    const itemCount = r.readU32Le();
    r.validateCount(itemCount, 26, 64);
    const items: RecordEnvelope[] = new Array(itemCount);
    for (let i = 0; i < itemCount; i++) {
      items[i] = readRecordEnvelope(r);
    }
    const hasPc = r.readU8() !== 0;
    const nextPageCursor = hasPc ? readPageCursor(r) : null;
    const refCount = r.readU32Le();
    r.validateCount(refCount, 6, 32);
    const includedRefs: RefResult[] = new Array(refCount);
    for (let i = 0; i < refCount; i++) {
      r.chargeNodes(1);
      const path = r.readString();
      const status = r.readU8() as RefStatus;
      const hasRec = r.readU8() !== 0;
      const record = hasRec ? readRecordEnvelope(r) : null;
      includedRefs[i] = { path, status, record };
    }
    let distances: number[] | undefined;
    let scores: number[] | undefined;
    let bm25Scores: number[] | undefined;
    let groups: AggregateGroup[] | undefined;
    let geoDistancesM: number[] | undefined;
    if (r.remaining > 0) {
      const extFlags = r.readU8();
      if ((extFlags & 0x01) !== 0) {
        const distCount = r.readU32Le();
        r.validateCount(distCount, 4, 4);
        distances = new Array(distCount);
        for (let i = 0; i < distCount; i++) {
          const d = r.readF32Le();
          // Keep 1:1 array alignment (NaN marks lexical-only hybrid hits), while only
          // attaching per-record `items[i].distance` when the distance is finite.
          distances[i] = d;
          if (i < items.length && Number.isFinite(d)) {
            items[i].distance = d;
          }
        }
      }
      if ((extFlags & 0x02) !== 0) {
        const scoreFlags = r.readU8();
        const hasBm25 = (scoreFlags & 0x01) !== 0;
        const scoreCount = r.readU32Le();
        r.validateCount(scoreCount, hasBm25 ? 8 : 4, hasBm25 ? 8 : 4);
        scores = new Array(scoreCount);
        if (hasBm25) {
          bm25Scores = new Array(scoreCount);
        }
        for (let i = 0; i < scoreCount; i++) {
          const s = r.readF32Le();
          scores[i] = s;
          if (i < items.length && Number.isFinite(s)) {
            items[i].score = s;
          }
          if (hasBm25) {
            const b = r.readF32Le();
            bm25Scores![i] = b;
            if (i < items.length && Number.isFinite(b)) {
              items[i].bm25Score = b;
            }
          }
        }
      }
      if ((extFlags & 0x04) !== 0) {
        const groupCount = r.readU32Le();
        const aliasCount = r.readU32Le();
        r.validateCount(aliasCount, 4, 24);
        const aliases: string[] = new Array(aliasCount);
        for (let i = 0; i < aliasCount; i++) {
          r.chargeNodes(1);
          aliases[i] = r.readInternedString();
        }
        const gbCount = r.readU32Le();
        r.validateCount(gbCount, 4, 24);
        const groupBy: string[] = new Array(gbCount);
        for (let i = 0; i < gbCount; i++) {
          r.chargeNodes(1);
          groupBy[i] = r.readInternedString();
        }
        const minValuesPerGroup = Math.max(1, gbCount + aliasCount);
        r.validateCount(groupCount, minValuesPerGroup, minValuesPerGroup * 16);
        groups = new Array(groupCount);
        for (let gi = 0; gi < groupCount; gi++) {
          const key: Record<string, ZdbValue> = {};
          for (let ki = 0; ki < gbCount; ki++) {
            const kv = readValue(r, 0);
            if (kv !== ABSENT) {
              const gbName = groupBy[ki];
              if (gbName === "__proto__") {
                defineOwnField(key, gbName, kv);
              } else {
                key[gbName] = kv;
              }
            }
          }
          const values: Record<string, ZdbValue> = {};
          for (let ai = 0; ai < aliasCount; ai++) {
            const av = readValue(r, 0);
            const aliasName = aliases[ai];
            if (aliasName === "__proto__") {
              defineOwnField(values, aliasName, av);
            } else {
              values[aliasName] = av;
            }
          }
          groups[gi] = { key, values };
        }
      }
      if ((extFlags & 0x08) !== 0) {
        const geoCount = r.readU32Le();
        r.validateCount(geoCount, 4, 4);
        geoDistancesM = new Array(geoCount);
        for (let i = 0; i < geoCount; i++) {
          const gd = r.readF32Le();
          // Keep 1:1 array alignment while only attaching per-record `items[i].geoDistanceM` when finite.
          geoDistancesM[i] = gd;
          if (i < items.length && Number.isFinite(gd)) {
            items[i].geoDistanceM = gd;
          }
        }
      }
    }
    const resp: QueryResponse = { snapshotRevision, databaseEpoch, count, items, nextPageCursor, includedRefs };
    if (distances !== undefined) resp.distances = distances;
    if (scores !== undefined) resp.scores = scores;
    if (bm25Scores !== undefined) resp.bm25Scores = bm25Scores;
    if (groups !== undefined) resp.groups = groups;
    if (geoDistancesM !== undefined) resp.geoDistancesM = geoDistancesM;
    return resp;
  } finally {
    releaseInterner(interner);
  }
}

export function decodeExplainResp(payload: Uint8Array): ExplainReport {
  const r = new ByteReader(payload);
  const planKind = r.readU8();
  const hasIdx = r.readU8() !== 0;
  const indexId = hasIdx ? r.readU32Le() : null;
  const indexName = r.readString();
  const recordsScanned = r.readU64Le();
  const resultsReturned = r.readU64Le();
  const rlsFiltered = r.readU64Le();
  const elapsedUs = r.readU64Le();
  const estimatedCost = r.readU64Le();
  return { planKind, indexId, indexName, recordsScanned, resultsReturned, rlsFiltered, elapsedUs, estimatedCost };
}

export function encodeMutateReqInto(w: ByteWriter, requestId: number, env: MutationEnvelope): Uint8Array {
  w.beginFrame();
  w.writeString(env.clientId);
  w.writeString(env.mutationId);
  w.writeU64Le(env.baseRevision ?? 0n);
  if (env.recordGeneration !== undefined && env.recordGeneration !== null) {
    w.writeU8(1);
    w.writeU64Le(env.recordGeneration);
  } else {
    w.writeU8(0);
  }
  w.writeU8(env.op);
  w.writeString(env.path);
  writeValue(w, env.payload ?? ABSENT, env.op === MutationOp.PATCH);
  w.writeU64Le(env.casExpectedRevision ?? 0n);
  w.writeU64Le(env.casExpectedGeneration ?? 0n);
  return w.finishFrame(MsgType.MUTATE_REQ, requestId);
}

export function encodeMutateReq(requestId: number, env: MutationEnvelope): Uint8Array {
  return encodeMutateReqInto(new ByteWriter(256), requestId, env);
}

export function decodeMutationReceipt(payload: Uint8Array): MutationReceipt {
  const r = new ByteReader(payload);
  return {
    revision: r.readU64Le(),
    generation: r.readU64Le(),
    status: r.readU16Le() as ErrorCode,
    result: readValue(r),
  };
}

export function encodeTxReqInto(w: ByteWriter, requestId: number, tx: TxRequest): Uint8Array {
  w.beginFrame();
  w.writeString(tx.clientId);
  w.writeString(tx.mutationId);
  w.writeU64Le(tx.baseRevision ?? 0n);
  w.writeString(tx.partitionId);

  const rs = tx.readSet ?? [];
  w.writeU32Le(rs.length);
  for (let i = 0; i < rs.length; i++) {
    const entry = rs[i];
    w.writeString(entry.path);
    w.writeU64Le(entry.expectedRevision);
    w.writeU64Le(entry.expectedGeneration);
  }

  const rr = tx.rangeReads ?? [];
  w.writeU32Le(rr.length);
  for (let i = 0; i < rr.length; i++) {
    const entry = rr[i];
    w.writeU32Le(entry.indexId);
    w.writeBytes(entry.startKey);
    w.writeBytes(entry.endKey);
    w.writeU64Le(entry.snapshotRevision);
  }

  w.writeU32Le(tx.ops.length);
  for (let i = 0; i < tx.ops.length; i++) {
    const op = tx.ops[i];
    w.writeU8(op.op);
    w.writeString(op.path);
    if (op.recordGeneration !== undefined && op.recordGeneration !== null) {
      w.writeU8(1);
      w.writeU64Le(op.recordGeneration);
    } else {
      w.writeU8(0);
    }
    writeValue(w, op.payload ?? ABSENT, op.op === MutationOp.PATCH);
    w.writeU64Le(op.casExpectedRevision ?? 0n);
    w.writeU64Le(op.casExpectedGeneration ?? 0n);
  }

  return w.finishFrame(MsgType.TX_REQ, requestId);
}

export function encodeTxReq(requestId: number, tx: TxRequest): Uint8Array {
  return encodeTxReqInto(new ByteWriter(512), requestId, tx);
}

export function hasSubscribeQuerySpec(spec?: SubscribeQuerySpec): boolean {
  if (!spec) return false;
  return (
    (spec.filters !== undefined && spec.filters.length > 0) ||
    (spec.orGroups !== undefined && spec.orGroups.length > 0) ||
    (spec.orderBy !== undefined && spec.orderBy.length > 0) ||
    spec.limit !== undefined ||
    spec.fulltext !== undefined ||
    spec.countOnly === true
  );
}

export function encodeSubscribeReqInto(
  w: ByteWriter,
  requestId: number,
  path: string,
  kind: SubscriptionKind,
  cursor?: Cursor,
  querySpec?: SubscribeQuerySpec,
): Uint8Array {
  w.beginFrame();
  w.writeString(path);
  w.writeU8(kind);
  if (cursor) {
    w.writeU8(1);
    writeCursor(w, cursor);
  } else {
    w.writeU8(0);
  }
  // Backwards-compatible trailing extension for Class B/C live query predicates
  if (hasSubscribeQuerySpec(querySpec) && querySpec) {
    w.writeU8(1);
    const filters = querySpec.filters ?? [];
    w.writeU32Le(filters.length);
    for (const f of filters) {
      w.writeString(f.field);
      w.writeU8(f.op);
      writeValue(w, f.value);
    }
    const orderBy = querySpec.orderBy ?? [];
    w.writeU32Le(orderBy.length);
    for (const ob of orderBy) {
      w.writeString(ob.field);
      w.writeU8(ob.direction);
    }
    if (querySpec.limit !== undefined) {
      w.writeU8(1);
      w.writeU32Le(querySpec.limit);
    } else {
      w.writeU8(0);
    }
    const orGroups = querySpec.orGroups ?? [];
    w.writeU32Le(orGroups.length);
    for (const group of orGroups) {
      w.writeU32Le(group.length);
      for (const f of group) {
        w.writeString(f.field);
        w.writeU8(f.op);
        writeValue(w, f.value);
      }
    }
    if (querySpec.fulltext) {
      w.writeU8(1);
      w.writeString(querySpec.fulltext.field);
      w.writeString(querySpec.fulltext.query);
    } else {
      w.writeU8(0);
    }
    // Optional trailing countOnly flag (u8): omitted when false/undefined for backwards compatibility
    if (querySpec.countOnly) {
      w.writeU8(1);
    }
  }
  return w.finishFrame(MsgType.SUBSCRIBE_REQ, requestId);
}

export function encodeSubscribeReq(
  requestId: number,
  path: string,
  kind: SubscriptionKind,
  cursor?: Cursor,
  querySpec?: SubscribeQuerySpec,
): Uint8Array {
  return encodeSubscribeReqInto(new ByteWriter(128), requestId, path, kind, cursor, querySpec);
}

export function decodeSubscribeAck(payload: Uint8Array): SubscribeAck {
  const interner = acquireInterner(payload);
  try {
    const r = new ByteReader(payload, interner);
    const subscriptionId = r.readU64Le();
    const cursor = readCursor(r);
    const snapCount = r.readU32Le();
    r.validateCount(snapCount, 26, 64);
    const snapshot: RecordEnvelope[] = new Array(snapCount);
    for (let i = 0; i < snapCount; i++) {
      snapshot[i] = readRecordEnvelope(r);
    }
    const deltaCount = r.readU32Le();
    r.validateCount(deltaCount, 39, 64);
    const deltas: ChangeEvent[] = new Array(deltaCount);
    for (let i = 0; i < deltaCount; i++) {
      deltas[i] = readChangeEvent(r);
    }
    return { subscriptionId, cursor, snapshot, deltas };
  } finally {
    releaseInterner(interner);
  }
}

export function decodeSubscribeDelta(payload: Uint8Array): SubscribeDelta {
  const interner = acquireInterner(payload);
  try {
    const r = new ByteReader(payload, interner);
    const subscriptionId = r.readU64Le();
    const databaseEpoch = r.readU64Le();
    const securityVersion = r.readU64Le();
    const count = r.readU32Le();
    r.validateCount(count, 39, 64);
    const deltas: ChangeEvent[] = new Array(count);
    for (let i = 0; i < count; i++) {
      deltas[i] = readChangeEvent(r);
    }
    return { subscriptionId, databaseEpoch, securityVersion, deltas };
  } finally {
    releaseInterner(interner);
  }
}

export function decodeSubscribeResync(payload: Uint8Array): SubscribeResync {
  const r = new ByteReader(payload);
  return {
    subscriptionId: r.readU64Le(),
    code: r.readU16Le() as ErrorCode,
    reason: r.readU8() as SubscribeResyncReason,
    message: r.readString(),
  };
}

export function encodeUnsubscribeReqInto(w: ByteWriter, requestId: number, subscriptionId: bigint): Uint8Array {
  w.beginFrame();
  w.writeU64Le(subscriptionId);
  return w.finishFrame(MsgType.UNSUBSCRIBE_REQ, requestId);
}

export function encodeUnsubscribeReq(requestId: number, subscriptionId: bigint): Uint8Array {
  return encodeUnsubscribeReqInto(new ByteWriter(32), requestId, subscriptionId);
}

export function syncCursorValue(value: number | bigint): bigint {
  if ((typeof value !== "bigint" && !Number.isSafeInteger(value)) || value < 0 || value > 0xffffffffffffffffn) {
    throw new ZdbError(ErrorCode.INVALID_ARGUMENT, "Use an unsigned 64-bit bigint or a nonnegative safe integer");
  }
  return BigInt(value);
}

export function validateSyncOrdinal(value: number | undefined): void {
  if (value !== undefined && (!Number.isInteger(value) || value < 0 || value > 0xffffffff)) {
    throw new ZdbError(ErrorCode.INVALID_ARGUMENT, "The change ordinal must be an unsigned 32-bit integer");
  }
}

export function encodeSyncPullReqInto(
  w: ByteWriter,
  requestId: number,
  partitionId: string,
  afterRevision: bigint,
  expectedEpoch?: bigint,
  afterOrdinal?: number,
  generations = false,
): Uint8Array {
  validateSyncOrdinal(afterOrdinal);
  w.beginFrame();
  w.writeString(partitionId);
  w.writeU64Le(syncCursorValue(afterRevision));
  if (expectedEpoch !== undefined) {
    w.writeU8(1);
    w.writeU64Le(syncCursorValue(expectedEpoch));
  } else {
    w.writeU8(0);
  }
  // Backwards-compatible trailing (revision, ordinal) cursor extension: omitted when undefined
  if (afterOrdinal !== undefined) {
    w.writeU8(1);
    w.writeU32Le(afterOrdinal);
  }
  return w.finishFrame(MsgType.SYNC_PULL_REQ, requestId, generations ? 1 : 0);
}

export function encodeSyncPullReq(
  requestId: number,
  partitionId: string,
  afterRevision: bigint,
  expectedEpoch?: bigint,
  afterOrdinal?: number,
  generations = false,
): Uint8Array {
  return encodeSyncPullReqInto(new ByteWriter(80), requestId, partitionId, afterRevision, expectedEpoch, afterOrdinal, generations);
}

export function decodeSyncPullResp(payload: Uint8Array): SyncPullResp {
  const interner = acquireInterner(payload);
  try {
    const r = new ByteReader(payload, interner);
    const databaseEpoch = r.readU64Le();
    const currentRevision = r.readU64Le();
    const gcFloorRevision = r.readU64Le();
    const securityVersion = r.readU64Le();
    const count = r.readU32Le();
    r.validateCount(count, 39, 64);
    const events: ChangeEvent[] = new Array(count);
    for (let i = 0; i < count; i++) {
      events[i] = readChangeEvent(r);
    }
    let hasMore = false;
    let lastOrdinal = 0xffffffff;
    const trailerLength = r.remaining;
    if (trailerLength !== 0) {
      if (trailerLength !== 5 && trailerLength !== 6 && trailerLength !== 6 + 8 * count) throw new ZdbError(ErrorCode.INVALID_ARGUMENT, "Invalid change page trailer length");
      const flag = r.readU8();
      if (flag > 1) throw new ZdbError(ErrorCode.INVALID_ARGUMENT, "Invalid change page flag");
      hasMore = flag === 1;
      lastOrdinal = r.readU32Le();
    }
    const response = { databaseEpoch, currentRevision, gcFloorRevision, securityVersion, events, hasMore, lastOrdinal };
    if (trailerLength > 6) {
      if (r.readU8() !== 2) throw new ZdbError(ErrorCode.INVALID_ARGUMENT, "Invalid change generation tag");
      for (const event of events) {
        const generation = r.readU64Le();
        if (generation !== 0n) event.generation = generation;
      }
    }
    if (trailerLength !== 6) return response;
    if (r.readU8() !== 1 || hasMore || count !== 0 || gcFloorRevision !== 0n) {
      throw new ZdbError(ErrorCode.INVALID_ARGUMENT, "Invalid change page trailer");
    }
    return { ...response, snapshotRequired: true };
  } finally {
    releaseInterner(interner);
  }
}

function resolveVectorMetric(metric: VectorMetricInput | undefined): VectorMetric {
  if (metric === undefined || metric === "cosine") return VectorMetric.COSINE;
  if (metric === "l2") return VectorMetric.L2;
  if (metric === "dot") return VectorMetric.DOT;
  return metric;
}

function resolveFulltextMatchMode(
  mode: FulltextMatchModeInput | undefined,
  defaultMode: FulltextMatchMode,
): FulltextMatchMode {
  if (mode === undefined) return defaultMode;
  if (typeof mode === "number") {
    if (mode === FulltextMatchMode.ALL_TERMS || mode === FulltextMatchMode.ANY_TERM) {
      return mode;
    }
    throw new ZdbError(ErrorCode.INVALID_ARGUMENT, `Unknown fulltext match mode: ${String(mode)}`);
  }
  if (mode === "all" || mode === "all_terms") return FulltextMatchMode.ALL_TERMS;
  if (mode === "any" || mode === "any_term") return FulltextMatchMode.ANY_TERM;
  throw new ZdbError(ErrorCode.INVALID_ARGUMENT, `Unknown fulltext match mode: ${String(mode)}`);
}

export function normalizeAggOp(op: AggOpInput): AggOp {
  if (typeof op === "number") return op;
  switch (op) {
    case "count":
      return AggOp.COUNT;
    case "sum":
      return AggOp.SUM;
    case "avg":
      return AggOp.AVG;
    case "min":
      return AggOp.MIN;
    case "max":
      return AggOp.MAX;
    default:
      throw new Error(`Unknown aggregation operator: ${String(op)}`);
  }
}

function resolveAggOp(op: AggOpInput): AggOp {
  return normalizeAggOp(op);
}

function resolveGeoCurve(curve: GeoCurveInput | undefined): GeoCurve {
  if (curve === undefined || curve === "hilbert64") return GeoCurve.HILBERT64;
  return curve;
}

function resolveIndexKind(kind: IndexDef["kind"]): IndexKind {
  if (kind === undefined || kind === "scalar") return IndexKind.SCALAR;
  if (kind === "composite") return IndexKind.COMPOSITE;
  if (kind === "array_contains") return IndexKind.ARRAY_CONTAINS;
  if (kind === "fulltext") return IndexKind.FULLTEXT;
  if (kind === "vector") return IndexKind.VECTOR;
  if (kind === "geo") return IndexKind.GEO;
  return kind;
}

function resolveIndexState(state: IndexDef["state"]): IndexState {
  if (state === undefined || state === "ready") return IndexState.READY;
  if (state === "building") return IndexState.BUILDING;
  if (state === "dropping") return IndexState.DROPPING;
  return state;
}

export function encodeAdminIndexReqInto(
  w: ByteWriter,
  requestId: number,
  action: 0 | 1 | 2 | 3,
  def: Partial<IndexDef> & { id: number },
): Uint8Array {
  w.beginFrame();
  w.writeU8(action);
  w.writeU32Le(def.id);
  w.writeString(def.name ?? "");
  w.writeString(def.collectionPattern ?? "");
  const kindNum = resolveIndexKind(def.kind);
  w.writeU8(kindNum);
  w.writeU8(resolveIndexState(def.state));
  w.writeU32Le(def.maxArrayIndexElements ?? 64);
  const fields = def.fields ?? [];
  w.writeU32Le(fields.length);
  for (const f of fields) {
    w.writeString(f.name);
    const dir = f.direction === "desc" || f.direction === SortDirection.DESC ? SortDirection.DESC : SortDirection.ASC;
    w.writeU8(dir);
  }
  if (kindNum === IndexKind.VECTOR) {
    w.writeU32Le(def.dimensions ?? 0);
    w.writeU8(resolveVectorMetric(def.metric));
    w.writeU16Le(def.m ?? 16);
    w.writeU16Le(def.efConstruction ?? 100);
  }
  const isGeo = kindNum === IndexKind.GEO;
  const isCollectionGroup = Boolean(def.collectionGroup);
  if (isGeo || isCollectionGroup) {
    let v3Flags = 0;
    if (isGeo) v3Flags |= 0x02;
    if (isCollectionGroup) v3Flags |= 0x04;
    w.writeU8(v3Flags);
    if (isGeo) {
      const minLevel = def.geoMinLevel ?? 4;
      const maxLevel = def.geoMaxLevel ?? 20;
      if (
        !Number.isInteger(minLevel) ||
        minLevel < 1 ||
        minLevel > 30 ||
        !Number.isInteger(maxLevel) ||
        maxLevel < 1 ||
        maxLevel > 30 ||
        minLevel > maxLevel
      ) {
        throw new ZdbError(
          ErrorCode.INVALID_ARGUMENT,
          `Invalid geo index levels: geoMinLevel=${String(minLevel)}, geoMaxLevel=${String(maxLevel)} (must be integers in 1..30 with min <= max)`,
        );
      }
      w.writeU8(resolveGeoCurve(def.geoCurve));
      w.writeU8(minLevel);
      w.writeU8(maxLevel);
    }
  }
  return w.finishFrame(MsgType.ADMIN_INDEX_REQ, requestId);
}

export function encodeAdminIndexReq(
  requestId: number,
  action: 0 | 1 | 2 | 3,
  def: Partial<IndexDef> & { id: number },
): Uint8Array {
  return encodeAdminIndexReqInto(new ByteWriter(160), requestId, action, def);
}

export function decodeAdminIndexResp(payload: Uint8Array): IndexDef[] {
  const r = new ByteReader(payload);
  r.readU8(); // ok byte
  const count = r.readU32Le();
  r.validateCount(count, 18, 48);
  const out: IndexDef[] = new Array(count);
  for (let i = 0; i < count; i++) {
    r.chargeNodes(1);
    const id = r.readU32Le();
    const name = r.readString();
    const collectionPattern = r.readString();
    const kind = r.readU8() as IndexKind;
    const state = r.readU8() as IndexState;
    const fcount = r.readU32Le();
    r.validateCount(fcount, 5, 24);
    const fields: Array<{ name: string; direction: SortDirection }> = new Array(fcount);
    for (let j = 0; j < fcount; j++) {
      r.chargeNodes(1);
      fields[j] = { name: r.readString(), direction: r.readU8() as SortDirection };
    }
    out[i] = { id, name, collectionPattern, kind, state, fields };
  }
  if (r.remaining > 0) {
    const extVersion = r.readU8();
    if (extVersion === 0x01) {
      for (let i = 0; i < count; i++) {
        const metaFlags = r.readU8();
        const def = out[i];
        if ((metaFlags & 0x01) !== 0) {
          def.dimensions = r.readU32Le();
          def.metric = r.readU8() as VectorMetric;
          def.m = r.readU16Le();
          def.efConstruction = r.readU16Le();
        }
        if ((metaFlags & 0x02) !== 0) {
          def.geoCurve = r.readU8() as GeoCurve;
          def.geoMinLevel = r.readU8();
          def.geoMaxLevel = r.readU8();
        }
        def.collectionGroup = (metaFlags & 0x04) !== 0;
      }
    }
  }
  return out;
}

export function parseResponseFrame<T>(
  frameBytes: Uint8Array,
  expectedType: MsgType,
  decoder: (payload: Uint8Array) => T,
): T {
  const { header, payload } = decodeFrame(frameBytes);
  if (header.msgType === MsgType.ERROR_RESP) {
    throw decodeErrorResp(payload);
  }
  if (header.msgType !== expectedType) {
    throw new ZdbError(ErrorCode.INTERNAL_ERROR, `Unexpected response msgType ${header.msgType}, expected ${expectedType}`);
  }
  return decoder(payload);
}

export function normalizeFilterOp(op: FilterOp | string): FilterOp {
  if (typeof op === "number") return op;
  switch (op) {
    case "==":
      return FilterOp.EQ;
    case "!=":
      return FilterOp.NE;
    case "<":
      return FilterOp.LT;
    case "<=":
      return FilterOp.LE;
    case ">":
      return FilterOp.GT;
    case ">=":
      return FilterOp.GE;
    case "in":
      return FilterOp.IN;
    case "array-contains":
    case "array_contains":
      return FilterOp.ARRAY_CONTAINS;
    case "startsWith":
    case "starts_with":
      return FilterOp.STARTS_WITH;
    case "array-contains-any":
    case "array_contains_any":
      return FilterOp.ARRAY_CONTAINS_ANY;
    case "not-in":
    case "not_in":
      return FilterOp.NOT_IN;
    case "exists":
      return FilterOp.EXISTS;
    default:
      throw new Error(`Unknown filter operator: ${op}`);
  }
}

export function normalizeSortDirection(dir: SortDirection | "asc" | "desc"): SortDirection {
  if (typeof dir === "number") return dir;
  return dir === "desc" ? SortDirection.DESC : SortDirection.ASC;
}
