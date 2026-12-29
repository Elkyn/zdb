import {
  ABSENT,
  ErrorCode,
  MutationOp,
  SortDirection,
  ValueTag,
  ZdbError,
  defineOwnField,
  isZdbRef,
  isZdbTimestamp,
  zdbRef,
  zdbTimestamp,
  type MutationEnvelope,
  type QueryRequest,
  type RecordEnvelope,
  type ZdbValue,
} from "../types.ts";
import {
  MAX_DECODED_BYTES,
  MAX_DECODE_NODES,
  MAX_DEPTH,
  MAX_FRAME_BYTES,
} from "../wire.ts";
import type { BoundaryRuleDef } from "./cache.ts";

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true });

export interface WasmExports {
  memory: WebAssembly.Memory;
  zdb_wasm_alloc(len: number): number;
  zdb_wasm_free(ptr: number, len: number): void;
  zdb_wasm_version(): number;
  zdb_wasm_value_compare(inPtr: number, inLen: number): bigint;
  zdb_wasm_bucket_fnv1a(inPtr: number, inLen: number): bigint;
  zdb_wasm_eval_query(inPtr: number, inLen: number): bigint;
  zdb_wasm_reconcile_overlay(inPtr: number, inLen: number): bigint;
  zdb_wasm_encode_storage_key(inPtr: number, inLen: number): bigint;
}

class BinaryWriter {
  private buf: Uint8Array;
  private view: DataView;
  private pos = 0;

  constructor(cap = 256) {
    this.buf = new Uint8Array(cap);
    this.view = new DataView(this.buf.buffer);
  }

  private ensure(extra: number): void {
    const needed = this.pos + extra;
    if (needed <= this.buf.length) return;
    let nextCap = this.buf.length * 2;
    while (nextCap < needed) nextCap *= 2;
    const next = new Uint8Array(nextCap);
    next.set(this.buf.subarray(0, this.pos));
    this.buf = next;
    this.view = new DataView(this.buf.buffer);
  }

  writeU8(v: number): void {
    this.ensure(1);
    this.buf[this.pos++] = v & 0xff;
  }

  writeU16Le(v: number): void {
    this.ensure(2);
    this.view.setUint16(this.pos, v, true);
    this.pos += 2;
  }

  writeU32Le(v: number): void {
    this.ensure(4);
    this.view.setUint32(this.pos, v >>> 0, true);
    this.pos += 4;
  }

  writeU64Le(v: bigint): void {
    this.ensure(8);
    this.view.setBigUint64(this.pos, BigInt.asUintN(64, v), true);
    this.pos += 8;
  }

  writeI64Le(v: bigint): void {
    this.ensure(8);
    this.view.setBigInt64(this.pos, BigInt.asIntN(64, v), true);
    this.pos += 8;
  }

  writeF64Le(v: number): void {
    this.ensure(8);
    this.view.setFloat64(this.pos, v, true);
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
    this.writeBytes(textEncoder.encode(str));
  }

  finish(): Uint8Array {
    return this.buf.slice(0, this.pos);
  }
}

class BinaryReader {
  private readonly buf: Uint8Array;
  private readonly view: DataView;
  pos = 0;
  private nodes = 0;
  private decodedBytes = 0;

  constructor(buf: Uint8Array) {
    if (buf.length > MAX_FRAME_BYTES) {
      throw new ZdbError(
        ErrorCode.INVALID_ARGUMENT,
        `WASM payload exceeds MAX_FRAME_BYTES (${buf.length} > ${MAX_FRAME_BYTES})`,
      );
    }
    this.buf = buf;
    this.view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  }

  get remaining(): number {
    return this.buf.length - this.pos;
  }

  chargeNodes(n: number): void {
    if (n < 0 || n > MAX_DECODE_NODES - this.nodes) {
      throw new ZdbError(ErrorCode.INVALID_ARGUMENT, `WASM decode node budget exceeded (${MAX_DECODE_NODES})`);
    }
    this.nodes += n;
  }

  chargeBytes(n: number): void {
    if (n < 0 || n > MAX_DECODED_BYTES - this.decodedBytes) {
      throw new ZdbError(ErrorCode.INVALID_ARGUMENT, `WASM decode byte budget exceeded (${MAX_DECODED_BYTES})`);
    }
    this.decodedBytes += n;
  }

  validateCount(count: number, minElemBytes: number, estDecodedElemBytes = 16): void {
    if (!Number.isSafeInteger(count) || count < 0) {
      throw new ZdbError(ErrorCode.INVALID_ARGUMENT, `Invalid collection count: ${count}`);
    }
    if (count > Math.floor(this.remaining / minElemBytes)) {
      throw new ZdbError(ErrorCode.INVALID_ARGUMENT, `Collection count ${count} exceeds remaining bytes`);
    }
    if (count > MAX_DECODE_NODES - this.nodes) {
      throw new ZdbError(ErrorCode.INVALID_ARGUMENT, `Collection count ${count} exceeds MAX_DECODE_NODES`);
    }
    if (count * estDecodedElemBytes > MAX_DECODED_BYTES - this.decodedBytes) {
      throw new ZdbError(ErrorCode.INVALID_ARGUMENT, `Collection count ${count} exceeds MAX_DECODED_BYTES`);
    }
  }

  private need(n: number): void {
    if (n < 0 || n > this.buf.length - this.pos) {
      throw new ZdbError(
        ErrorCode.INVALID_ARGUMENT,
        `Unexpected EOF at ${this.pos} (need ${n}, remaining ${this.remaining})`,
      );
    }
  }

  readU8(): number {
    this.need(1);
    return this.buf[this.pos++];
  }

  readU16Le(): number {
    this.need(2);
    const v = this.view.getUint16(this.pos, true);
    this.pos += 2;
    return v;
  }

  readU32Le(): number {
    this.need(4);
    const v = this.view.getUint32(this.pos, true);
    this.pos += 4;
    return v;
  }

  readI32Le(): number {
    this.need(4);
    const v = this.view.getInt32(this.pos, true);
    this.pos += 4;
    return v;
  }

  readU64Le(): bigint {
    this.need(8);
    const v = this.view.getBigUint64(this.pos, true);
    this.pos += 8;
    return v;
  }

  readI64Le(): bigint {
    this.need(8);
    const v = this.view.getBigInt64(this.pos, true);
    this.pos += 8;
    return v;
  }

  readF64Le(): number {
    this.need(8);
    const v = this.view.getFloat64(this.pos, true);
    this.pos += 8;
    return v;
  }

  readBytes(): Uint8Array {
    const len = this.readU32Le();
    this.need(len);
    this.chargeBytes(len + 16);
    const out = this.buf.slice(this.pos, this.pos + len);
    this.pos += len;
    return out;
  }

  readString(): string {
    const len = this.readU32Le();
    this.need(len);
    this.chargeBytes(len * 2 + 16);
    const slice = this.buf.subarray(this.pos, this.pos + len);
    this.pos += len;
    return textDecoder.decode(slice);
  }

  readRest(): Uint8Array {
    const out = this.buf.slice(this.pos);
    this.pos = this.buf.length;
    return out;
  }
}

function compareBytesLex(a: Uint8Array, b: Uint8Array): number {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) {
    if (a[i] < b[i]) return -1;
    if (a[i] > b[i]) return 1;
  }
  return a.length < b.length ? -1 : a.length > b.length ? 1 : 0;
}

function writeWireValue(w: BinaryWriter, val: ZdbValue, allowTopLevelAbsent = false): void {
  if (val === ABSENT || val === undefined) {
    w.writeU8(ValueTag.ABSENT);
    return;
  }
  if (val === null) {
    w.writeU8(ValueTag.NULL);
    return;
  }
  if (typeof val === "boolean") {
    w.writeU8(ValueTag.BOOLEAN);
    w.writeU8(val ? 1 : 0);
    return;
  }
  if (typeof val === "bigint") {
    w.writeU8(ValueTag.INT64);
    w.writeI64Le(val);
    return;
  }
  if (typeof val === "number") {
    w.writeU8(ValueTag.FLOAT64);
    w.writeF64Le(val);
    return;
  }
  if (isZdbTimestamp(val)) {
    w.writeU8(ValueTag.TIMESTAMP);
    w.writeI64Le(val.micros);
    return;
  }
  if (typeof val === "string") {
    w.writeU8(ValueTag.STRING);
    w.writeString(val);
    return;
  }
  if (val instanceof Uint8Array) {
    w.writeU8(ValueTag.BYTES);
    w.writeBytes(val);
    return;
  }
  if (isZdbRef(val)) {
    w.writeU8(ValueTag.REFERENCE);
    w.writeString(val.path);
    return;
  }
  if (Array.isArray(val)) {
    w.writeU8(ValueTag.ARRAY);
    w.writeU32Le(val.length);
    for (const item of val) writeWireValue(w, item, false);
    return;
  }
  if (typeof val === "object") {
    const entries: Array<{ kb: Uint8Array; v: ZdbValue }> = [];
    for (const [k, v] of Object.entries(val)) {
      if (v === undefined) continue;
      if (!allowTopLevelAbsent && v === ABSENT) continue;
      entries.push({ kb: textEncoder.encode(k), v: v as ZdbValue });
    }
    entries.sort((a, b) => compareBytesLex(a.kb, b.kb));
    w.writeU8(ValueTag.OBJECT);
    w.writeU32Le(entries.length);
    for (const e of entries) {
      w.writeBytes(e.kb);
      writeWireValue(w, e.v, false);
    }
    return;
  }
  throw new Error(`Unsupported ZdbValue: ${String(val)}`);
}

function readWireValue(r: BinaryReader, depth = 0): ZdbValue {
  if (depth > MAX_DEPTH) {
    throw new ZdbError(ErrorCode.INVALID_ARGUMENT, `Wire value nesting depth exceeded (max ${MAX_DEPTH})`);
  }
  r.chargeNodes(1);
  r.chargeBytes(16);
  const tag = r.readU8();
  switch (tag) {
    case ValueTag.ABSENT:
      return ABSENT;
    case ValueTag.NULL:
      return null;
    case ValueTag.BOOLEAN:
      return r.readU8() !== 0;
    case ValueTag.INT64:
      return r.readI64Le();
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
      for (let i = 0; i < len; i++) arr[i] = readWireValue(r, depth + 1);
      return arr;
    }
    case ValueTag.OBJECT: {
      const len = r.readU32Le();
      r.validateCount(len, 5, 32);
      const obj: Record<string, ZdbValue> = {};
      for (let i = 0; i < len; i++) {
        const k = r.readString();
        defineOwnField(obj, k, readWireValue(r, depth + 1));
      }
      return obj;
    }
    default:
      throw new ZdbError(ErrorCode.INVALID_ARGUMENT, `Invalid ZdbValue tag: ${tag}`);
  }
}

export function encodeRecordBatchBinary(records: readonly RecordEnvelope[]): Uint8Array {
  const w = new BinaryWriter(256);
  writeRecordBatch(w, records);
  return w.finish();
}

function writeRecordBatch(w: BinaryWriter, records: readonly RecordEnvelope[]): void {
  w.writeU32Le(records.length);
  for (const rec of records) {
    w.writeString(rec.partitionId);
    w.writeString(rec.path);
    w.writeU64Le(rec.revision);
    w.writeU64Le(rec.generation);
    w.writeU8(rec.deleted ? 1 : 0);
    writeWireValue(w, rec.payload);
  }
}

function readRecordBatch(r: BinaryReader): RecordEnvelope[] {
  const count = r.readU32Le();
  r.validateCount(count, 26, 64);
  const out: RecordEnvelope[] = [];
  for (let i = 0; i < count; i++) {
    r.chargeNodes(1);
    const partitionId = r.readString();
    const path = r.readString();
    const revision = r.readU64Le();
    const generation = r.readU64Le();
    const deleted = r.readU8() !== 0;
    const payload = readWireValue(r, 0);
    out.push({ partitionId, path, revision, generation, deleted, payload });
  }
  return out;
}

export function encodeValueCompareInput(a: ZdbValue, b: ZdbValue): Uint8Array {
  const w = new BinaryWriter(64);
  writeWireValue(w, a);
  writeWireValue(w, b);
  return w.finish();
}

export function decodeValueCompareOutput(payload: Uint8Array): -1 | 0 | 1 {
  const r = new BinaryReader(payload);
  const cmp = r.readI32Le();
  return (cmp < 0 ? -1 : cmp > 0 ? 1 : 0) as -1 | 0 | 1;
}

export function encodeBucketFnv1aInput(id: string | Uint8Array, numBuckets: number): Uint8Array {
  const idBytes = typeof id === "string" ? textEncoder.encode(id) : id;
  const w = new BinaryWriter(8 + idBytes.length);
  w.writeU32Le(numBuckets);
  w.writeBytes(idBytes);
  return w.finish();
}

export function decodeBucketFnv1aOutput(payload: Uint8Array): { hash: bigint; bucket: number } {
  const r = new BinaryReader(payload);
  return {
    hash: r.readU64Le(),
    bucket: r.readU32Le(),
  };
}

export function encodeEvalQueryInput(req: QueryRequest, records: readonly RecordEnvelope[]): Uint8Array {
  const w = new BinaryWriter(512);
  w.writeString(req.path);
  w.writeU8(req.shallow ? 1 : 0);
  if (req.depth !== undefined) {
    w.writeU8(1);
    w.writeU16Le(req.depth);
  } else {
    w.writeU8(0);
  }
  w.writeU8(req.countOnly ? 1 : 0);
  if (req.limit !== undefined) {
    w.writeU8(1);
    w.writeU32Le(req.limit);
  } else {
    w.writeU8(0);
  }

  const filters = req.filters ?? [];
  w.writeU32Le(filters.length);
  for (const f of filters) {
    w.writeString(f.field);
    w.writeU8(f.op);
    writeWireValue(w, f.value);
  }

  const orderBy = req.orderBy ?? [];
  w.writeU32Le(orderBy.length);
  for (const ob of orderBy) {
    w.writeString(ob.field);
    w.writeU8(ob.direction);
  }

  const proj = req.projection ?? [];
  w.writeU32Le(proj.length);
  for (const p of proj) {
    w.writeString(p);
  }

  writeRecordBatch(w, records);
  return w.finish();
}

export function decodeEvalQueryOutput(payload: Uint8Array): { count: number; items: RecordEnvelope[] } {
  const r = new BinaryReader(payload);
  const count = r.readU32Le();
  const items = readRecordBatch(r);
  return { count, items };
}

export function encodeReconcileOverlayInput(
  records: readonly RecordEnvelope[],
  outbox: readonly MutationEnvelope[],
  boundaryRules: readonly BoundaryRuleDef[] = [],
): Uint8Array {
  const w = new BinaryWriter(512);
  writeRecordBatch(w, records);

  w.writeU32Le(boundaryRules.length);
  for (const rule of boundaryRules) {
    w.writeString(rule.pattern);
    w.writeString(rule.partitionSource);
    w.writeU8(rule.partitionIsLiteral ? 1 : 0);
    if (rule.bucketVar) {
      w.writeU8(1);
      w.writeString(rule.bucketVar);
      w.writeU32Le(rule.bucketCount ?? 0);
    } else {
      w.writeU8(0);
    }
  }

  w.writeU32Le(outbox.length);
  for (const env of outbox) {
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
    writeWireValue(w, env.payload ?? ABSENT, env.op === MutationOp.PATCH);
    w.writeU64Le(env.casExpectedRevision ?? 0n);
    w.writeU64Le(env.casExpectedGeneration ?? 0n);
  }

  return w.finish();
}

export function decodeReconcileOverlayOutput(
  payload: Uint8Array,
): { records: RecordEnvelope[]; opStatuses: ErrorCode[] } {
  const r = new BinaryReader(payload);
  const records = readRecordBatch(r);
  const opCount = r.readU32Le();
  const opStatuses: ErrorCode[] = [];
  for (let i = 0; i < opCount; i++) {
    opStatuses.push(r.readU16Le() as ErrorCode);
  }
  return { records, opStatuses };
}

export type StorageKeyEncodeInput =
  | { mode: "value"; value: ZdbValue; direction?: SortDirection }
  | { mode: "record"; partitionId: string; path: string }
  | {
      mode: "index";
      partitionId: string;
      indexId: number;
      components: Array<{ value: ZdbValue; direction?: SortDirection }>;
      path: string;
    };

export function encodeStorageKeyInput(req: StorageKeyEncodeInput): Uint8Array {
  const w = new BinaryWriter(128);
  switch (req.mode) {
    case "value":
      w.writeU8(0);
      w.writeU8(req.direction ?? SortDirection.ASC);
      writeWireValue(w, req.value);
      break;
    case "record":
      w.writeU8(1);
      w.writeString(req.partitionId);
      w.writeString(req.path);
      break;
    case "index":
      w.writeU8(2);
      w.writeString(req.partitionId);
      w.writeU32Le(req.indexId);
      w.writeU32Le(req.components.length);
      for (const comp of req.components) {
        w.writeU8(comp.direction ?? SortDirection.ASC);
        writeWireValue(w, comp.value);
      }
      w.writeString(req.path);
      break;
  }
  return w.finish();
}

export interface LoadWasmOptions {
  wasmBytes?: Uint8Array | ArrayBuffer;
  wasmPath?: string;
  wasmUrl?: string | URL;
}

async function resolveDefaultWasmBytes(opts: LoadWasmOptions): Promise<Uint8Array> {
  if (opts.wasmBytes) {
    return opts.wasmBytes instanceof Uint8Array ? opts.wasmBytes : new Uint8Array(opts.wasmBytes);
  }

  const hasProcess = typeof process !== "undefined" && Boolean(process.versions?.node);
  if (hasProcess && !opts.wasmUrl) {
    const fs = await import("node:fs/promises");
    const pathMod = await import("node:path");
    const { fileURLToPath } = await import("node:url");
    if (opts.wasmPath) {
      return new Uint8Array(await fs.readFile(opts.wasmPath));
    }
    const here = pathMod.dirname(fileURLToPath(import.meta.url));
    const defaultPath = pathMod.resolve(here, "../../../../zig-out/bin/zdb_wasm.wasm");
    return new Uint8Array(await fs.readFile(defaultPath));
  }

  const url = opts.wasmUrl ?? new URL("../../../../zig-out/bin/zdb_wasm.wasm", import.meta.url);
  const resp = await fetch(url);
  if (!resp.ok) {
    throw new Error(`Failed to fetch ZDB WASM module (${resp.status}): ${String(url)}`);
  }
  return new Uint8Array(await resp.arrayBuffer());
}

export class ZdbWasmModule {
  readonly exports: WasmExports;

  private constructor(exports: WasmExports) {
    this.exports = exports;
  }

  static async load(opts: LoadWasmOptions = {}): Promise<ZdbWasmModule> {
    const bytes = await resolveDefaultWasmBytes(opts);
    const { instance } = await WebAssembly.instantiate(bytes.buffer as ArrayBuffer, {});
    const exports = instance.exports as unknown as WasmExports;
    return new ZdbWasmModule(exports);
  }

  version(): number {
    return this.exports.zdb_wasm_version();
  }

  callRaw(fn: (inPtr: number, inLen: number) => bigint, input: Uint8Array): Uint8Array {
    let inPtr = 0;
    if (input.length > 0) {
      inPtr = this.exports.zdb_wasm_alloc(input.length);
      if (inPtr === 0) {
        throw new ZdbError(ErrorCode.INTERNAL_ERROR, "zdb_wasm_alloc failed");
      }
      new Uint8Array(this.exports.memory.buffer, inPtr, input.length).set(input);
    }

    let outPtr = 0;
    let outLen = 0;
    try {
      const packed = fn(inPtr, input.length);
      if (packed === 0n) {
        throw new ZdbError(ErrorCode.INTERNAL_ERROR, "zdb_wasm returned null packed result");
      }
      outPtr = Number((packed >> 32n) & 0xffffffffn);
      outLen = Number(packed & 0xffffffffn);
      const copy = new Uint8Array(this.exports.memory.buffer, outPtr, outLen).slice();
      if (copy.length < 4) {
        throw new ZdbError(ErrorCode.INTERNAL_ERROR, "Truncated WASM FFI result");
      }
      const view = new DataView(copy.buffer, copy.byteOffset, copy.byteLength);
      const status = view.getUint32(0, true) as ErrorCode;
      const payload = copy.subarray(4);
      if (status !== ErrorCode.OK) {
        const msg = textDecoder.decode(payload);
        throw new ZdbError(status, msg || `WASM error code ${status}`);
      }
      return payload;
    } finally {
      if (inPtr !== 0 && input.length > 0) {
        this.exports.zdb_wasm_free(inPtr, input.length);
      }
      if (outPtr !== 0 && outLen > 0) {
        this.exports.zdb_wasm_free(outPtr, outLen);
      }
    }
  }

  valueCompare(a: ZdbValue, b: ZdbValue): -1 | 0 | 1 {
    const out = this.callRaw(
      (p, l) => this.exports.zdb_wasm_value_compare(p, l),
      encodeValueCompareInput(a, b),
    );
    return decodeValueCompareOutput(out);
  }

  bucketFnv1a(id: string | Uint8Array, numBuckets: number): { hash: bigint; bucket: number } {
    const out = this.callRaw(
      (p, l) => this.exports.zdb_wasm_bucket_fnv1a(p, l),
      encodeBucketFnv1aInput(id, numBuckets),
    );
    return decodeBucketFnv1aOutput(out);
  }

  evalQuery(req: QueryRequest, records: readonly RecordEnvelope[]): { count: number; items: RecordEnvelope[] } {
    const out = this.callRaw(
      (p, l) => this.exports.zdb_wasm_eval_query(p, l),
      encodeEvalQueryInput(req, records),
    );
    return decodeEvalQueryOutput(out);
  }

  reconcileOverlay(
    records: readonly RecordEnvelope[],
    outbox: readonly MutationEnvelope[],
    boundaryRules: readonly BoundaryRuleDef[] = [],
  ): { records: RecordEnvelope[]; opStatuses: ErrorCode[] } {
    const out = this.callRaw(
      (p, l) => this.exports.zdb_wasm_reconcile_overlay(p, l),
      encodeReconcileOverlayInput(records, outbox, boundaryRules),
    );
    return decodeReconcileOverlayOutput(out);
  }

  encodeStorageKey(req: StorageKeyEncodeInput): Uint8Array {
    return this.callRaw(
      (p, l) => this.exports.zdb_wasm_encode_storage_key(p, l),
      encodeStorageKeyInput(req),
    );
  }
}

// --- Transferable ArrayBuffer Worker Bridge ---

export const WasmWorkerOp = {
  VERSION: 1,
  VALUE_COMPARE: 2,
  BUCKET_FNV1A: 3,
  EVAL_QUERY: 4,
  RECONCILE_OVERLAY: 5,
  ENCODE_STORAGE_KEY: 6,
} as const;
export type WasmWorkerOp = (typeof WasmWorkerOp)[keyof typeof WasmWorkerOp];

export interface TransferableWorkerLike {
  postMessage(message: ArrayBuffer, transfer?: ArrayBuffer[]): void;
  onmessage: ((ev: { data: ArrayBuffer }) => void) | null;
  onerror?: ((ev: unknown) => void) | null;
  addEventListener?(type: "message" | "error", listener: (ev: { data: ArrayBuffer }) => void): void;
  removeEventListener?(type: "message" | "error", listener: (ev: { data: ArrayBuffer }) => void): void;
  terminate?(): Promise<number> | void;
}

export function encodeWorkerCommand(cmdId: number, op: WasmWorkerOp, payload: Uint8Array): ArrayBuffer {
  const buf = new ArrayBuffer(5 + payload.length);
  const view = new DataView(buf);
  view.setUint32(0, cmdId >>> 0, true);
  view.setUint8(4, op);
  if (payload.length > 0) {
    new Uint8Array(buf, 5).set(payload);
  }
  return buf;
}

export function decodeWorkerCommand(buf: ArrayBuffer): { cmdId: number; op: WasmWorkerOp; payload: Uint8Array } {
  if (buf.byteLength < 5) {
    throw new Error("Invalid worker command frame");
  }
  const view = new DataView(buf);
  return {
    cmdId: view.getUint32(0, true),
    op: view.getUint8(4) as WasmWorkerOp,
    payload: new Uint8Array(buf, 5),
  };
}

export function encodeWorkerResponse(cmdId: number, ok: boolean, payload: Uint8Array): ArrayBuffer {
  const buf = new ArrayBuffer(5 + payload.length);
  const view = new DataView(buf);
  view.setUint32(0, cmdId >>> 0, true);
  view.setUint8(4, ok ? 1 : 0);
  if (payload.length > 0) {
    new Uint8Array(buf, 5).set(payload);
  }
  return buf;
}

export function decodeWorkerResponse(buf: ArrayBuffer): { cmdId: number; ok: boolean; payload: Uint8Array } {
  if (buf.byteLength < 5) {
    throw new Error("Invalid worker response frame");
  }
  const view = new DataView(buf);
  return {
    cmdId: view.getUint32(0, true),
    ok: view.getUint8(4) !== 0,
    payload: new Uint8Array(buf, 5),
  };
}

export function executeWorkerOpOnModule(
  mod: ZdbWasmModule,
  op: WasmWorkerOp,
  payload: Uint8Array,
): Uint8Array {
  switch (op) {
    case WasmWorkerOp.VERSION: {
      const out = new Uint8Array(4);
      new DataView(out.buffer).setUint32(0, mod.version(), true);
      return out;
    }
    case WasmWorkerOp.VALUE_COMPARE:
      return mod.callRaw((p, l) => mod.exports.zdb_wasm_value_compare(p, l), payload);
    case WasmWorkerOp.BUCKET_FNV1A:
      return mod.callRaw((p, l) => mod.exports.zdb_wasm_bucket_fnv1a(p, l), payload);
    case WasmWorkerOp.EVAL_QUERY:
      return mod.callRaw((p, l) => mod.exports.zdb_wasm_eval_query(p, l), payload);
    case WasmWorkerOp.RECONCILE_OVERLAY:
      return mod.callRaw((p, l) => mod.exports.zdb_wasm_reconcile_overlay(p, l), payload);
    case WasmWorkerOp.ENCODE_STORAGE_KEY:
      return mod.callRaw((p, l) => mod.exports.zdb_wasm_encode_storage_key(p, l), payload);
    default:
      throw new ZdbError(ErrorCode.INVALID_ARGUMENT, `Unknown WasmWorkerOp: ${String(op)}`);
  }
}

export interface WasmWorkerClientOptions extends LoadWasmOptions {
  worker?: TransferableWorkerLike;
  useWebWorker?: boolean;
}

export class WasmWorkerClient {
  private worker: TransferableWorkerLike | null = null;
  private fallbackModule: ZdbWasmModule | null = null;
  private readonly loadOpts: LoadWasmOptions;
  private readonly pending = new Map<
    number,
    { resolve: (payload: Uint8Array) => void; reject: (err: Error) => void }
  >();
  private nextCmdId = 1;
  private initPromise: Promise<void> | null = null;

  constructor(opts: WasmWorkerClientOptions = {}) {
    this.loadOpts = opts;
    if (opts.worker) {
      this.attachWorker(opts.worker);
    } else if (opts.useWebWorker && typeof (globalThis as { Worker?: unknown }).Worker === "function") {
      const WorkerCtor = (
        globalThis as unknown as {
          Worker: new (url: URL, opts: { type: "module" }) => TransferableWorkerLike;
        }
      ).Worker;
      const w = new WorkerCtor(new URL("./worker.ts", import.meta.url), { type: "module" });
      this.attachWorker(w);
    }
  }

  private attachWorker(w: TransferableWorkerLike): void {
    this.worker = w;
    const onMsg = (ev: { data: ArrayBuffer }) => {
      const { cmdId, ok, payload } = decodeWorkerResponse(ev.data);
      const waiter = this.pending.get(cmdId);
      if (!waiter) return;
      this.pending.delete(cmdId);
      if (ok) {
        waiter.resolve(payload);
      } else {
        let code: ErrorCode = ErrorCode.INTERNAL_ERROR;
        let msg = "";
        if (payload.length >= 4) {
          code = new DataView(payload.buffer, payload.byteOffset, 4).getUint32(0, true) as ErrorCode;
          msg = textDecoder.decode(payload.subarray(4));
        } else {
          msg = textDecoder.decode(payload);
        }
        waiter.reject(new ZdbError(code, msg || "Worker WASM call failed"));
      }
    };
    if (w.addEventListener) {
      w.addEventListener("message", onMsg);
    } else {
      w.onmessage = onMsg;
    }
  }

  private async ensureReady(): Promise<void> {
    if (this.worker) return;
    if (!this.initPromise) {
      this.initPromise = ZdbWasmModule.load(this.loadOpts).then((m) => {
        this.fallbackModule = m;
      });
    }
    await this.initPromise;
  }

  isUsingWorker(): boolean {
    return this.worker !== null;
  }

  async dispatchCommand(
    op: WasmWorkerOp,
    payload: Uint8Array,
  ): Promise<{ response: Uint8Array; transferred: boolean }> {
    await this.ensureReady();
    if (this.worker) {
      const cmdId = this.nextCmdId++;
      const cmdBuf = encodeWorkerCommand(cmdId, op, payload);
      const respPromise = new Promise<Uint8Array>((resolve, reject) => {
        this.pending.set(cmdId, { resolve, reject });
      });
      this.worker.postMessage(cmdBuf, [cmdBuf]);
      const transferred = cmdBuf.byteLength === 0;
      const response = await respPromise;
      return { response, transferred };
    }

    if (!this.fallbackModule) {
      throw new Error("WASM module not initialized");
    }
    const response = executeWorkerOpOnModule(this.fallbackModule, op, payload);
    return { response, transferred: false };
  }

  async version(): Promise<number> {
    const { response } = await this.dispatchCommand(WasmWorkerOp.VERSION, new Uint8Array(0));
    return new DataView(response.buffer, response.byteOffset, response.byteLength).getUint32(0, true);
  }

  async valueCompare(a: ZdbValue, b: ZdbValue): Promise<-1 | 0 | 1> {
    const { response } = await this.dispatchCommand(
      WasmWorkerOp.VALUE_COMPARE,
      encodeValueCompareInput(a, b),
    );
    return decodeValueCompareOutput(response);
  }

  async bucketFnv1a(id: string | Uint8Array, numBuckets: number): Promise<{ hash: bigint; bucket: number }> {
    const { response } = await this.dispatchCommand(
      WasmWorkerOp.BUCKET_FNV1A,
      encodeBucketFnv1aInput(id, numBuckets),
    );
    return decodeBucketFnv1aOutput(response);
  }

  async evalQuery(
    req: QueryRequest,
    records: readonly RecordEnvelope[],
  ): Promise<{ count: number; items: RecordEnvelope[] }> {
    const { response } = await this.dispatchCommand(
      WasmWorkerOp.EVAL_QUERY,
      encodeEvalQueryInput(req, records),
    );
    return decodeEvalQueryOutput(response);
  }

  async reconcileOverlay(
    records: readonly RecordEnvelope[],
    outbox: readonly MutationEnvelope[],
    boundaryRules: readonly BoundaryRuleDef[] = [],
  ): Promise<{ records: RecordEnvelope[]; opStatuses: ErrorCode[] }> {
    const { response } = await this.dispatchCommand(
      WasmWorkerOp.RECONCILE_OVERLAY,
      encodeReconcileOverlayInput(records, outbox, boundaryRules),
    );
    return decodeReconcileOverlayOutput(response);
  }

  async encodeStorageKey(req: StorageKeyEncodeInput): Promise<Uint8Array> {
    const { response } = await this.dispatchCommand(
      WasmWorkerOp.ENCODE_STORAGE_KEY,
      encodeStorageKeyInput(req),
    );
    return response;
  }

  async close(): Promise<void> {
    for (const [, waiter] of this.pending) {
      waiter.reject(new Error("WasmWorkerClient closed"));
    }
    this.pending.clear();
    if (this.worker?.terminate) {
      await this.worker.terminate();
    }
    this.worker = null;
  }
}
