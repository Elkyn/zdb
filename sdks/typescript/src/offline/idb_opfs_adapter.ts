import {
  ABSENT,
  defineOwnField,
  hasOwn,
  isZdbFloat64,
  isZdbInt64,
  zdbFloat64,
  zdbInt64,
  zdbRef,
  zdbTimestamp,
  isZdbRef,
  isZdbTimestamp,
  type ZdbValue,
} from "../types.ts";
import {
  identityNamespaceSuffix,
  type PartialOfflineIdentity,
} from "./identity.ts";

export type StorageNamespace = "meta" | "records" | "queryCoverage" | "outbox";

export const STORAGE_NAMESPACES: readonly StorageNamespace[] = [
  "meta",
  "records",
  "queryCoverage",
  "outbox",
];

export interface IntegrityReport {
  intact: boolean;
  resetPerformed: boolean;
  reason?: string;
}

export interface CacheUpdate {
  namespace: "records" | "queryCoverage";
  key: string;
  value: Uint8Array | null;
}

/**
 * One live client per store. Serialize access across tabs/processes.
 * A successful operation must survive reopen for persistent adapters.
 * Replace each key atomically, preserve acknowledged write order and
 * reject I/O errors. Only a missing key is a successful null read.
 */
export interface StorageBackend {
  /** Optional bulk write. Recovery can repeat this exact set after interruption. */
  applyCacheUpdates?(updates: readonly CacheUpdate[]): Promise<void>;
  get(ns: StorageNamespace, key: string): Promise<Uint8Array | null>;
  set(ns: StorageNamespace, key: string, value: Uint8Array): Promise<void>;
  delete(ns: StorageNamespace, key: string): Promise<void>;
  entries(ns: StorageNamespace): Promise<Array<{ key: string; value: Uint8Array }>>;
  clearNamespace(ns: StorageNamespace): Promise<void>;
  clearAll(): Promise<void>;
  checkIntegrityOrReset(): Promise<IntegrityReport>;
  close(): Promise<void>;
}

const INTEGRITY_KEY = "__zdb_integrity_v1__";
const INTEGRITY_MAGIC = "zdb-cache-v1";

interface IntegrityManifest {
  magic: string;
  schemaVersion: number;
  expectedRecordKeys: string[];
  expectedCoverageKeys: string[];
  updatedAtMs: number;
}

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true });

export function encodeJsonBytes(val: unknown): Uint8Array {
  return textEncoder.encode(JSON.stringify(serializeForJson(val)));
}

export function decodeJsonBytes<T = unknown>(bytes: Uint8Array): T {
  const raw = JSON.parse(textDecoder.decode(bytes)) as unknown;
  return deserializeFromJson(raw) as T;
}

function serializeForJson(val: unknown): unknown {
  if (val === ABSENT) return { __zdbJson: "absent" };
  if (val === undefined) return { __zdbJson: "undefined" };
  if (val === null || typeof val === "boolean" || typeof val === "string") return val;
  if (typeof val === "bigint") return { __zdbJson: "bigint", v: val.toString() };
  if (typeof val === "number") {
    if (Number.isNaN(val)) return { __zdbJson: "number", v: "NaN" };
    if (val === Infinity) return { __zdbJson: "number", v: "Inf" };
    if (val === -Infinity) return { __zdbJson: "number", v: "-Inf" };
    if (Object.is(val, -0)) return { __zdbJson: "number", v: "-0" };
    return val;
  }
  if (val instanceof Uint8Array) {
    return { __zdbJson: "bytes", v: Array.from(val) };
  }
  if (isZdbInt64(val)) {
    return { __zdbJson: "int64", v: val.value.toString() };
  }
  if (isZdbFloat64(val)) {
    return { __zdbJson: "float64", v: Number.isNaN(val.value) ? "NaN" : val.value === Infinity ? "Inf" : val.value === -Infinity ? "-Inf" : Object.is(val.value, -0) ? "-0" : val.value };
  }
  if (isZdbRef(val)) {
    return { __zdbJson: "ref", path: val.path };
  }
  if (isZdbTimestamp(val)) {
    return { __zdbJson: "ts", micros: val.micros.toString() };
  }
  if (Array.isArray(val)) {
    return val.map((item) => serializeForJson(item));
  }
  if (typeof val === "object") {
    const rec = val as Record<string, unknown>;
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(rec)) {
      if (v === undefined) continue;
      defineOwnField(out, k, serializeForJson(v));
    }
    if (hasOwn(rec, "__zdbJson")) {
      return { __zdbJson: "escapedObj", v: out };
    }
    return out;
  }
  throw new Error(`Unsupported value in JSON persistence: ${String(val)}`);
}

function deserializeFromJson(raw: unknown): unknown {
  if (raw === null || typeof raw !== "object") return raw;
  if (Array.isArray(raw)) {
    return raw.map((item) => deserializeFromJson(item));
  }
  const rec = raw as Record<string, unknown>;
  if (hasOwn(rec, "__zdbJson") && typeof rec.__zdbJson === "string") {
    switch (rec.__zdbJson) {
      case "absent":
        return ABSENT;
      case "undefined":
        return undefined;
      case "bigint":
        return BigInt(rec.v as string);
      case "number":
        if (rec.v === "NaN") return Number.NaN;
        if (rec.v === "Inf") return Infinity;
        if (rec.v === "-Inf") return -Infinity;
        if (rec.v === "-0") return -0;
        return Number(rec.v);
      case "bytes":
        return new Uint8Array(rec.v as number[]);
      case "int64":
        return zdbInt64(BigInt(rec.v as string));
      case "float64":
        if (rec.v === "NaN") return zdbFloat64(Number.NaN);
        if (rec.v === "Inf") return zdbFloat64(Infinity);
        if (rec.v === "-Inf") return zdbFloat64(-Infinity);
        if (rec.v === "-0") return zdbFloat64(-0);
        return zdbFloat64(Number(rec.v));
      case "ref":
        return zdbRef(rec.path as string);
      case "ts":
        return zdbTimestamp(BigInt(rec.micros as string));
      case "escapedObj": {
        const inner = (rec.v ?? {}) as Record<string, unknown>;
        const restored: Record<string, ZdbValue> = {};
        for (const [k, v] of Object.entries(inner)) {
          defineOwnField(restored, k, deserializeFromJson(v) as ZdbValue);
        }
        return restored;
      }
      default:
        break;
    }
  }
  const out: Record<string, ZdbValue> = {};
  for (const [k, v] of Object.entries(rec)) {
    defineOwnField(out, k, deserializeFromJson(v) as ZdbValue);
  }
  return out;
}

async function computeCacheManifest(backend: StorageBackend): Promise<IntegrityManifest> {
  const recs = await backend.entries("records");
  const covs = await backend.entries("queryCoverage");
  return {
    magic: INTEGRITY_MAGIC,
    schemaVersion: 1,
    expectedRecordKeys: recs.map((e) => e.key).sort(),
    expectedCoverageKeys: covs.map((e) => e.key).sort(),
    updatedAtMs: Date.now(),
  };
}

// The hybrid store owns a single manifest covering both backends. Its
// private children must never publish a partial manifest in the same IDB.
const hybridChildren = new WeakSet<StorageBackend>();

async function refreshIntegrityManifest(backend: StorageBackend): Promise<void> {
  if (hybridChildren.has(backend)) return;
  const manifest = await computeCacheManifest(backend);
  await backend.set("meta", INTEGRITY_KEY, encodeJsonBytes(manifest));
}

async function verifyAndHealIntegrity(backend: StorageBackend): Promise<IntegrityReport> {
  const recs = await backend.entries("records");
  const covs = await backend.entries("queryCoverage");
  const rawManifest = await backend.get("meta", INTEGRITY_KEY);

  if (!rawManifest) {
    if (recs.length === 0 && covs.length === 0) {
      await refreshIntegrityManifest(backend);
      return { intact: true, resetPerformed: false };
    }
    await backend.clearNamespace("records");
    await backend.clearNamespace("queryCoverage");
    await refreshIntegrityManifest(backend);
    return {
      intact: false,
      resetPerformed: true,
      reason: "missing_integrity_manifest_with_nonempty_cache",
    };
  }

  let parsed: IntegrityManifest;
  try {
    parsed = decodeJsonBytes<IntegrityManifest>(rawManifest);
  } catch {
    await backend.clearNamespace("records");
    await backend.clearNamespace("queryCoverage");
    await refreshIntegrityManifest(backend);
    return {
      intact: false,
      resetPerformed: true,
      reason: "corrupted_integrity_manifest",
    };
  }

  if (parsed.magic !== INTEGRITY_MAGIC || parsed.schemaVersion !== 1) {
    await backend.clearNamespace("records");
    await backend.clearNamespace("queryCoverage");
    await refreshIntegrityManifest(backend);
    return {
      intact: false,
      resetPerformed: true,
      reason: "incompatible_integrity_manifest_version",
    };
  }

  const actualRecordKeys = new Set(recs.map((e) => e.key));
  const actualCovKeys = new Set(covs.map((e) => e.key));

  for (const k of parsed.expectedRecordKeys) {
    if (!actualRecordKeys.has(k)) {
      await backend.clearNamespace("records");
      await backend.clearNamespace("queryCoverage");
      await refreshIntegrityManifest(backend);
      return {
        intact: false,
        resetPerformed: true,
        reason: `browser_eviction_missing_record:${k}`,
      };
    }
  }

  for (const k of parsed.expectedCoverageKeys) {
    if (!actualCovKeys.has(k)) {
      await backend.clearNamespace("records");
      await backend.clearNamespace("queryCoverage");
      await refreshIntegrityManifest(backend);
      return {
        intact: false,
        resetPerformed: true,
        reason: `browser_eviction_missing_coverage:${k}`,
      };
    }
  }

  return { intact: true, resetPerformed: false };
}

export interface MemoryPersistenceOptions {
  filePath?: string;
}

export class MemoryPersistenceAdapter implements StorageBackend {
  private readonly filePath?: string;
  private readonly stores: Record<StorageNamespace, Map<string, Uint8Array>> = {
    meta: new Map(),
    records: new Map(),
    queryCoverage: new Map(),
    outbox: new Map(),
  };
  private loaded = false;

  constructor(opts: MemoryPersistenceOptions = {}) {
    this.filePath = opts.filePath;
  }

  private async ensureLoaded(): Promise<void> {
    if (this.loaded) return;
    this.loaded = true;
    if (!this.filePath) return;

    const fs = await import("node:fs/promises");
    try {
      const raw = await fs.readFile(this.filePath);
      const parsed = JSON.parse(textDecoder.decode(raw)) as Partial<
        Record<StorageNamespace, Record<string, number[]>>
      >;
      for (const ns of STORAGE_NAMESPACES) {
        const nsObj = parsed[ns];
        if (!nsObj) continue;
        for (const [k, arr] of Object.entries(nsObj)) {
          this.stores[ns].set(k, new Uint8Array(arr));
        }
      }
    } catch (err) {
      const code = (err as { code?: string }).code;
      if (code !== "ENOENT") {
        // Corrupt file on disk -> start clean, checkIntegrityOrReset will report reset
        for (const ns of STORAGE_NAMESPACES) {
          this.stores[ns].clear();
        }
      }
    }
  }

  private diskTail: Promise<void> = Promise.resolve();

  private async persistToDisk(): Promise<void> {
    if (!this.filePath) return;
    const next = this.diskTail.then(() => this.writeSnapshot());
    this.diskTail = next.catch(() => {});
    return next;
  }

  private async writeSnapshot(): Promise<void> {
    if (!this.filePath) return;
    const fs = await import("node:fs/promises");
    const pathMod = await import("node:path");
    const out: Record<string, Record<string, number[]>> = {};
    for (const ns of STORAGE_NAMESPACES) {
      const nsOut: Record<string, number[]> = {};
      for (const [k, v] of this.stores[ns].entries()) {
        nsOut[k] = Array.from(v);
      }
      out[ns] = nsOut;
    }
    const dir = pathMod.dirname(this.filePath);
    await fs.mkdir(dir, { recursive: true });
    const tmpPath = `${this.filePath}.tmp.${process.pid}.${Date.now()}`;
    try {
      await fs.writeFile(tmpPath, JSON.stringify(out), "utf8");
      await fs.rename(tmpPath, this.filePath);
    } catch (error) {
      await fs.unlink(tmpPath).catch(() => {});
      throw error;
    }
  }

  async get(ns: StorageNamespace, key: string): Promise<Uint8Array | null> {
    await this.ensureLoaded();
    const v = this.stores[ns].get(key);
    return v ? v.slice() : null;
  }

  async set(ns: StorageNamespace, key: string, value: Uint8Array): Promise<void> {
    await this.ensureLoaded();
    this.stores[ns].set(key, value.slice());
    if (ns === "records" || ns === "queryCoverage") {
      const manifest = await computeCacheManifestInternal(this.stores);
      this.stores.meta.set(INTEGRITY_KEY, encodeJsonBytes(manifest));
    }
    await this.persistToDisk();
  }

  async delete(ns: StorageNamespace, key: string): Promise<void> {
    await this.ensureLoaded();
    this.stores[ns].delete(key);
    if (ns === "records" || ns === "queryCoverage") {
      const manifest = await computeCacheManifestInternal(this.stores);
      this.stores.meta.set(INTEGRITY_KEY, encodeJsonBytes(manifest));
    }
    await this.persistToDisk();
  }

  async applyCacheUpdates(updates: readonly CacheUpdate[]): Promise<void> {
    await this.ensureLoaded();
    for (const { namespace, key, value } of updates) {
      if (value === null) this.stores[namespace].delete(key);
      else this.stores[namespace].set(key, value.slice());
    }
    const manifest = await computeCacheManifestInternal(this.stores);
    this.stores.meta.set(INTEGRITY_KEY, encodeJsonBytes(manifest));
    await this.persistToDisk();
  }

  async entries(ns: StorageNamespace): Promise<Array<{ key: string; value: Uint8Array }>> {
    await this.ensureLoaded();
    const out: Array<{ key: string; value: Uint8Array }> = [];
    for (const [key, value] of this.stores[ns].entries()) {
      out.push({ key, value: value.slice() });
    }
    return out;
  }

  async clearNamespace(ns: StorageNamespace): Promise<void> {
    await this.ensureLoaded();
    this.stores[ns].clear();
    if (ns === "records" || ns === "queryCoverage") {
      const manifest = await computeCacheManifestInternal(this.stores);
      this.stores.meta.set(INTEGRITY_KEY, encodeJsonBytes(manifest));
    }
    await this.persistToDisk();
  }

  async clearAll(): Promise<void> {
    await this.ensureLoaded();
    for (const ns of STORAGE_NAMESPACES) {
      this.stores[ns].clear();
    }
    await this.persistToDisk();
  }

  async checkIntegrityOrReset(): Promise<IntegrityReport> {
    await this.ensureLoaded();
    return verifyAndHealIntegrity(this);
  }

  /**
   * Simulates browser storage eviction (e.g. Safari/Chrome evicting OPFS or IDB
   * records/coverage while leaving manifest or outbox intact).
   */
  async simulateEviction(mode: "drop_records" | "drop_coverage" | "corrupt_manifest" | "drop_manifest"): Promise<void> {
    await this.ensureLoaded();
    switch (mode) {
      case "drop_records":
        this.stores.records.clear();
        break;
      case "drop_coverage":
        this.stores.queryCoverage.clear();
        break;
      case "corrupt_manifest":
        this.stores.meta.set(INTEGRITY_KEY, textEncoder.encode("{corrupt"));
        break;
      case "drop_manifest":
        this.stores.meta.delete(INTEGRITY_KEY);
        break;
    }
    await this.persistToDisk();
  }

  async close(): Promise<void> {
    await this.persistToDisk();
  }
}

async function computeCacheManifestInternal(
  stores: Record<StorageNamespace, Map<string, Uint8Array>>,
): Promise<IntegrityManifest> {
  return {
    magic: INTEGRITY_MAGIC,
    schemaVersion: 1,
    expectedRecordKeys: Array.from(stores.records.keys()).sort(),
    expectedCoverageKeys: Array.from(stores.queryCoverage.keys()).sort(),
    updatedAtMs: Date.now(),
  };
}

// --- Structural Browser IndexedDB & OPFS Interfaces (Zero DOM-lib dependency) ---

interface IdbRequestLike<T = unknown> {
  result: T;
  error: unknown;
  onsuccess: ((ev: unknown) => void) | null;
  onerror: ((ev: unknown) => void) | null;
}

interface IdbCursorLike {
  key: unknown;
  value: unknown;
  continue(): void;
}

interface IdbObjectStoreLike {
  get(key: string): IdbRequestLike<unknown>;
  put(value: unknown, key?: string): IdbRequestLike<unknown>;
  delete(key: string): IdbRequestLike<unknown>;
  clear(): IdbRequestLike<unknown>;
  openCursor(): IdbRequestLike<IdbCursorLike | null>;
}

interface IdbTransactionLike {
  objectStore(name: string): IdbObjectStoreLike;
  oncomplete: ((ev: unknown) => void) | null;
  onerror: ((ev: unknown) => void) | null;
  onabort: ((ev: unknown) => void) | null;
}

interface IdbDatabaseLike {
  objectStoreNames: { contains(name: string): boolean };
  createObjectStore(name: string): IdbObjectStoreLike;
  transaction(storeNames: string | string[], mode: "readonly" | "readwrite"): IdbTransactionLike;
  close(): void;
}

interface IdbOpenRequestLike extends IdbRequestLike<IdbDatabaseLike> {
  onupgradeneeded: ((ev: unknown) => void) | null;
}

interface IdbFactoryLike {
  open(name: string, version?: number): IdbOpenRequestLike;
}

function wrapIdbRequest<T>(req: IdbRequestLike<T>): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error instanceof Error ? req.error : new Error("IndexedDB request failed"));
  });
}

function waitIdbTxComplete(tx: IdbTransactionLike): Promise<void> {
  return new Promise<void>((resolve, reject) => {
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(new Error("IndexedDB transaction failed"));
    tx.onabort = () => reject(new Error("IndexedDB transaction aborted"));
  });
}

export class IndexedDbStorageAdapter implements StorageBackend {
  private readonly dbName: string;
  private readonly idbFactory: IdbFactoryLike;
  private dbPromise: Promise<IdbDatabaseLike> | null = null;

  static forUser(userId: string, baseName = "zdb_offline_v1", idbFactory?: IdbFactoryLike): IndexedDbStorageAdapter {
    const safeUser = encodeURIComponent(userId || "anon");
    return new IndexedDbStorageAdapter(`${baseName}__${safeUser}`, idbFactory);
  }

  static forIdentity(
    identity: PartialOfflineIdentity,
    baseName = "zdb_offline_v1",
    idbFactory?: IdbFactoryLike,
  ): IndexedDbStorageAdapter {
    return new IndexedDbStorageAdapter(`${baseName}__id_${identityNamespaceSuffix(identity)}`, idbFactory);
  }

  constructor(dbName = "zdb_offline_v1", idbFactory?: IdbFactoryLike) {
    this.dbName = dbName;
    const factory = idbFactory ?? (globalThis as { indexedDB?: IdbFactoryLike }).indexedDB;
    if (!factory) {
      throw new Error("IndexedDB is not available in this runtime");
    }
    this.idbFactory = factory;
  }

  private openDb(): Promise<IdbDatabaseLike> {
    if (this.dbPromise) return this.dbPromise;
    this.dbPromise = new Promise<IdbDatabaseLike>((resolve, reject) => {
      const req = this.idbFactory.open(this.dbName, 1);
      req.onupgradeneeded = () => {
        const db = req.result;
        for (const ns of STORAGE_NAMESPACES) {
          if (!db.objectStoreNames.contains(ns)) {
            db.createObjectStore(ns);
          }
        }
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => {
        this.dbPromise = null;
        reject(req.error instanceof Error ? req.error : new Error("Failed to open IndexedDB"));
      };
    });
    return this.dbPromise;
  }

  async get(ns: StorageNamespace, key: string): Promise<Uint8Array | null> {
    const db = await this.openDb();
    const tx = db.transaction(ns, "readonly");
    const store = tx.objectStore(ns);
    const val = await wrapIdbRequest(store.get(key));
    if (val === undefined || val === null) return null;
    if (val instanceof Uint8Array) return val.slice();
    if (val instanceof ArrayBuffer) return new Uint8Array(val).slice();
    return null;
  }

  async set(ns: StorageNamespace, key: string, value: Uint8Array): Promise<void> {
    const db = await this.openDb();
    const tx = db.transaction(ns, "readwrite");
    const done = waitIdbTxComplete(tx);
    const store = tx.objectStore(ns);
    await Promise.all([wrapIdbRequest(store.put(value.slice(), key)), done]);
    if (ns === "records" || ns === "queryCoverage") {
      await refreshIntegrityManifest(this);
    }
  }

  async delete(ns: StorageNamespace, key: string): Promise<void> {
    const db = await this.openDb();
    const tx = db.transaction(ns, "readwrite");
    const done = waitIdbTxComplete(tx);
    const store = tx.objectStore(ns);
    await Promise.all([wrapIdbRequest(store.delete(key)), done]);
    if (ns === "records" || ns === "queryCoverage") {
      await refreshIntegrityManifest(this);
    }
  }

  async applyCacheUpdates(updates: readonly CacheUpdate[]): Promise<void> {
    const db = await this.openDb();
    const tx = db.transaction(["records", "queryCoverage"], "readwrite");
    const done = waitIdbTxComplete(tx);
    const writes = updates.map(({ namespace, key, value }) => {
      const store = tx.objectStore(namespace);
      return wrapIdbRequest(value === null ? store.delete(key) : store.put(value.slice(), key));
    });
    await Promise.all([done, ...writes]);
    await refreshIntegrityManifest(this);
  }

  async entries(ns: StorageNamespace): Promise<Array<{ key: string; value: Uint8Array }>> {
    const db = await this.openDb();
    const tx = db.transaction(ns, "readonly");
    const store = tx.objectStore(ns);
    return new Promise<Array<{ key: string; value: Uint8Array }>>((resolve, reject) => {
      const out: Array<{ key: string; value: Uint8Array }> = [];
      const req = store.openCursor();
      req.onsuccess = () => {
        const cursor = req.result;
        if (!cursor) {
          resolve(out);
          return;
        }
        const key = String(cursor.key);
        const v = cursor.value;
        if (v instanceof Uint8Array) {
          out.push({ key, value: v.slice() });
        } else if (v instanceof ArrayBuffer) {
          out.push({ key, value: new Uint8Array(v).slice() });
        }
        cursor.continue();
      };
      req.onerror = () => reject(req.error instanceof Error ? req.error : new Error("IndexedDB cursor failed"));
    });
  }

  async clearNamespace(ns: StorageNamespace): Promise<void> {
    const db = await this.openDb();
    const tx = db.transaction(ns, "readwrite");
    const done = waitIdbTxComplete(tx);
    await Promise.all([wrapIdbRequest(tx.objectStore(ns).clear()), done]);
    if (ns === "records" || ns === "queryCoverage") {
      await refreshIntegrityManifest(this);
    }
  }

  async clearAll(): Promise<void> {
    const db = await this.openDb();
    const tx = db.transaction([...STORAGE_NAMESPACES], "readwrite");
    const done = waitIdbTxComplete(tx);
    await Promise.all([
      ...STORAGE_NAMESPACES.map((ns) => wrapIdbRequest(tx.objectStore(ns).clear())),
      done,
    ]);
  }

  async checkIntegrityOrReset(): Promise<IntegrityReport> {
    try {
      const db = await this.openDb();
      for (const ns of STORAGE_NAMESPACES) {
        if (!db.objectStoreNames.contains(ns)) {
          return {
            intact: false,
            resetPerformed: true,
            reason: `missing_object_store:${ns}`,
          };
        }
      }
      return await verifyAndHealIntegrity(this);
    } catch (err) {
      return {
        intact: false,
        resetPerformed: true,
        reason: `idb_integrity_error:${err instanceof Error ? err.message : String(err)}`,
      };
    }
  }

  async close(): Promise<void> {
    if (!this.dbPromise) return;
    const db = await this.dbPromise;
    db.close();
    this.dbPromise = null;
  }
}

// --- OPFS Storage Adapter ---

interface OpfsWritableLike {
  abort?(): Promise<void>;
  write(data: Uint8Array): Promise<void>;
  close(): Promise<void>;
}

interface OpfsFileHandleLike {
  kind: "file";
  name: string;
  getFile(): Promise<{ arrayBuffer(): Promise<ArrayBuffer> }>;
  createWritable(): Promise<OpfsWritableLike>;
}

interface OpfsDirectoryHandleLike {
  kind: "directory";
  name: string;
  getDirectoryHandle(name: string, options?: { create?: boolean }): Promise<OpfsDirectoryHandleLike>;
  getFileHandle(name: string, options?: { create?: boolean }): Promise<OpfsFileHandleLike>;
  removeEntry(name: string, options?: { recursive?: boolean }): Promise<void>;
  entries(): AsyncIterableIterator<[string, OpfsFileHandleLike | OpfsDirectoryHandleLike]>;
}

interface NavigatorStorageLike {
  storage?: {
    getDirectory?: () => Promise<OpfsDirectoryHandleLike>;
  };
}

function encodeKeyToFilename(key: string): string {
  const bytes = textEncoder.encode(key);
  let hex = "";
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, "0");
  }
  return `${hex}.bin`;
}

function decodeFilenameToKey(filename: string): string | null {
  if (!filename.endsWith(".bin")) return null;
  const hex = filename.slice(0, -4);
  if (hex.length % 2 !== 0) return null;
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    const b = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    if (Number.isNaN(b)) return null;
    out[i] = b;
  }
  try {
    return textDecoder.decode(out);
  } catch {
    return null;
  }
}

function isMissingOpfsEntry(error: unknown): boolean {
  return typeof error === "object" && error !== null && "name" in error && error.name === "NotFoundError";
}

export class OpfsStorageAdapter implements StorageBackend {
  private readonly rootDirName: string;
  private readonly getRootFn: () => Promise<OpfsDirectoryHandleLike>;
  private rootPromise: Promise<OpfsDirectoryHandleLike> | null = null;

  static forIdentity(
    identity: PartialOfflineIdentity,
    baseName = "zdb_offline_v1",
    getRootFn?: () => Promise<OpfsDirectoryHandleLike>,
  ): OpfsStorageAdapter {
    return new OpfsStorageAdapter(`${baseName}__id_${identityNamespaceSuffix(identity)}`, getRootFn);
  }

  constructor(rootDirName = "zdb_offline_v1", getRootFn?: () => Promise<OpfsDirectoryHandleLike>) {
    this.rootDirName = rootDirName;
    if (getRootFn) {
      this.getRootFn = getRootFn;
    } else {
      const nav = (globalThis as { navigator?: NavigatorStorageLike }).navigator;
      const getDir = nav?.storage?.getDirectory;
      if (!getDir) {
        throw new Error("OPFS navigator.storage.getDirectory() is not available");
      }
      this.getRootFn = () => getDir.call(nav.storage);
    }
  }

  private async getBaseDir(): Promise<OpfsDirectoryHandleLike> {
    if (!this.rootPromise) {
      this.rootPromise = (async () => {
        const root = await this.getRootFn();
        return root.getDirectoryHandle(this.rootDirName, { create: true });
      })();
    }
    return this.rootPromise;
  }

  private async getNsDir(ns: StorageNamespace, create = true): Promise<OpfsDirectoryHandleLike> {
    const base = await this.getBaseDir();
    return base.getDirectoryHandle(ns, { create });
  }

  async get(ns: StorageNamespace, key: string): Promise<Uint8Array | null> {
    try {
      const dir = await this.getNsDir(ns, true);
      const fh = await dir.getFileHandle(encodeKeyToFilename(key), { create: false });
      const file = await fh.getFile();
      return new Uint8Array(await file.arrayBuffer());
    } catch (error) {
      if (isMissingOpfsEntry(error)) return null;
      throw error;
    }
  }

  private async writeEntry(ns: StorageNamespace, key: string, value: Uint8Array | null): Promise<void> {
    const dir = await this.getNsDir(ns, true);
    if (value === null) {
      try {
        await dir.removeEntry(encodeKeyToFilename(key));
      } catch (error) {
        if (!isMissingOpfsEntry(error)) throw error;
      }
      return;
    }
    const fh = await dir.getFileHandle(encodeKeyToFilename(key), { create: true });
    const writable = await fh.createWritable();
    try {
      await writable.write(value.slice());
      await writable.close();
    } catch (error) {
      await writable.abort?.().catch(() => {});
      throw error;
    }
  }

  async set(ns: StorageNamespace, key: string, value: Uint8Array): Promise<void> {
    await this.writeEntry(ns, key, value);
    if (ns === "records" || ns === "queryCoverage") await refreshIntegrityManifest(this);
  }

  async delete(ns: StorageNamespace, key: string): Promise<void> {
    await this.writeEntry(ns, key, null);
    if (ns === "records" || ns === "queryCoverage") await refreshIntegrityManifest(this);
  }

  async applyCacheUpdates(updates: readonly CacheUpdate[]): Promise<void> {
    for (const { namespace, key, value } of updates) await this.writeEntry(namespace, key, value);
    await refreshIntegrityManifest(this);
  }

  async entries(ns: StorageNamespace): Promise<Array<{ key: string; value: Uint8Array }>> {
    const dir = await this.getNsDir(ns, true);
    const out: Array<{ key: string; value: Uint8Array }> = [];
    for await (const [name, handle] of dir.entries()) {
      if (handle.kind !== "file") continue;
      const key = decodeFilenameToKey(name);
      if (key === null) continue;
      const file = await handle.getFile();
      out.push({ key, value: new Uint8Array(await file.arrayBuffer()) });
    }
    return out;
  }

  async clearNamespace(ns: StorageNamespace): Promise<void> {
    const base = await this.getBaseDir();
    try {
      await base.removeEntry(ns, { recursive: true });
    } catch (error) {
      if (!isMissingOpfsEntry(error)) throw error;
    }
    await base.getDirectoryHandle(ns, { create: true });
    if (ns === "records" || ns === "queryCoverage") {
      await refreshIntegrityManifest(this);
    }
  }

  async clearAll(): Promise<void> {
    const base = await this.getBaseDir();
    for (const ns of STORAGE_NAMESPACES) {
      try {
        await base.removeEntry(ns, { recursive: true });
      } catch (error) {
        if (!isMissingOpfsEntry(error)) throw error;
      }
      await base.getDirectoryHandle(ns, { create: true });
    }
  }

  async checkIntegrityOrReset(): Promise<IntegrityReport> {
    try {
      return await verifyAndHealIntegrity(this);
    } catch (err) {
      await this.clearNamespace("records");
      await this.clearNamespace("queryCoverage");
      return {
        intact: false,
        resetPerformed: true,
        reason: `opfs_integrity_error:${err instanceof Error ? err.message : String(err)}`,
      };
    }
  }

  async close(): Promise<void> {
    this.rootPromise = null;
  }
}

export class HybridWebStorageAdapter implements StorageBackend {
  private readonly idb: IndexedDbStorageAdapter;
  private readonly opfs: OpfsStorageAdapter | null;

  constructor(dbName = "zdb_offline_v1") {
    this.idb = new IndexedDbStorageAdapter(dbName);
    let opfs: OpfsStorageAdapter | null = null;
    try {
      opfs = new OpfsStorageAdapter(dbName);
    } catch {
      opfs = null;
    }
    this.opfs = opfs;
    if (opfs) {
      hybridChildren.add(this.idb);
      hybridChildren.add(opfs);
    }
  }

  private backendFor(ns: StorageNamespace): StorageBackend {
    if (ns === "records" && this.opfs) return this.opfs;
    return this.idb;
  }

  async get(ns: StorageNamespace, key: string): Promise<Uint8Array | null> {
    return this.backendFor(ns).get(ns, key);
  }

  async set(ns: StorageNamespace, key: string, value: Uint8Array): Promise<void> {
    await this.backendFor(ns).set(ns, key, value);
    if (ns === "records" || ns === "queryCoverage") {
      await refreshIntegrityManifest(this);
    }
  }

  async delete(ns: StorageNamespace, key: string): Promise<void> {
    await this.backendFor(ns).delete(ns, key);
    if (ns === "records" || ns === "queryCoverage") {
      await refreshIntegrityManifest(this);
    }
  }

  async applyCacheUpdates(updates: readonly CacheUpdate[]): Promise<void> {
    if (!this.opfs) return this.idb.applyCacheUpdates(updates);
    await this.opfs.applyCacheUpdates(updates.filter((update) => update.namespace === "records"));
    await this.idb.applyCacheUpdates(updates.filter((update) => update.namespace === "queryCoverage"));
    await refreshIntegrityManifest(this);
  }

  async entries(ns: StorageNamespace): Promise<Array<{ key: string; value: Uint8Array }>> {
    return this.backendFor(ns).entries(ns);
  }

  async clearNamespace(ns: StorageNamespace): Promise<void> {
    await this.backendFor(ns).clearNamespace(ns);
    if (ns === "records" || ns === "queryCoverage") {
      await refreshIntegrityManifest(this);
    }
  }

  async clearAll(): Promise<void> {
    await this.idb.clearAll();
    if (this.opfs) await this.opfs.clearAll();
  }

  async checkIntegrityOrReset(): Promise<IntegrityReport> {
    return verifyAndHealIntegrity(this);
  }

  async close(): Promise<void> {
    await this.idb.close();
    if (this.opfs) await this.opfs.close();
  }
}

export function createDefaultWebStorageAdapter(dbName = "zdb_offline_v1"): StorageBackend {
  const hasIdb = Boolean((globalThis as { indexedDB?: unknown }).indexedDB);
  const hasOpfs = Boolean((globalThis as { navigator?: NavigatorStorageLike }).navigator?.storage?.getDirectory);
  if (hasIdb && hasOpfs) {
    return new HybridWebStorageAdapter(dbName);
  }
  if (hasIdb) {
    return new IndexedDbStorageAdapter(dbName);
  }
  if (hasOpfs) {
    return new OpfsStorageAdapter(dbName);
  }
  return new MemoryPersistenceAdapter();
}

export { IndexedDbStorageAdapter as IndexedDbStorage, MemoryPersistenceAdapter as MemoryStorage };
