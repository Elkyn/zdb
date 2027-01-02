import {
  ABSENT,
  ErrorCode,
  MutationOp,
  RefStatus,
  defineOwnField,
  hasOwn,
  isZdbFloat64,
  isZdbInt64,
  isZdbRef,
  isZdbTaggedValue,
  type QueryRequest,
  type RecordEnvelope,
  type RefResult,
  type ResultEnvelope,
  type ZdbValue,
} from "../types.ts";
import {
  BoundaryRegistryTs,
  NormalizedRecordCache,
  cloneRecordEnvelope,
  cloneValue,
  evalQueryRecords,
  getFieldByPath,
  getRecordSubpath,
  pathHasPrefix,
  stripQueryMetadata,
} from "./cache.ts";
import type { OutboxEntry } from "./outbox.ts";

const I64_MIN = -(1n << 63n);
const I64_MAX = (1n << 63n) - 1n;
const MIN_SAFE_BIGINT = BigInt(Number.MIN_SAFE_INTEGER);
const MAX_SAFE_BIGINT = BigInt(Number.MAX_SAFE_INTEGER);

export interface LocalWatchSubscription {
  id: number;
  request: QueryRequest;
  exactGet: boolean;
  callback: (env: ResultEnvelope<ZdbValue | RecordEnvelope[]>) => void;
}

export interface OverlayApplyResult {
  statuses: ErrorCode[];
  dirtyPaths: Set<string>;
}

function isPlainObject(v: ZdbValue): v is Record<string, ZdbValue> {
  return (
    v !== ABSENT &&
    v !== undefined &&
    v !== null &&
    typeof v === "object" &&
    !Array.isArray(v) &&
    !(v instanceof Uint8Array) &&
    !isZdbTaggedValue(v)
  );
}

function setFieldInObject(
  obj: Record<string, ZdbValue>,
  key: string,
  val: ZdbValue,
): Record<string, ZdbValue> {
  const out: Record<string, ZdbValue> = { ...obj };
  if (val === ABSENT || val === undefined) {
    delete out[key];
  } else {
    defineOwnField(out, key, cloneValue(val));
  }
  return out;
}

function setSubpathValue(
  root: Record<string, ZdbValue>,
  subpath: string,
  newVal: ZdbValue,
): { ok: true; value: Record<string, ZdbValue> } | { ok: false; code: ErrorCode } {
  const slash = subpath.indexOf("/");
  const head = slash === -1 ? subpath : subpath.slice(0, slash);
  const tail = slash === -1 ? "" : subpath.slice(slash + 1);

  if (tail === "") {
    return { ok: true, value: setFieldInObject(root, head, newVal) };
  }

  const existing = hasOwn(root, head) ? root[head] : ABSENT;
  let childBase: Record<string, ZdbValue>;
  if (existing === ABSENT || existing === undefined) {
    childBase = {};
  } else if (isPlainObject(existing)) {
    childBase = existing;
  } else {
    return { ok: false, code: ErrorCode.TYPE_MISMATCH };
  }

  const childRes = setSubpathValue(childBase, tail, newVal);
  if (!childRes.ok) return childRes;
  return { ok: true, value: setFieldInObject(root, head, childRes.value) };
}

function patchSubpathValue(
  root: Record<string, ZdbValue>,
  subpath: string,
  patchFields: Record<string, ZdbValue>,
): { ok: true; value: Record<string, ZdbValue> } | { ok: false; code: ErrorCode } {
  if (subpath === "") {
    let cur: Record<string, ZdbValue> = { ...root };
    for (const [k, v] of Object.entries(patchFields)) {
      if (v === undefined) continue;
      cur = setFieldInObject(cur, k, v);
    }
    return { ok: true, value: cur };
  }

  const slash = subpath.indexOf("/");
  const head = slash === -1 ? subpath : subpath.slice(0, slash);
  const tail = slash === -1 ? "" : subpath.slice(slash + 1);

  const existing = hasOwn(root, head) ? root[head] : ABSENT;
  if (existing === ABSENT || existing === undefined) {
    return { ok: false, code: ErrorCode.NOT_FOUND };
  }
  if (!isPlainObject(existing)) {
    return { ok: false, code: ErrorCode.TYPE_MISMATCH };
  }

  const childRes = patchSubpathValue(existing, tail, patchFields);
  if (!childRes.ok) return childRes;
  return { ok: true, value: setFieldInObject(root, head, childRes.value) };
}

function unwrapNumeric(v: ZdbValue): bigint | number | null {
  if (typeof v === "bigint" || typeof v === "number") return v;
  if (isZdbInt64(v)) return v.value;
  if (isZdbFloat64(v)) return v.value;
  return null;
}

function incrementSubpathValue(
  root: Record<string, ZdbValue>,
  subpath: string,
  delta: ZdbValue,
): { ok: true; value: Record<string, ZdbValue> } | { ok: false; code: ErrorCode } {
  const numDelta = unwrapNumeric(delta);
  if (numDelta === null) {
    return { ok: false, code: ErrorCode.TYPE_MISMATCH };
  }
  const slash = subpath.indexOf("/");
  const head = slash === -1 ? subpath : subpath.slice(0, slash);
  const tail = slash === -1 ? "" : subpath.slice(slash + 1);

  if (tail === "") {
    const cur = hasOwn(root, head) ? root[head] : ABSENT;
    let nextVal: ZdbValue;
    if (cur === ABSENT || cur === undefined) {
      nextVal = numDelta;
    } else {
      const numCur = unwrapNumeric(cur);
      if (numCur === null) {
        return { ok: false, code: ErrorCode.TYPE_MISMATCH };
      }
      const curIsInt =
        typeof numCur === "bigint" ||
        (Number.isInteger(numCur) && Number.isSafeInteger(numCur) && !Object.is(numCur, -0));
      const deltaIsInt =
        typeof numDelta === "bigint" ||
        (Number.isInteger(numDelta) && Number.isSafeInteger(numDelta) && !Object.is(numDelta, -0));
      if (curIsInt && deltaIsInt) {
        const sum = BigInt(numCur) + BigInt(numDelta);
        if (sum < I64_MIN || sum > I64_MAX) {
          return { ok: false, code: ErrorCode.NUMERIC_OVERFLOW };
        }
        if (typeof numCur === "bigint" && typeof numDelta === "bigint") {
          nextVal = sum;
        } else if (sum >= MIN_SAFE_BIGINT && sum <= MAX_SAFE_BIGINT) {
          nextVal = Number(sum);
        } else {
          nextVal = sum;
        }
      } else {
        const curF = typeof numCur === "bigint" ? Number(numCur) : numCur;
        const deltaF = typeof numDelta === "bigint" ? Number(numDelta) : numDelta;
        nextVal = curF + deltaF;
      }
    }
    return { ok: true, value: setFieldInObject(root, head, nextVal) };
  }

  const existing = hasOwn(root, head) ? root[head] : ABSENT;
  let childBase: Record<string, ZdbValue>;
  if (existing === ABSENT || existing === undefined) {
    childBase = {};
  } else if (isPlainObject(existing)) {
    childBase = existing;
  } else {
    return { ok: false, code: ErrorCode.TYPE_MISMATCH };
  }
  const childRes = incrementSubpathValue(childBase, tail, delta);
  if (!childRes.ok) return childRes;
  return { ok: true, value: setFieldInObject(root, head, childRes.value) };
}

export function applyMutationToRecordMap(
  recMap: Map<string, RecordEnvelope>,
  boundaries: BoundaryRegistryTs,
  entry: Pick<
    OutboxEntry,
    "op" | "path" | "recordGeneration" | "payload" | "casExpectedRevision" | "casExpectedGeneration"
  >,
): ErrorCode {
  if (entry.op === MutationOp.TX) return ErrorCode.INVALID_ARGUMENT;
  const resolved = boundaries.resolve(entry.path);
  if (!resolved) return ErrorCode.INVALID_PATH;

  const existing = recMap.get(resolved.boundaryPath);
  const isBoundary = resolved.subpath === "";

  if (entry.op !== MutationOp.COMPARE_AND_SET && entry.recordGeneration !== null && entry.recordGeneration !== undefined) {
    const expectedGen = entry.recordGeneration;
    if (expectedGen === 0n) {
      if (existing && !existing.deleted) return ErrorCode.GENERATION_MISMATCH;
    } else {
      if (!existing) return ErrorCode.GENERATION_MISMATCH;
      if (existing.deleted) {
        return existing.generation === expectedGen ? ErrorCode.RECORD_DELETED : ErrorCode.GENERATION_MISMATCH;
      }
      if (existing.generation !== expectedGen) return ErrorCode.GENERATION_MISMATCH;
    }
  }

  const prevLive = existing !== undefined && !existing.deleted;
  const prevPayload: Record<string, ZdbValue> =
    prevLive && isPlainObject(existing.payload) ? existing.payload : {};

  let newPayload: Record<string, ZdbValue>;
  let newGen: bigint;
  let newDeleted = false;

  switch (entry.op) {
    case MutationOp.SET: {
      if (isBoundary) {
        if (!isPlainObject(entry.payload)) return ErrorCode.TYPE_MISMATCH;
        newPayload = cloneValue(entry.payload) as Record<string, ZdbValue>;
      } else {
        const res = setSubpathValue(prevPayload, resolved.subpath, entry.payload);
        if (!res.ok) return res.code;
        newPayload = res.value;
      }
      newGen = existing ? (existing.deleted ? existing.generation + 1n : existing.generation) : 1n;
      break;
    }
    case MutationOp.PATCH: {
      if (!isPlainObject(entry.payload)) return ErrorCode.TYPE_MISMATCH;
      if (!prevLive) {
        return existing?.deleted ? ErrorCode.RECORD_DELETED : ErrorCode.NOT_FOUND;
      }
      const res = patchSubpathValue(prevPayload, resolved.subpath, entry.payload);
      if (!res.ok) return res.code;
      newPayload = res.value;
      newGen = existing.generation;
      break;
    }
    case MutationOp.INCREMENT: {
      if (isBoundary) return ErrorCode.TYPE_MISMATCH;
      const res = incrementSubpathValue(prevPayload, resolved.subpath, entry.payload);
      if (!res.ok) return res.code;
      newPayload = res.value;
      newGen = existing ? (existing.deleted ? existing.generation + 1n : existing.generation) : 1n;
      break;
    }
    case MutationOp.COMPARE_AND_SET: {
      const curRev = existing?.revision ?? 0n;
      const curGen = existing?.generation ?? 0n;
      if (
        curRev !== (entry.casExpectedRevision ?? 0n) ||
        curGen !== (entry.casExpectedGeneration ?? 0n) ||
        existing?.deleted
      ) {
        return ErrorCode.CAS_CONFLICT;
      }
      if (isBoundary) {
        if (!isPlainObject(entry.payload)) return ErrorCode.TYPE_MISMATCH;
        newPayload = cloneValue(entry.payload) as Record<string, ZdbValue>;
      } else {
        const res = setSubpathValue(prevPayload, resolved.subpath, entry.payload);
        if (!res.ok) return res.code;
        newPayload = res.value;
      }
      newGen = existing ? existing.generation : 1n;
      break;
    }
    case MutationOp.DELETE: {
      if (isBoundary) {
        newPayload = {};
        newDeleted = true;
        newGen = existing ? existing.generation : 0n;
      } else {
        if (!prevLive) {
          return existing?.deleted ? ErrorCode.RECORD_DELETED : ErrorCode.NOT_FOUND;
        }
        const res = setSubpathValue(prevPayload, resolved.subpath, ABSENT);
        if (!res.ok) return res.code;
        newPayload = res.value;
        newGen = existing.generation;
      }
      break;
    }
    default:
      return ErrorCode.INVALID_ARGUMENT;
  }

  recMap.set(resolved.boundaryPath, {
    partitionId: resolved.partitionId,
    path: resolved.boundaryPath,
    revision: existing ? existing.revision + 1n : 1n,
    generation: newGen,
    deleted: newDeleted,
    payload: newPayload,
  });
  return ErrorCode.OK;
}

export class ReactiveMirror {
  private readonly cache: NormalizedRecordCache;
  private readonly boundaries: BoundaryRegistryTs;
  private readonly overlayMap = new Map<string, RecordEnvelope>();
  private readonly dirtyPaths = new Set<string>();
  private readonly watchers = new Map<number, LocalWatchSubscription>();
  private nextWatcherId = 1;

  constructor(cache: NormalizedRecordCache, boundaries = BoundaryRegistryTs.createAuto()) {
    this.cache = cache;
    this.boundaries = boundaries;
  }

  clear(): void {
    this.overlayMap.clear();
    this.dirtyPaths.clear();
  }

  /**
   * Rebuilds the in-RAM reactive mirror from confirmed cache + pending outbox
   * entries in deterministic FIFO order. Zero FFI/WASM calls on read paths.
   */
  reconcile(pendingOutbox: readonly OutboxEntry[]): OverlayApplyResult {
    this.overlayMap.clear();
    this.dirtyPaths.clear();

    for (const rec of this.cache.getAllRecords()) {
      this.overlayMap.set(rec.path, stripQueryMetadata(rec));
    }

    const statuses: ErrorCode[] = [];
    for (const entry of pendingOutbox) {
      const code = applyMutationToRecordMap(this.overlayMap, this.boundaries, entry);
      statuses.push(code);
      if (code === ErrorCode.OK) {
        const resolved = this.boundaries.resolve(entry.path);
        if (resolved) {
          this.dirtyPaths.add(resolved.boundaryPath);
        }
      }
    }

    return {
      statuses,
      dirtyPaths: new Set(this.dirtyPaths),
    };
  }

  applyReconciledState(
    reconciledRecords: readonly RecordEnvelope[],
    pendingOutbox: readonly OutboxEntry[],
    opStatuses: readonly ErrorCode[],
  ): OverlayApplyResult {
    this.overlayMap.clear();
    this.dirtyPaths.clear();

    for (const rec of reconciledRecords) {
      this.overlayMap.set(rec.path, stripQueryMetadata(rec));
    }

    for (let i = 0; i < pendingOutbox.length; i++) {
      if (opStatuses[i] === ErrorCode.OK) {
        const resolved = this.boundaries.resolve(pendingOutbox[i].path);
        if (resolved) {
          this.dirtyPaths.add(resolved.boundaryPath);
        }
      }
    }

    return {
      statuses: [...opStatuses],
      dirtyPaths: new Set(this.dirtyPaths),
    };
  }

  hasPendingWriteAt(rawPath: string, exactGet = false): boolean {
    if (exactGet) {
      const resolved = this.boundaries.resolve(rawPath);
      if (resolved) {
        return this.dirtyPaths.has(resolved.boundaryPath);
      }
      return this.dirtyPaths.has(rawPath);
    }
    for (const dirty of this.dirtyPaths) {
      if (pathHasPrefix(dirty, rawPath)) return true;
    }
    return false;
  }

  hasAnyPendingWrites(): boolean {
    return this.dirtyPaths.size > 0;
  }

  getRecordSync(boundaryPath: string): RecordEnvelope | undefined {
    const rec = this.overlayMap.get(boundaryPath);
    return rec ? cloneRecordEnvelope(rec) : undefined;
  }

  /**
   * 0ms synchronous RAM read for exact path or subpath projection.
   */
  getSync(req: QueryRequest): ResultEnvelope<ZdbValue> {
    const resolved = this.boundaries.resolve(req.path);
    const cov = this.cache.checkQueryCoverage({ ...req, exactGet: true });
    const epoch = this.cache.getDatabaseEpoch();

    if (!resolved) {
      return {
        data: ABSENT,
        source: "cache",
        complete: false,
        pendingWrites: false,
        revision: 0n,
        databaseEpoch: epoch,
        includedRefs: [],
      };
    }

    const rec = this.overlayMap.get(resolved.boundaryPath);
    const pending = this.dirtyPaths.has(resolved.boundaryPath);
    const rev = this.cache.getPartitionRevision(resolved.partitionId);

    if (!rec || rec.deleted) {
      return {
        data: ABSENT,
        source: "cache",
        complete: cov.covered && cov.complete,
        pendingWrites: pending,
        revision: rec?.revision ?? rev,
        databaseEpoch: epoch,
        includedRefs: [],
      };
    }

    const val = resolved.subpath === "" ? rec.payload : getRecordSubpath(rec.payload, resolved.subpath);
    const includedRefs =
      req.includeRefs && req.includeRefs.length > 0
        ? this.resolveRefsSync([rec], req.includeRefs)
        : [];

    return {
      data: cloneValue(val),
      source: "cache",
      complete: cov.covered && cov.complete,
      pendingWrites: pending,
      revision: rec.revision > rev ? rec.revision : rev,
      databaseEpoch: epoch,
      includedRefs,
    };
  }

  /**
   * 0ms synchronous RAM query evaluation over the reactive overlay.
   */
  listSync(req: QueryRequest): ResultEnvelope<RecordEnvelope[]> {
    const cov = this.cache.checkQueryCoverage({ ...req, exactGet: false });
    const { items, nextPageCursor, geoDistancesM } = evalQueryRecords(
      this.overlayMap.values(),
      req,
      this.boundaries,
    );
    const clonedItems = items.map(cloneRecordEnvelope);
    const scopePath = req.collectionGroup?.scopePrefix ?? (req.collectionGroup ? "/" : req.path);
    const pending = this.hasPendingWriteAt(scopePath);
    const includedRefs =
      req.includeRefs && req.includeRefs.length > 0
        ? this.resolveRefsSync(clonedItems, req.includeRefs)
        : [];
    const cursorWithMeta =
      nextPageCursor !== undefined
        ? {
            ...nextPageCursor,
            databaseEpoch: this.cache.getDatabaseEpoch(),
            securityVersion: this.cache.getSecurityVersion(),
            snapshotRevision: cov.revision > 0n ? cov.revision : nextPageCursor.snapshotRevision,
          }
        : undefined;

    return {
      data: clonedItems,
      source: "cache",
      complete: cov.covered && cov.complete,
      pendingWrites: pending,
      revision: cov.revision,
      databaseEpoch: this.cache.getDatabaseEpoch(),
      ...(cursorWithMeta !== undefined ? { nextPageCursor: cursorWithMeta } : {}),
      includedRefs,
      ...(geoDistancesM !== undefined ? { geoDistancesM } : {}),
    };
  }

  countSync(req: QueryRequest): ResultEnvelope<bigint> {
    const cov = this.cache.checkQueryCoverage({ ...req, exactGet: false });
    const { count } = evalQueryRecords(this.overlayMap.values(), { ...req, countOnly: true }, this.boundaries);
    const scopePath = req.collectionGroup?.scopePrefix ?? (req.collectionGroup ? "/" : req.path);
    return {
      data: BigInt(count),
      source: "cache",
      complete: cov.covered && cov.complete,
      pendingWrites: this.hasPendingWriteAt(scopePath),
      revision: cov.revision,
      databaseEpoch: this.cache.getDatabaseEpoch(),
    };
  }

  /**
   * Computes overlaid count for an online `countOnly` query ONLY when:
   * 1. The query is a non-collectionGroup, unpaginated collection query with a complete,
   *    non-stale local cache coverage entry (`cov.covered && cov.complete` and
   *    `cov.revision >= serverSnapshotRevision` when provided), AND
   * 2. The un-overlaid local cache matches the authoritative server baseline
   *    (`BigInt(baseCount) === serverCount`).
   * Returns `null` when local cache coverage is incomplete or stale so callers preserve
   * the authoritative server count.
   */
  countOverlayIfComplete(
    serverCount: bigint,
    req: QueryRequest,
    serverSnapshotRevision?: bigint,
  ): bigint | null {
    if (req.collectionGroup !== undefined || req.pageCursor !== undefined) {
      return null;
    }
    const cov = this.cache.checkQueryCoverage({
      ...req,
      exactGet: false,
      countOnly: false,
      orderBy: undefined,
      limit: undefined,
      pageCursor: undefined,
    });
    if (!cov.covered || !cov.complete) {
      return null;
    }
    if (
      serverSnapshotRevision !== undefined &&
      serverSnapshotRevision > 0n &&
      cov.revision < serverSnapshotRevision
    ) {
      return null;
    }
    const baseEval = evalQueryRecords(
      this.cache.getAllRecords(),
      { ...req, countOnly: true },
      this.boundaries,
    );
    if (BigInt(baseEval.count) !== serverCount) {
      return null;
    }
    const overlaidEval = evalQueryRecords(
      this.overlayMap.values(),
      { ...req, countOnly: true },
      this.boundaries,
    );
    return BigInt(overlaidEval.count);
  }

  resolveRefsSync(records: readonly RecordEnvelope[], includeRefs: readonly string[]): RefResult[] {
    if (includeRefs.length === 0 || records.length === 0) return [];
    const seen = new Set<string>();
    const results: RefResult[] = [];

    for (const rec of records) {
      if (rec.deleted) continue;
      for (const field of includeRefs) {
        const val = getFieldByPath(rec.payload, field);
        if (!isZdbRef(val)) continue;
        if (seen.has(val.path)) continue;
        seen.add(val.path);

        const target = this.overlayMap.get(val.path);
        if (!target || target.deleted) {
          results.push({
            path: val.path,
            status: RefStatus.NOT_FOUND,
            record: null,
          });
        } else {
          results.push({
            path: val.path,
            status: RefStatus.OK,
            record: cloneRecordEnvelope(target),
          });
        }
      }
    }

    results.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
    return results;
  }

  evaluateSubscription(
    request: QueryRequest,
    exactGet: boolean,
    sourceOverride?: "cache" | "server",
    serverRevision?: bigint,
  ): ResultEnvelope<ZdbValue | RecordEnvelope[]> {
    const env = exactGet ? this.getSync(request) : this.listSync(request);
    if (sourceOverride === "server" && !env.pendingWrites) {
      return {
        ...env,
        source: "server",
        complete: true,
        revision: serverRevision ?? env.revision,
      };
    }
    return env;
  }

  subscribe(
    request: QueryRequest,
    exactGet: boolean,
    callback: (env: ResultEnvelope<ZdbValue | RecordEnvelope[]>) => void,
    emitInitial = true,
  ): () => void {
    const id = this.nextWatcherId++;
    const sub: LocalWatchSubscription = {
      id,
      request,
      exactGet,
      callback,
    };
    this.watchers.set(id, sub);
    if (emitInitial) {
      callback(this.evaluateSubscription(request, exactGet));
    }
    return () => {
      this.watchers.delete(id);
    };
  }

  notifyAll(opts: { source?: "cache" | "server"; revision?: bigint; paths?: Iterable<string> } = {}): void {
    const changed = opts.paths ? Array.from(opts.paths) : null;
    for (const sub of this.watchers.values()) {
      if (changed && changed.length > 0) {
        const relevant = changed.some(
          (p) => pathHasPrefix(p, sub.request.path) || pathHasPrefix(sub.request.path, p),
        );
        if (!relevant) continue;
      }
      sub.callback(this.evaluateSubscription(sub.request, sub.exactGet, opts.source, opts.revision));
    }
  }

  watcherCount(): number {
    return this.watchers.size;
  }
}
