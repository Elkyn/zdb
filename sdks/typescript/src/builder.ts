import {
  ABSENT,
  AggOp,
  ChangeOp,
  ErrorCode,
  FilterOp,
  FulltextMatchMode,
  GeoQueryKind,
  MutationOp,
  SortDirection,
  SubscriptionKind,
  ZdbError,
  hasOwn,
  isZdbTaggedValue,
  type AggExpr,
  type AggExprDef,
  type AggregateSpec,
  type ChangeEvent,
  type CollectionGroupOptions,
  type CollectionGroupSpec,
  type ConnectionState,
  type ConnectionStateListener,
  type Cursor,
  type ExplainReport,
  type FilterOpInput,
  type FulltextMatchModeInput,
  type FulltextQuery,
  type GeoBox,
  type GeoNear,
  type GeoQuery,
  type HybridQueryOptions,
  type HybridRrfSpec,
  type VectorQuery,
  type VectorQueryOptions,
  type MutationEnvelope,
  type MutationReceipt,
  type PageCursor,
  type QueryFilter,
  type QueryOrderBy,
  type QueryRequest,
  type QueryResponse,
  type RecordEnvelope,
  type ResultEnvelope,
  type SortDirectionInput,
  type SubscribeAck,
  type SubscribeDelta,
  type SubscribeQuerySpec,
  type SubscribeResync,
  type TxRequest,
  type ZdbValue,
} from "./types.ts";
import {
  compareValues,
  hasSubscribeQuerySpec,
  normalizeAggOp,
  normalizeFilterOp,
  normalizeSortDirection,
} from "./wire.ts";

export const agg = {
  count(field?: string): AggExprDef {
    return field !== undefined ? { op: AggOp.COUNT, field } : { op: AggOp.COUNT };
  },
  sum(field: string): AggExprDef {
    return { op: AggOp.SUM, field };
  },
  avg(field: string): AggExprDef {
    return { op: AggOp.AVG, field };
  },
  min(field: string): AggExprDef {
    return { op: AggOp.MIN, field };
  },
  max(field: string): AggExprDef {
    return { op: AggOp.MAX, field };
  },
} as const;

export interface MutationOptions {
  clientId?: string;
  mutationId?: string;
  baseRevision?: bigint | number;
  recordGeneration?: bigint | number | null;
}

export interface WatchEvent<T = ZdbValue> {
  type: "snapshot" | "delta" | "resync";
  subscriptionId: bigint;
  cursor?: Cursor;
  snapshot?: RecordEnvelope<T>[];
  deltas?: SubscribeDelta["deltas"];
  resync?: SubscribeResync;
}

export type WatchCallback<T = ZdbValue> = (event: WatchEvent<T>) => void;

export interface WatchOptions {
  kind?: SubscriptionKind;
  cursor?: Cursor;
}

export type AuthChangePhase = "pending" | "ready";
export type AuthChangeListener = (generation: number, phase: AuthChangePhase) => void;

export interface FilterClauseInput {
  field: string;
  op: FilterOpInput;
  value: ZdbValue;
}

export class ZdbFilterBuilder {
  readonly filters: QueryFilter[] = [];

  where(field: string, op: FilterOpInput, value: ZdbValue): this {
    this.filters.push({
      field,
      op: normalizeFilterOp(op),
      value,
    });
    return this;
  }
}

export type OrBranchInput =
  | FilterClauseInput
  | readonly FilterClauseInput[]
  | ((branch: ZdbFilterBuilder) => unknown);

export function normalizeOrBranches(branches: readonly OrBranchInput[]): QueryFilter[][] {
  const out: QueryFilter[][] = [];
  if (branches.length === 1 && Array.isArray(branches[0])) {
    const singleArr = branches[0] as readonly unknown[];
    const allClauses = singleArr.every(
      (item) =>
        typeof item === "object" &&
        item !== null &&
        !Array.isArray(item) &&
        "field" in item &&
        "op" in item,
    );
    if (allClauses) {
      for (const clause of singleArr as readonly FilterClauseInput[]) {
        out.push([{ field: clause.field, op: normalizeFilterOp(clause.op), value: clause.value }]);
      }
      return out;
    }
  }
  for (const branch of branches) {
    if (typeof branch === "function") {
      const fb = new ZdbFilterBuilder();
      branch(fb);
      if (fb.filters.length > 0) {
        out.push(fb.filters);
      }
    } else if (Array.isArray(branch)) {
      const normalized: QueryFilter[] = (branch as readonly FilterClauseInput[]).map((c): QueryFilter => ({
        field: c.field,
        op: normalizeFilterOp(c.op),
        value: c.value,
      }));
      if (normalized.length > 0) {
        out.push(normalized);
      }
    } else {
      const c = branch as FilterClauseInput;
      out.push([{ field: c.field, op: normalizeFilterOp(c.op), value: c.value }]);
    }
  }
  return out;
}

export interface ZdbTransport {
  readonly defaultClientId: string;
  nextMutationId(): string;
  getAuthGeneration?(): number;
  onAuthChange?(listener: AuthChangeListener): () => void;
  getConnectionState?(): ConnectionState;
  onConnectionStateChange?(listener: ConnectionStateListener): () => void;
  executeQuery(req: QueryRequest): Promise<QueryResponse>;
  executeExactGet?<T = ZdbValue>(path: string): Promise<T | typeof ABSENT>;
  executeExplain(req: QueryRequest): Promise<ExplainReport>;
  executeMutate(env: MutationEnvelope): Promise<MutationReceipt>;
  executeTx(tx: TxRequest): Promise<MutationReceipt>;
  subscribe?(
    path: string,
    kind: SubscriptionKind,
    cb: WatchCallback<ZdbValue>,
    cursor?: Cursor,
    querySpec?: SubscribeQuerySpec,
  ): Promise<{ ack: SubscribeAck; unsubscribe: () => Promise<void> }>;
}

// --- Client-side query predicate, fulltext & sort evaluation (defense-in-depth for live views) ---

const utf8Encoder = new TextEncoder();

function compareUtf8Strings(a: string, b: string): number {
  if (a === b) return 0;
  const ba = utf8Encoder.encode(a);
  const bb = utf8Encoder.encode(b);
  const n = Math.min(ba.length, bb.length);
  for (let i = 0; i < n; i++) {
    if (ba[i] < bb[i]) return -1;
    if (ba[i] > bb[i]) return 1;
  }
  return ba.length < bb.length ? -1 : 1;
}

export function getFieldValueByPath(payload: ZdbValue, fieldPath: string): ZdbValue {
  if (
    payload === ABSENT ||
    payload === undefined ||
    payload === null ||
    typeof payload !== "object" ||
    Array.isArray(payload) ||
    payload instanceof Uint8Array ||
    isZdbTaggedValue(payload)
  ) {
    return ABSENT;
  }
  if (fieldPath === "") return payload;
  const rootObj = payload as Record<string, ZdbValue>;
  if (hasOwn(rootObj, fieldPath)) {
    const direct = rootObj[fieldPath];
    return direct === undefined ? ABSENT : direct;
  }
  // A literal property wins over a dotted field traversal. Slashes
  // delimit record subpaths and have no special meaning in a query.
  const segs = fieldPath.split(".");
  let cur: ZdbValue = payload;
  for (const seg of segs) {
    if (
      cur === undefined ||
      cur === null ||
      typeof cur !== "object" ||
      Array.isArray(cur) ||
      cur instanceof Uint8Array ||
      isZdbTaggedValue(cur)
    ) {
      return ABSENT;
    }
    const obj = cur as Record<string, ZdbValue>;
    if (!hasOwn(obj, seg)) return ABSENT;
    cur = obj[seg];
    if (cur === ABSENT || cur === undefined) return ABSENT;
  }
  return cur;
}

export function matchesQueryFilter(payload: ZdbValue, recordPath: string, filter: QueryFilter): boolean {
  const actual = filter.field === "__path__" ? recordPath : getFieldValueByPath(payload, filter.field);
  if (filter.op === FilterOp.EXISTS) {
    if (typeof filter.value !== "boolean") return false;
    return (actual !== ABSENT && actual !== undefined) === filter.value;
  }
  if (actual === ABSENT || actual === undefined) {
    return false;
  }
  switch (filter.op) {
    case FilterOp.EQ:
      return compareValues(actual, filter.value) === 0;
    case FilterOp.NE:
      return compareValues(actual, filter.value) !== 0;
    case FilterOp.LT:
      return compareValues(actual, filter.value) < 0;
    case FilterOp.LE:
      return compareValues(actual, filter.value) <= 0;
    case FilterOp.GT:
      return compareValues(actual, filter.value) > 0;
    case FilterOp.GE:
      return compareValues(actual, filter.value) >= 0;
    case FilterOp.IN: {
      if (!Array.isArray(filter.value)) return false;
      for (const item of filter.value) {
        if (compareValues(actual, item) === 0) return true;
      }
      return false;
    }
    case FilterOp.ARRAY_CONTAINS: {
      if (!Array.isArray(actual)) return false;
      for (const item of actual) {
        if (compareValues(item, filter.value) === 0) return true;
      }
      return false;
    }
    case FilterOp.STARTS_WITH:
      return typeof actual === "string" && typeof filter.value === "string" && actual.startsWith(filter.value);
    case FilterOp.ARRAY_CONTAINS_ANY: {
      if (!Array.isArray(actual) || !Array.isArray(filter.value) || filter.value.length === 0) return false;
      for (const elem of actual) {
        for (const cand of filter.value) {
          if (compareValues(elem, cand) === 0) return true;
        }
      }
      return false;
    }
    case FilterOp.NOT_IN: {
      if (!Array.isArray(filter.value)) return false;
      for (const cand of filter.value) {
        if (compareValues(actual, cand) === 0) return false;
      }
      return true;
    }
    default:
      return false;
  }
}

export function matchesQueryFilters(
  payload: ZdbValue,
  recordPath: string,
  filters: readonly QueryFilter[],
): boolean {
  for (const f of filters) {
    if (!matchesQueryFilter(payload, recordPath, f)) return false;
  }
  return true;
}

export function matchesOrGroups(
  payload: ZdbValue,
  recordPath: string,
  orGroups: readonly (readonly QueryFilter[])[],
): boolean {
  if (orGroups.length === 0) return true;
  for (const branch of orGroups) {
    if (matchesQueryFilters(payload, recordPath, branch)) return true;
  }
  return false;
}

const MAX_FULLTEXT_TOKEN_BYTES = 128;

/**
 * UTF-8 byte tokenizer used for offline search.
 * - Token bytes: ASCII alphanumeric (`a-z`, `A-Z`, `0-9`), `_`, or any byte `>= 0x80`.
 * - Case folding: ASCII-only (`A-Z` -> `a-z`); non-ASCII bytes `>= 0x80` stay untouched.
 * - Max token length: 128 UTF-8 bytes (bytes beyond 128 in the same token are truncated).
 */
export function tokenizeFulltext(text: string): Uint8Array[] {
  const bytes = utf8Encoder.encode(text);
  const tokens: Uint8Array[] = [];
  const cur: number[] = [];
  for (let i = 0; i < bytes.length; i++) {
    const c = bytes[i];
    const isAlnum =
      (c >= 0x61 && c <= 0x7a) ||
      (c >= 0x41 && c <= 0x5a) ||
      (c >= 0x30 && c <= 0x39) ||
      c === 0x5f ||
      c >= 0x80;
    if (isAlnum) {
      const lc = c >= 0x41 && c <= 0x5a ? c + 32 : c;
      if (cur.length < MAX_FULLTEXT_TOKEN_BYTES) {
        cur.push(lc);
      }
    } else if (cur.length > 0) {
      tokens.push(Uint8Array.from(cur));
      cur.length = 0;
    }
  }
  if (cur.length > 0) {
    tokens.push(Uint8Array.from(cur));
  }
  return tokens;
}

function tokenBytesKey(tok: Uint8Array): string {
  // Bijective 1-byte -> 1-UTF-16-code-unit mapping preserves exact raw bytes even if truncated mid-UTF-8.
  let s = "";
  for (let i = 0; i < tok.length; i++) {
    s += String.fromCharCode(tok[i]);
  }
  return s;
}

function collectValueTokensIntoSet(val: ZdbValue, tokens: Set<string>): void {
  if (typeof val === "string") {
    for (const tok of tokenizeFulltext(val)) {
      tokens.add(tokenBytesKey(tok));
    }
  } else if (Array.isArray(val)) {
    for (const item of val) {
      collectValueTokensIntoSet(item, tokens);
    }
  } else if (
    val !== ABSENT &&
    val !== undefined &&
    val !== null &&
    typeof val === "object" &&
    !(val instanceof Uint8Array) &&
    !isZdbTaggedValue(val)
  ) {
    for (const v of Object.values(val as Record<string, ZdbValue>)) {
      collectValueTokensIntoSet(v, tokens);
    }
  }
}

export function matchesFulltextQuery(payload: ZdbValue, ft: FulltextQuery): boolean {
  const queryTokens = tokenizeFulltext(ft.query);
  if (queryTokens.length === 0) return false;

  const targetVal = ft.field === "" ? payload : getFieldValueByPath(payload, ft.field);
  if (targetVal === ABSENT || targetVal === undefined) return false;

  const docTokens = new Set<string>();
  collectValueTokensIntoSet(targetVal, docTokens);
  if (docTokens.size === 0) return false;

  const mode = ft.matchMode;
  const isAnyTerm = mode === FulltextMatchMode.ANY_TERM || mode === "any" || mode === "any_term";
  const isAllTerms =
    mode === undefined || mode === FulltextMatchMode.ALL_TERMS || mode === "all" || mode === "all_terms";
  if (!isAllTerms && !isAnyTerm) {
    throw new ZdbError(ErrorCode.INVALID_ARGUMENT, `Unknown fulltext match mode: ${String(mode)}`);
  }

  if (isAnyTerm) {
    for (const tok of queryTokens) {
      if (docTokens.has(tokenBytesKey(tok))) return true;
    }
    return false;
  }
  for (const tok of queryTokens) {
    if (!docTokens.has(tokenBytesKey(tok))) return false;
  }
  return true;
}

export function matchesSubscribeQuerySpec(
  payload: ZdbValue,
  recordPath: string,
  spec: SubscribeQuerySpec,
): boolean {
  if (spec.filters && spec.filters.length > 0 && !matchesQueryFilters(payload, recordPath, spec.filters)) {
    return false;
  }
  if (spec.orGroups && spec.orGroups.length > 0 && !matchesOrGroups(payload, recordPath, spec.orGroups)) {
    return false;
  }
  if (spec.fulltext && !matchesFulltextQuery(payload, spec.fulltext)) {
    return false;
  }
  return true;
}

export function compareRecordEnvelopes(
  a: RecordEnvelope,
  b: RecordEnvelope,
  orderBy: readonly QueryOrderBy[],
): number {
  for (const item of orderBy) {
    if (item.field === "__path__") {
      const pOrd = compareUtf8Strings(a.path, b.path);
      if (pOrd !== 0) {
        return item.direction === SortDirection.ASC ? pOrd : -pOrd;
      }
      continue;
    }
    const va = getFieldValueByPath(a.payload, item.field);
    const vb = getFieldValueByPath(b.payload, item.field);
    const ord = compareValues(va, vb);
    if (ord !== 0) {
      return item.direction === SortDirection.ASC ? ord : -ord;
    }
  }
  return compareUtf8Strings(a.path, b.path);
}

function createFilteredWatchHandler<T>(
  spec: SubscribeQuerySpec,
  cb: WatchCallback<T>,
  onInvalidate?: (subscriptionId: bigint) => Promise<RecordEnvelope[] | null>,
  isActive?: () => boolean,
): {
  onAck: (ack: SubscribeAck) => void;
  onTransportEvent: WatchCallback<ZdbValue>;
} {
  const allRecords = new Map<string, RecordEnvelope>();
  const lastKnownGeneration = new Map<string, bigint>();
  let emittedMap = new Map<string, RecordEnvelope>();
  let emittedPaths: string[] = [];

  const applyDeltaToAll = (d: ChangeEvent): void => {
    if (d.op === ChangeOp.VIEW_INVALIDATE) {
      return;
    }
    if (d.op === ChangeOp.VIEW_EXIT) {
      // Remove from THIS filtered watch view only (not a record deletion)
      allRecords.delete(d.recordPath);
      return;
    }
    if (d.op === ChangeOp.DELETE) {
      const prev = allRecords.get(d.recordPath);
      if (prev && d.revision < prev.revision) return;
      lastKnownGeneration.set(d.recordPath, d.generation ?? prev?.generation ?? 0n);
      allRecords.delete(d.recordPath);
      return;
    }
    const prev = allRecords.get(d.recordPath);
    if (prev && d.revision < prev.revision) return;
    const prior = prev?.generation ?? lastKnownGeneration.get(d.recordPath) ?? 0n;
    const nextGen = d.generation ?? (
      d.op === ChangeOp.INSERT && (!prev || prev.deleted)
        ? prior > 0n && prior < 0xffff_ffff_ffff_ffffn ? prior + 1n : 0n
        : prior
    );
    lastKnownGeneration.set(d.recordPath, nextGen);
    allRecords.set(d.recordPath, {
      partitionId: d.partitionId,
      path: d.recordPath,
      revision: d.revision,
      generation: nextGen,
      deleted: false,
      payload: d.afterOrDelta,
    });
  };

  const computeView = (): RecordEnvelope[] => {
    const matched: RecordEnvelope[] = [];
    for (const rec of allRecords.values()) {
      if (rec.deleted) continue;
      if (!matchesSubscribeQuerySpec(rec.payload, rec.path, spec)) continue;
      matched.push(rec);
    }
    if (spec.orderBy && spec.orderBy.length > 0) {
      matched.sort((a, b) => compareRecordEnvelopes(a, b, spec.orderBy!));
    } else {
      matched.sort((a, b) => compareUtf8Strings(a.path, b.path));
    }
    if (spec.limit !== undefined && matched.length > spec.limit) {
      return matched.slice(0, spec.limit);
    }
    return matched;
  };

  const onAck = (ack: SubscribeAck): void => {
    allRecords.clear();
    for (const rec of ack.snapshot) {
      if (!rec.deleted) {
        allRecords.set(rec.path, rec);
        lastKnownGeneration.set(rec.path, rec.generation);
      }
    }
    for (const d of ack.deltas) {
      applyDeltaToAll(d);
    }
    const view = computeView();
    emittedMap = new Map(view.map((r) => [r.path, r]));
    emittedPaths = view.map((r) => r.path);
    const filteredAckDeltas = ack.deltas.filter((d) => emittedMap.has(d.recordPath));
    cb({
      type: "snapshot",
      subscriptionId: ack.subscriptionId,
      cursor: ack.cursor,
      snapshot: view as RecordEnvelope<T>[],
      deltas: filteredAckDeltas,
    });
  };

  const onTransportEvent: WatchCallback<ZdbValue> = (ev) => {
    if (ev.type === "resync") {
      allRecords.clear();
      emittedMap.clear();
      emittedPaths = [];
      lastKnownGeneration.clear();
      cb(ev as WatchEvent<T>);
      return;
    }
    if (ev.type === "snapshot") {
      allRecords.clear();
      for (const rec of ev.snapshot ?? []) {
        if (!rec.deleted) {
          allRecords.set(rec.path, rec);
          lastKnownGeneration.set(rec.path, rec.generation);
        }
      }
      for (const d of ev.deltas ?? []) {
        applyDeltaToAll(d);
      }
      const view = computeView();
      emittedMap = new Map(view.map((r) => [r.path, r]));
      emittedPaths = view.map((r) => r.path);
      cb({
        type: "snapshot",
        subscriptionId: ev.subscriptionId,
        cursor: ev.cursor,
        snapshot: view as RecordEnvelope<T>[],
        deltas: (ev.deltas ?? []).filter((d) => emittedMap.has(d.recordPath)),
      });
      return;
    }
    if (ev.type === "delta" && ev.deltas) {
      if (ev.deltas.some((d) => d.op === ChangeOp.VIEW_INVALIDATE)) {
        if (onInvalidate) {
          void onInvalidate(ev.subscriptionId)
            .then((refreshed) => {
              if (refreshed !== null) {
                allRecords.clear();
                for (const rec of refreshed) {
                  if (!rec.deleted) {
                    allRecords.set(rec.path, rec);
                    lastKnownGeneration.set(rec.path, rec.generation);
                  }
                }
                const view = computeView();
                emittedMap = new Map(view.map((r) => [r.path, r]));
                emittedPaths = view.map((r) => r.path);
                try {
                  cb({
                    type: "snapshot",
                    subscriptionId: ev.subscriptionId,
                    snapshot: view as RecordEnvelope<T>[],
                    deltas: [],
                  });
                } catch {
                  // Prevent throwing user callback from becoming an unhandled Promise rejection
                }
              } else if (!isActive || isActive()) {
                try {
                  cb(ev as WatchEvent<T>);
                } catch {
                  // Prevent throwing user callback from becoming an unhandled Promise rejection
                }
              }
            })
            .catch(() => {
              // Guard against rejected onInvalidate or callback errors crashing the runtime
            });
        } else {
          cb(ev as WatchEvent<T>);
        }
        return;
      }

      const incomingByPath = new Map<string, ChangeEvent>();
      let maxRev = 0n;
      let lastPid = "";
      for (const d of ev.deltas) {
        applyDeltaToAll(d);
        incomingByPath.set(d.recordPath, d);
        if (d.revision > maxRev) maxRev = d.revision;
        if (d.partitionId) lastPid = d.partitionId;
      }

      const nextView = computeView();
      const nextViewMap = new Map(nextView.map((r) => [r.path, r]));
      const nextPaths = nextView.map((r) => r.path);

      const effectiveDeltas: ChangeEvent[] = [];

      // 1. Records that left the matching/top-K view -> VIEW_EXIT (if server sent VIEW_EXIT) or DELETE
      for (const [prevPath, prevRec] of emittedMap.entries()) {
        if (!nextViewMap.has(prevPath)) {
          const orig = incomingByPath.get(prevPath);
          effectiveDeltas.push({
            partitionId: orig?.partitionId ?? prevRec.partitionId ?? lastPid,
            revision: orig?.revision ?? (maxRev > prevRec.revision ? maxRev : prevRec.revision),
            ordinal: orig?.ordinal ?? 0,
            txId: orig?.txId ?? 0n,
            mutationId: orig?.mutationId ?? "",
            recordPath: prevPath,
            op: orig?.op === ChangeOp.VIEW_EXIT ? ChangeOp.VIEW_EXIT : ChangeOp.DELETE,
            changedFields: orig?.changedFields ?? [],
            beforeIndexedFields: orig?.beforeIndexedFields ?? ABSENT,
            afterOrDelta: ABSENT,
          });
        }
      }

      // 2. Records that entered or updated within the matching/top-K view
      for (const rec of nextView) {
        const wasPresent = emittedMap.has(rec.path);
        const orig = incomingByPath.get(rec.path);
        if (!wasPresent) {
          effectiveDeltas.push({
            partitionId: orig?.partitionId ?? rec.partitionId,
            revision: orig?.revision ?? rec.revision,
            ordinal: orig?.ordinal ?? 0,
            txId: orig?.txId ?? 0n,
            mutationId: orig?.mutationId ?? "",
            recordPath: rec.path,
            op: ChangeOp.INSERT,
            changedFields: orig?.changedFields ?? [],
            beforeIndexedFields: orig?.beforeIndexedFields ?? ABSENT,
            afterOrDelta: rec.payload,
          });
        } else if (
          orig &&
          orig.op !== ChangeOp.DELETE &&
          orig.op !== ChangeOp.VIEW_EXIT &&
          orig.op !== ChangeOp.VIEW_INVALIDATE
        ) {
          effectiveDeltas.push({
            ...orig,
            op: ChangeOp.UPDATE,
          });
        }
      }

      const orderChanged =
        emittedPaths.length !== nextPaths.length ||
        emittedPaths.some((p, idx) => p !== nextPaths[idx]);

      emittedMap = nextViewMap;
      emittedPaths = nextPaths;

      if (effectiveDeltas.length > 0 || orderChanged) {
        cb({
          type: "delta",
          subscriptionId: ev.subscriptionId,
          deltas: effectiveDeltas,
          snapshot: nextView as RecordEnvelope<T>[],
        });
      }
    }
  };

  return { onAck, onTransportEvent };
}

const MAX_EARLY_EVENTS = 10_000;

export class ZdbBuilder<T = ZdbValue> {
  private readonly transport: ZdbTransport;
  private readonly path: string;
  private filters: QueryFilter[] | undefined;
  private orGroupsList: QueryFilter[][] | undefined;
  private fulltextVal: FulltextQuery | undefined;
  private vectorVal: VectorQuery | undefined;
  private hybridVal: HybridRrfSpec | undefined;
  private aggregateAggs: AggExpr[] | undefined;
  private aggregateGroupBy: string[] | undefined;
  private aggregateGroupOrderBy: QueryOrderBy[] | undefined;
  private aggregateGroupLimit: number | undefined;
  private geoVal: GeoQuery | undefined;
  private collectionGroupVal: CollectionGroupSpec | undefined;
  private orderByList: QueryOrderBy[] | undefined;
  private limitVal: number | undefined;
  private shallowVal = false;
  private depthVal: number | undefined;
  private projectionList: string[] | undefined;
  private countOnlyVal = false;
  private includeRefsList: string[] | undefined;
  private pageCursorVal: PageCursor | undefined;
  private hasQueryModifiers = false;

  constructor(transport: ZdbTransport, path: string) {
    this.transport = transport;
    this.path = path;
  }

  clone(): ZdbBuilder<T> {
    const copy = new ZdbBuilder<T>(this.transport, this.path);
    copy.filters = this.filters !== undefined ? this.filters.map((f) => ({ ...f })) : undefined;
    copy.orGroupsList =
      this.orGroupsList !== undefined
        ? this.orGroupsList.map((group) => group.map((f) => ({ ...f })))
        : undefined;
    copy.fulltextVal = this.fulltextVal !== undefined ? { ...this.fulltextVal } : undefined;
    copy.vectorVal =
      this.vectorVal !== undefined
        ? {
            ...this.vectorVal,
            values:
              this.vectorVal.values instanceof Float32Array
                ? new Float32Array(this.vectorVal.values)
                : [...this.vectorVal.values],
          }
        : undefined;
    copy.hybridVal = this.hybridVal !== undefined ? { ...this.hybridVal } : undefined;
    copy.aggregateAggs = this.aggregateAggs !== undefined ? this.aggregateAggs.map((a) => ({ ...a })) : undefined;
    copy.aggregateGroupBy = this.aggregateGroupBy !== undefined ? [...this.aggregateGroupBy] : undefined;
    copy.aggregateGroupOrderBy =
      this.aggregateGroupOrderBy !== undefined ? this.aggregateGroupOrderBy.map((o) => ({ ...o })) : undefined;
    copy.aggregateGroupLimit = this.aggregateGroupLimit;
    copy.geoVal =
      this.geoVal !== undefined
        ? {
            ...this.geoVal,
            ...(this.geoVal.near ? { near: { ...this.geoVal.near } } : {}),
            ...(this.geoVal.box ? { box: { ...this.geoVal.box } } : {}),
          }
        : undefined;
    copy.collectionGroupVal = this.collectionGroupVal !== undefined ? { ...this.collectionGroupVal } : undefined;
    copy.orderByList = this.orderByList !== undefined ? this.orderByList.map((o) => ({ ...o })) : undefined;
    copy.limitVal = this.limitVal;
    copy.shallowVal = this.shallowVal;
    copy.depthVal = this.depthVal;
    copy.projectionList = this.projectionList !== undefined ? [...this.projectionList] : undefined;
    copy.countOnlyVal = this.countOnlyVal;
    copy.includeRefsList = this.includeRefsList !== undefined ? [...this.includeRefsList] : undefined;
    copy.pageCursorVal =
      this.pageCursorVal !== undefined
        ? { ...this.pageCursorVal, lastSortTuple: [...this.pageCursorVal.lastSortTuple] }
        : undefined;
    copy.hasQueryModifiers = this.hasQueryModifiers;
    return copy;
  }

  where(field: string, op: FilterOpInput, value: ZdbValue): this {
    this.hasQueryModifiers = true;
    const list = this.filters ?? (this.filters = []);
    list.push({
      field,
      op: normalizeFilterOp(op),
      value,
    });
    return this;
  }

  or(...branches: OrBranchInput[]): this {
    const normalized = normalizeOrBranches(branches);
    if (normalized.length > 0) {
      this.hasQueryModifiers = true;
      const list = this.orGroupsList ?? (this.orGroupsList = []);
      list.push(...normalized);
    }
    return this;
  }

  fulltext(field: string, query: string, opts?: { matchMode?: FulltextMatchModeInput }): this {
    this.hasQueryModifiers = true;
    this.fulltextVal = opts?.matchMode !== undefined ? { field, query, matchMode: opts.matchMode } : { field, query };
    return this;
  }

  nearVector(field: string, values: Float32Array | readonly number[], opts: VectorQueryOptions = {}): this {
    this.hasQueryModifiers = true;
    this.vectorVal = {
      field,
      values: values instanceof Float32Array ? new Float32Array(values) : [...values],
      metric: opts.metric,
      efSearch: opts.efSearch,
      maxDistance: opts.maxDistance,
    };
    return this;
  }

  hybrid(opts: HybridQueryOptions = {}): this {
    this.hasQueryModifiers = true;
    this.hybridVal = { ...opts };
    return this;
  }

  aggregate(spec: Record<string, AggExprDef>): this {
    const entries = Object.entries(spec);
    if (entries.length === 0) {
      throw new ZdbError(ErrorCode.INVALID_ARGUMENT, "aggregate() requires at least one aggregation expression");
    }
    this.hasQueryModifiers = true;
    const list = this.aggregateAggs ?? (this.aggregateAggs = []);
    for (const [alias, def] of entries) {
      const expr: AggExpr = {
        alias,
        op: normalizeAggOp(def.op),
        ...(def.field !== undefined ? { field: def.field } : {}),
      };
      const existingIdx = list.findIndex((item) => item.alias === alias);
      if (existingIdx >= 0) {
        list[existingIdx] = expr;
      } else {
        list.push(expr);
      }
    }
    return this;
  }

  groupBy(...fields: string[]): this {
    this.hasQueryModifiers = true;
    const list = this.aggregateGroupBy ?? (this.aggregateGroupBy = []);
    list.push(...fields);
    return this;
  }

  groupOrderBy(field: string, direction: SortDirectionInput = "asc"): this {
    this.hasQueryModifiers = true;
    const list = this.aggregateGroupOrderBy ?? (this.aggregateGroupOrderBy = []);
    list.push({
      field,
      direction: normalizeSortDirection(direction),
    });
    return this;
  }

  groupLimit(n: number): this {
    this.hasQueryModifiers = true;
    this.aggregateGroupLimit = n;
    return this;
  }

  nearGeo(field: string, opts: GeoNear): this {
    this.hasQueryModifiers = true;
    this.geoVal = {
      field,
      kind: GeoQueryKind.NEAR,
      near: {
        lat: opts.lat,
        lng: opts.lng,
        radiusMeters: opts.radiusMeters,
      },
    };
    return this;
  }

  withinBox(field: string, opts: GeoBox): this {
    this.hasQueryModifiers = true;
    this.geoVal = {
      field,
      kind: GeoQueryKind.WITHIN_BOX,
      box: {
        minLat: opts.minLat,
        minLng: opts.minLng,
        maxLat: opts.maxLat,
        maxLng: opts.maxLng,
      },
    };
    return this;
  }

  collectionGroup(collectionId: string, opts: CollectionGroupOptions = {}): this {
    this.hasQueryModifiers = true;
    this.collectionGroupVal = {
      collectionId,
      ...(opts.scopePrefix !== undefined ? { scopePrefix: opts.scopePrefix } : {}),
      ...(opts.minDepth !== undefined ? { minDepth: opts.minDepth } : {}),
      ...(opts.maxDepth !== undefined ? { maxDepth: opts.maxDepth } : {}),
    };
    return this;
  }

  orderBy(field: string, direction: SortDirectionInput = "asc"): this {
    this.hasQueryModifiers = true;
    const list = this.orderByList ?? (this.orderByList = []);
    list.push({
      field,
      direction: normalizeSortDirection(direction),
    });
    return this;
  }

  limit(n: number): this {
    this.hasQueryModifiers = true;
    this.limitVal = n;
    return this;
  }

  shallow(enabled = true): this {
    this.hasQueryModifiers = true;
    this.shallowVal = enabled;
    return this;
  }

  depth(n: number): this {
    this.hasQueryModifiers = true;
    this.depthVal = n;
    return this;
  }

  select(...fields: string[]): this {
    this.hasQueryModifiers = true;
    const list = this.projectionList ?? (this.projectionList = []);
    list.push(...fields);
    return this;
  }

  countOnly(enabled = true): this {
    this.hasQueryModifiers = true;
    this.countOnlyVal = enabled;
    return this;
  }

  include(...refFields: string[]): this {
    const list = this.includeRefsList ?? (this.includeRefsList = []);
    list.push(...refFields);
    return this;
  }

  cursor(pc: PageCursor): this {
    this.hasQueryModifiers = true;
    this.pageCursorVal = pc;
    return this;
  }

  private buildRequest(exactGet: boolean): QueryRequest {
    if (!this.hasQueryModifiers && this.includeRefsList === undefined) {
      return {
        path: this.path,
        exactGet,
      };
    }
    const hasAggs = this.aggregateAggs !== undefined && this.aggregateAggs.length > 0;
    if (
      !hasAggs &&
      ((this.aggregateGroupBy !== undefined && this.aggregateGroupBy.length > 0) ||
        (this.aggregateGroupOrderBy !== undefined && this.aggregateGroupOrderBy.length > 0) ||
        this.aggregateGroupLimit !== undefined)
    ) {
      throw new ZdbError(
        ErrorCode.INVALID_ARGUMENT,
        "groupBy(), groupOrderBy(), and groupLimit() require aggregate()",
      );
    }
    const aggregate: AggregateSpec | undefined = hasAggs
      ? {
          aggs: this.aggregateAggs!,
          ...(this.aggregateGroupBy !== undefined && this.aggregateGroupBy.length > 0
            ? { groupBy: this.aggregateGroupBy }
            : {}),
          ...(this.aggregateGroupLimit !== undefined ? { groupLimit: this.aggregateGroupLimit } : {}),
          ...(this.aggregateGroupOrderBy !== undefined && this.aggregateGroupOrderBy.length > 0
            ? { groupOrderBy: this.aggregateGroupOrderBy }
            : {}),
        }
      : undefined;
    const effectivePath =
      this.collectionGroupVal !== undefined ? (this.collectionGroupVal.scopePrefix ?? "/") : this.path;
    return {
      path: effectivePath,
      shallow: this.shallowVal,
      depth: this.depthVal,
      filters: this.filters,
      orGroups: this.orGroupsList && this.orGroupsList.length > 0 ? this.orGroupsList : undefined,
      fulltext: this.fulltextVal,
      vector: this.vectorVal,
      hybrid: this.hybridVal,
      aggregate,
      geo: this.geoVal,
      collectionGroup: this.collectionGroupVal,
      orderBy: this.orderByList,
      limit: this.limitVal,
      pageCursor: this.pageCursorVal,
      projection: this.projectionList,
      countOnly: this.countOnlyVal,
      includeRefs: this.includeRefsList,
      exactGet,
    };
  }

  private buildSubscribeQuerySpec(): SubscribeQuerySpec | undefined {
    const spec: SubscribeQuerySpec = {
      filters: this.filters && this.filters.length > 0 ? [...this.filters] : undefined,
      orGroups: this.orGroupsList && this.orGroupsList.length > 0 ? this.orGroupsList.map((g) => [...g]) : undefined,
      orderBy: this.orderByList && this.orderByList.length > 0 ? [...this.orderByList] : undefined,
      limit: this.limitVal,
      fulltext: this.fulltextVal ? { ...this.fulltextVal } : undefined,
      countOnly: this.countOnlyVal ? true : undefined,
    };
    return hasSubscribeQuerySpec(spec) ? spec : undefined;
  }

  private assertOnlinePageCursorAllowed(req: QueryRequest): void {
    if (req.pageCursor !== undefined && req.pageCursor.queryHash === 0n) {
      throw new ZdbError(
        ErrorCode.INVALID_ARGUMENT,
        "offline-generated pageCursor cannot be resumed on server; restart pagination",
      );
    }
  }

  async get(): Promise<ResultEnvelope<T | typeof ABSENT | RecordEnvelope<T>[]>> {
    if (!this.hasQueryModifiers) {
      const req = this.buildRequest(true);
      this.assertOnlinePageCursorAllowed(req);
      const resp = await this.transport.executeQuery(req);
      const val = (resp.items.length > 0 ? resp.items[0].payload : ABSENT) as T | typeof ABSENT;
      return {
        data: val,
        source: "server",
        complete: true,
        pendingWrites: false,
        revision: resp.snapshotRevision,
        databaseEpoch: resp.databaseEpoch,
        includedRefs: resp.includedRefs,
      };
    }

    return this.list();
  }

  async list(): Promise<ResultEnvelope<RecordEnvelope<T>[]>> {
    const req = this.buildRequest(false);
    this.assertOnlinePageCursorAllowed(req);
    const resp = await this.transport.executeQuery(req);
    return {
      data: resp.items as RecordEnvelope<T>[],
      source: "server",
      complete: true,
      pendingWrites: false,
      revision: resp.snapshotRevision,
      databaseEpoch: resp.databaseEpoch,
      nextPageCursor: resp.nextPageCursor ?? undefined,
      includedRefs: resp.includedRefs,
      ...(resp.distances !== undefined ? { distances: resp.distances } : {}),
      ...(resp.scores !== undefined ? { scores: resp.scores } : {}),
      ...(resp.bm25Scores !== undefined ? { bm25Scores: resp.bm25Scores } : {}),
      ...(resp.groups !== undefined ? { groups: resp.groups } : {}),
      ...(resp.geoDistancesM !== undefined ? { geoDistancesM: resp.geoDistancesM } : {}),
    };
  }

  async count(): Promise<ResultEnvelope<bigint>> {
    this.countOnlyVal = true;
    this.hasQueryModifiers = true;
    const req = this.buildRequest(false);
    this.assertOnlinePageCursorAllowed(req);
    const resp = await this.transport.executeQuery(req);
    return {
      data: resp.count,
      source: "server",
      complete: true,
      pendingWrites: false,
      revision: resp.snapshotRevision,
      databaseEpoch: resp.databaseEpoch,
    };
  }

  async explain(): Promise<ExplainReport> {
    const req = this.buildRequest(false);
    this.assertOnlinePageCursorAllowed(req);
    return this.transport.executeExplain(req);
  }

  async watch(cb: WatchCallback<T>, opts: WatchOptions = {}): Promise<() => Promise<void>> {
    if (this.hybridVal !== undefined) {
      throw new ZdbError(ErrorCode.INVALID_ARGUMENT, "watch() is not supported on hybrid queries");
    }
    if (this.vectorVal !== undefined) {
      throw new ZdbError(ErrorCode.INVALID_ARGUMENT, "watch() is not supported on vector queries");
    }
    if (
      (this.aggregateAggs !== undefined && this.aggregateAggs.length > 0) ||
      (this.aggregateGroupBy !== undefined && this.aggregateGroupBy.length > 0) ||
      (this.aggregateGroupOrderBy !== undefined && this.aggregateGroupOrderBy.length > 0) ||
      this.aggregateGroupLimit !== undefined
    ) {
      throw new ZdbError(ErrorCode.INVALID_ARGUMENT, "watch() is not supported on aggregate queries");
    }
    if (this.collectionGroupVal !== undefined) {
      throw new ZdbError(ErrorCode.INVALID_ARGUMENT, "watch() is not supported on collectionGroup queries");
    }
    if (this.geoVal !== undefined) {
      throw new ZdbError(ErrorCode.INVALID_ARGUMENT, "watch() is not supported on geo queries");
    }
    if (this.pageCursorVal !== undefined && this.pageCursorVal.queryHash === 0n) {
      throw new ZdbError(
        ErrorCode.INVALID_ARGUMENT,
        "offline-generated pageCursor cannot be resumed on server; restart pagination",
      );
    }
    if (!this.transport.subscribe) {
      throw new Error("watch() is only supported on live WebSocket transports");
    }
    const querySpec = this.buildSubscribeQuerySpec();
    const kind =
      opts.kind ?? (this.hasQueryModifiers ? SubscriptionKind.DIRECT_COLLECTION : SubscriptionKind.EXACT_PATH);

    let snapshotEmitted = false;
    let aborted = false;
    let earlyOverflow = false;
    let earlyEvents: WatchEvent<ZdbValue>[] = [];

    if (querySpec) {
      let active = true;
      const reqSnapshot = this.buildRequest(kind === SubscriptionKind.EXACT_PATH);
      const { onAck, onTransportEvent } = createFilteredWatchHandler<T>(querySpec, cb, async () => {
        if (!active) return null;
        try {
          const resp = await this.transport.executeQuery(reqSnapshot);
          return active ? resp.items : null;
        } catch {
          return null;
        }
      }, () => active);
      const queuedHandler: WatchCallback<ZdbValue> = (ev) => {
        if (aborted) return;
        if (!snapshotEmitted) {
          if (earlyEvents.length < MAX_EARLY_EVENTS) earlyEvents.push(ev);
          else earlyOverflow = true;
          return;
        }
        if (ev.type === "resync") {
          active = false;
          aborted = true;
        }
        onTransportEvent(ev);
      };
      const { ack, unsubscribe } = await this.transport.subscribe(
        this.path,
        kind,
        queuedHandler,
        opts.cursor,
        querySpec,
      );
      try {
        if (earlyOverflow) {
          throw new ZdbError(
            ErrorCode.CURSOR_EXPIRED,
            "Early watch delta buffer overflow (>10000 events); resynchronize subscription",
          );
        }
        onAck(ack);
        snapshotEmitted = true;
        if (earlyEvents.length > 0) {
          const queued = earlyEvents;
          earlyEvents = [];
          for (let i = 0; i < queued.length; i++) {
            queuedHandler(queued[i]);
          }
        }
      } catch (err) {
        active = false;
        aborted = true;
        snapshotEmitted = true;
        earlyEvents = [];
        void unsubscribe().catch(() => {});
        throw err;
      }
      return async () => {
        active = false;
        aborted = true;
        await unsubscribe();
      };
    }

    const rawCb = cb as WatchCallback<ZdbValue>;
    const queuedCb: WatchCallback<ZdbValue> = (ev) => {
      if (aborted) return;
      if (!snapshotEmitted) {
        if (earlyEvents.length < MAX_EARLY_EVENTS) earlyEvents.push(ev);
        else earlyOverflow = true;
        return;
      }
      if (ev.type === "resync") aborted = true;
      rawCb(ev);
    };
    const { ack, unsubscribe } = await this.transport.subscribe(
      this.path,
      kind,
      queuedCb,
      opts.cursor,
    );
    try {
      if (earlyOverflow) {
        throw new ZdbError(
          ErrorCode.CURSOR_EXPIRED,
          "Early watch delta buffer overflow (>10000 events); resynchronize subscription",
        );
      }
      cb({
        type: "snapshot",
        subscriptionId: ack.subscriptionId,
        cursor: ack.cursor,
        snapshot: ack.snapshot as RecordEnvelope<T>[],
        deltas: ack.deltas,
      });
      snapshotEmitted = true;
      if (earlyEvents.length > 0) {
        const queued = earlyEvents;
        earlyEvents = [];
        for (let i = 0; i < queued.length; i++) {
          queuedCb(queued[i]);
        }
      }
    } catch (err) {
      aborted = true;
      snapshotEmitted = true;
      earlyEvents = [];
      void unsubscribe().catch(() => {});
      throw err;
    }
    return async () => {
      aborted = true;
      await unsubscribe();
    };
  }

  async watchCollection(cb: WatchCallback<T>, opts: Omit<WatchOptions, "kind"> = {}): Promise<() => Promise<void>> {
    return this.watch(cb, { ...opts, kind: SubscriptionKind.DIRECT_COLLECTION });
  }

  private assertNotCollectionGroup(opName: string): void {
    if (this.collectionGroupVal !== undefined) {
      throw new ZdbError(ErrorCode.INVALID_ARGUMENT, `${opName}() is not supported on collectionGroup queries`);
    }
  }

  async set(value: T, opts: MutationOptions = {}): Promise<MutationReceipt> {
    this.assertNotCollectionGroup("set");
    return this.transport.executeMutate({
      clientId: opts.clientId ?? this.transport.defaultClientId,
      mutationId: opts.mutationId ?? this.transport.nextMutationId(),
      baseRevision: toBigIntOpt(opts.baseRevision),
      recordGeneration: toNullableBigInt(opts.recordGeneration),
      op: MutationOp.SET,
      path: this.path,
      payload: value as unknown as ZdbValue,
    });
  }

  async patch(fields: Partial<T> | Record<string, ZdbValue>, opts: MutationOptions = {}): Promise<MutationReceipt> {
    this.assertNotCollectionGroup("patch");
    return this.transport.executeMutate({
      clientId: opts.clientId ?? this.transport.defaultClientId,
      mutationId: opts.mutationId ?? this.transport.nextMutationId(),
      baseRevision: toBigIntOpt(opts.baseRevision),
      recordGeneration: toNullableBigInt(opts.recordGeneration),
      op: MutationOp.PATCH,
      path: this.path,
      payload: fields as unknown as ZdbValue,
    });
  }

  async update(fields: Partial<T>, opts: MutationOptions = {}): Promise<MutationReceipt> {
    this.assertNotCollectionGroup("update");
    return this.patch(fields, opts);
  }

  async increment(delta: bigint | number, opts: MutationOptions = {}): Promise<MutationReceipt> {
    this.assertNotCollectionGroup("increment");
    return this.transport.executeMutate({
      clientId: opts.clientId ?? this.transport.defaultClientId,
      mutationId: opts.mutationId ?? this.transport.nextMutationId(),
      baseRevision: toBigIntOpt(opts.baseRevision),
      recordGeneration: toNullableBigInt(opts.recordGeneration),
      op: MutationOp.INCREMENT,
      path: this.path,
      payload: delta,
    });
  }

  async compareAndSet(
    expectedRevision: bigint | number,
    expectedGeneration: bigint | number,
    value: T,
    opts: MutationOptions = {},
  ): Promise<MutationReceipt> {
    this.assertNotCollectionGroup("compareAndSet");
    return this.transport.executeMutate({
      clientId: opts.clientId ?? this.transport.defaultClientId,
      mutationId: opts.mutationId ?? this.transport.nextMutationId(),
      baseRevision: toBigIntOpt(opts.baseRevision),
      op: MutationOp.COMPARE_AND_SET,
      path: this.path,
      payload: value as unknown as ZdbValue,
      casExpectedRevision: BigInt(expectedRevision),
      casExpectedGeneration: BigInt(expectedGeneration),
    });
  }

  async delete(opts: MutationOptions = {}): Promise<MutationReceipt> {
    this.assertNotCollectionGroup("delete");
    return this.transport.executeMutate({
      clientId: opts.clientId ?? this.transport.defaultClientId,
      mutationId: opts.mutationId ?? this.transport.nextMutationId(),
      baseRevision: toBigIntOpt(opts.baseRevision),
      recordGeneration: toNullableBigInt(opts.recordGeneration),
      op: MutationOp.DELETE,
      path: this.path,
      payload: ABSENT,
    });
  }

  async transaction(
    partitionId: string,
    txDef: Omit<TxRequest, "clientId" | "mutationId" | "partitionId"> & {
      clientId?: string;
      mutationId?: string;
    },
  ): Promise<MutationReceipt> {
    this.assertNotCollectionGroup("transaction");
    return this.transport.executeTx({
      clientId: txDef.clientId ?? this.transport.defaultClientId,
      mutationId: txDef.mutationId ?? this.transport.nextMutationId(),
      baseRevision: txDef.baseRevision,
      partitionId,
      readSet: txDef.readSet,
      rangeReads: txDef.rangeReads,
      ops: txDef.ops,
    });
  }
}

/**
 * Strongly-typed document handle returned by `client.doc<T>(path)` or `collection.doc(id)`.
 */
export class ZdbDocRef<T = Record<string, ZdbValue>> {
  readonly path: string;
  private readonly transport: ZdbTransport;
  private includeRefsList: string[] | undefined;
  private _builder: ZdbBuilder<T> | null = null;

  constructor(transport: ZdbTransport, path: string) {
    this.transport = transport;
    this.path = path;
  }

  private getBuilder(): ZdbBuilder<T> {
    let b = this._builder;
    if (b === null) {
      b = new ZdbBuilder<T>(this.transport, this.path);
      if (this.includeRefsList !== undefined) {
        b.include(...this.includeRefsList);
      }
      this._builder = b;
    }
    return b;
  }

  include(...refFields: string[]): this {
    if (this._builder !== null) {
      this._builder.include(...refFields);
    } else {
      const list = this.includeRefsList ?? (this.includeRefsList = []);
      list.push(...refFields);
    }
    return this;
  }

  get(): Promise<T | typeof ABSENT> {
    try {
      if (this.includeRefsList === undefined && this._builder === null && this.transport.executeExactGet) {
        return this.transport.executeExactGet<T>(this.path);
      }
      return this.getBuilder()
        .get()
        .then((env) => env.data as T | typeof ABSENT);
    } catch (err) {
      return Promise.reject(err instanceof Error ? err : new Error(String(err)));
    }
  }

  async getEnvelope(): Promise<ResultEnvelope<T | typeof ABSENT>> {
    return (await this.getBuilder().get()) as ResultEnvelope<T | typeof ABSENT>;
  }

  set(value: T, opts: MutationOptions = {}): Promise<MutationReceipt> {
    try {
      return this.transport.executeMutate({
        clientId: opts.clientId ?? this.transport.defaultClientId,
        mutationId: opts.mutationId ?? this.transport.nextMutationId(),
        baseRevision: toBigIntOpt(opts.baseRevision),
        recordGeneration: toNullableBigInt(opts.recordGeneration),
        op: MutationOp.SET,
        path: this.path,
        payload: value as unknown as ZdbValue,
      });
    } catch (err) {
      return Promise.reject(err instanceof Error ? err : new Error(String(err)));
    }
  }

  update(patch: Partial<T>, opts: MutationOptions = {}): Promise<MutationReceipt> {
    return this.patch(patch, opts);
  }

  patch(fields: Partial<T> | Record<string, ZdbValue>, opts: MutationOptions = {}): Promise<MutationReceipt> {
    try {
      return this.transport.executeMutate({
        clientId: opts.clientId ?? this.transport.defaultClientId,
        mutationId: opts.mutationId ?? this.transport.nextMutationId(),
        baseRevision: toBigIntOpt(opts.baseRevision),
        recordGeneration: toNullableBigInt(opts.recordGeneration),
        op: MutationOp.PATCH,
        path: this.path,
        payload: fields as unknown as ZdbValue,
      });
    } catch (err) {
      return Promise.reject(err instanceof Error ? err : new Error(String(err)));
    }
  }

  increment(delta: bigint | number, opts: MutationOptions = {}): Promise<MutationReceipt> {
    try {
      return this.transport.executeMutate({
        clientId: opts.clientId ?? this.transport.defaultClientId,
        mutationId: opts.mutationId ?? this.transport.nextMutationId(),
        baseRevision: toBigIntOpt(opts.baseRevision),
        recordGeneration: toNullableBigInt(opts.recordGeneration),
        op: MutationOp.INCREMENT,
        path: this.path,
        payload: delta,
      });
    } catch (err) {
      return Promise.reject(err instanceof Error ? err : new Error(String(err)));
    }
  }

  compareAndSet(
    expectedRevision: bigint | number,
    expectedGeneration: bigint | number,
    value: T,
    opts: MutationOptions = {},
  ): Promise<MutationReceipt> {
    try {
      return this.transport.executeMutate({
        clientId: opts.clientId ?? this.transport.defaultClientId,
        mutationId: opts.mutationId ?? this.transport.nextMutationId(),
        baseRevision: toBigIntOpt(opts.baseRevision),
        op: MutationOp.COMPARE_AND_SET,
        path: this.path,
        payload: value as unknown as ZdbValue,
        casExpectedRevision: BigInt(expectedRevision),
        casExpectedGeneration: BigInt(expectedGeneration),
      });
    } catch (err) {
      return Promise.reject(err instanceof Error ? err : new Error(String(err)));
    }
  }

  delete(opts: MutationOptions = {}): Promise<MutationReceipt> {
    try {
      return this.transport.executeMutate({
        clientId: opts.clientId ?? this.transport.defaultClientId,
        mutationId: opts.mutationId ?? this.transport.nextMutationId(),
        baseRevision: toBigIntOpt(opts.baseRevision),
        recordGeneration: toNullableBigInt(opts.recordGeneration),
        op: MutationOp.DELETE,
        path: this.path,
        payload: ABSENT,
      });
    } catch (err) {
      return Promise.reject(err instanceof Error ? err : new Error(String(err)));
    }
  }

  async watch(cb: WatchCallback<T>, opts: WatchOptions = {}): Promise<() => Promise<void>> {
    return this.getBuilder().watch(cb, { ...opts, kind: opts.kind ?? SubscriptionKind.EXACT_PATH });
  }
}

/**
 * Immutable, strongly-typed collection query handle returned by `client.collection<T>(path)`.
 * Every chaining modifier returns a new `ZdbCollectionRef<T>` without mutating the original handle.
 */
export class ZdbCollectionRef<T = Record<string, ZdbValue>> {
  readonly path: string;
  private readonly transport: ZdbTransport;
  private readonly builder: ZdbBuilder<T>;

  constructor(transport: ZdbTransport, path: string, builder?: ZdbBuilder<T>) {
    this.transport = transport;
    this.path = path;
    this.builder = builder ?? new ZdbBuilder<T>(transport, path);
  }

  private derive(configure: (builder: ZdbBuilder<T>) => void): ZdbCollectionRef<T> {
    const next = this.builder.clone();
    configure(next);
    return new ZdbCollectionRef<T>(this.transport, this.path, next);
  }

  doc(id: string): ZdbDocRef<T> {
    const cleanId = id.startsWith("/") ? id.slice(1) : id;
    const base = this.path.endsWith("/") ? this.path.slice(0, -1) : this.path;
    return new ZdbDocRef<T>(this.transport, `${base}/${cleanId}`);
  }

  where(field: (keyof T & string) | (string & {}), op: FilterOpInput, value: ZdbValue): ZdbCollectionRef<T> {
    return this.derive((b) => b.where(field, op, value));
  }

  or(...branches: OrBranchInput[]): ZdbCollectionRef<T> {
    return this.derive((b) => b.or(...branches));
  }

  fulltext(
    field: (keyof T & string) | (string & {}),
    query: string,
    opts?: { matchMode?: FulltextMatchModeInput },
  ): ZdbCollectionRef<T> {
    return this.derive((b) => b.fulltext(field, query, opts));
  }

  nearVector(
    field: (keyof T & string) | (string & {}),
    values: Float32Array | readonly number[],
    opts: VectorQueryOptions = {},
  ): ZdbCollectionRef<T> {
    return this.derive((b) => b.nearVector(field, values, opts));
  }

  hybrid(opts: HybridQueryOptions = {}): ZdbCollectionRef<T> {
    return this.derive((b) => b.hybrid(opts));
  }

  aggregate(spec: Record<string, AggExprDef>): ZdbCollectionRef<T> {
    return this.derive((b) => b.aggregate(spec));
  }

  groupBy(...fields: Array<(keyof T & string) | (string & {})>): ZdbCollectionRef<T> {
    return this.derive((b) => b.groupBy(...fields));
  }

  groupOrderBy(field: string, direction: SortDirectionInput = "asc"): ZdbCollectionRef<T> {
    return this.derive((b) => b.groupOrderBy(field, direction));
  }

  groupLimit(n: number): ZdbCollectionRef<T> {
    return this.derive((b) => b.groupLimit(n));
  }

  nearGeo(field: (keyof T & string) | (string & {}), opts: GeoNear): ZdbCollectionRef<T> {
    return this.derive((b) => b.nearGeo(field, opts));
  }

  withinBox(field: (keyof T & string) | (string & {}), opts: GeoBox): ZdbCollectionRef<T> {
    return this.derive((b) => b.withinBox(field, opts));
  }

  orderBy(field: (keyof T & string) | (string & {}), direction: SortDirectionInput = "asc"): ZdbCollectionRef<T> {
    return this.derive((b) => b.orderBy(field, direction));
  }

  limit(n: number): ZdbCollectionRef<T> {
    return this.derive((b) => b.limit(n));
  }

  shallow(enabled = true): ZdbCollectionRef<T> {
    return this.derive((b) => b.shallow(enabled));
  }

  depth(n: number): ZdbCollectionRef<T> {
    return this.derive((b) => b.depth(n));
  }

  select(...fields: Array<(keyof T & string) | (string & {})>): ZdbCollectionRef<T> {
    return this.derive((b) => b.select(...fields));
  }

  include(...refFields: string[]): ZdbCollectionRef<T> {
    return this.derive((b) => b.include(...refFields));
  }

  cursor(pc: PageCursor): ZdbCollectionRef<T> {
    return this.derive((b) => b.cursor(pc));
  }

  async get(): Promise<RecordEnvelope<T>[]> {
    const env = await this.builder.list();
    return env.data;
  }

  async list(): Promise<ResultEnvelope<RecordEnvelope<T>[]>> {
    return this.builder.list();
  }

  async count(): Promise<ResultEnvelope<bigint>> {
    return this.builder.clone().count();
  }

  async explain(): Promise<ExplainReport> {
    return this.builder.explain();
  }

  async watch(cb: WatchCallback<T>, opts: Omit<WatchOptions, "kind"> = {}): Promise<() => Promise<void>> {
    return this.builder.watch(cb, { ...opts, kind: SubscriptionKind.DIRECT_COLLECTION });
  }
}

/**
 * Immutable, strongly-typed, read-only collection group query handle returned by
 * `client.collectionGroup<T>(collectionId, opts)`. Spans all sub-collections named
 * `collectionId` across parents/partitions without exposing document write methods (`doc`/`set`/`delete`).
 */
export class ZdbCollectionGroupRef<T = Record<string, ZdbValue>> {
  readonly collectionId: string;
  readonly scopePrefix?: string;
  readonly minDepth?: number;
  readonly maxDepth?: number;
  private readonly transport: ZdbTransport;
  private readonly builder: ZdbBuilder<T>;

  constructor(
    transport: ZdbTransport,
    collectionId: string,
    opts: CollectionGroupOptions = {},
    builder?: ZdbBuilder<T>,
  ) {
    this.transport = transport;
    this.collectionId = collectionId;
    this.scopePrefix = opts.scopePrefix;
    this.minDepth = opts.minDepth;
    this.maxDepth = opts.maxDepth;
    if (builder) {
      this.builder = builder;
    } else {
      const b = new ZdbBuilder<T>(transport, opts.scopePrefix ?? "/");
      b.collectionGroup(collectionId, opts);
      this.builder = b;
    }
  }

  private derive(configure: (builder: ZdbBuilder<T>) => void): ZdbCollectionGroupRef<T> {
    const next = this.builder.clone();
    configure(next);
    return new ZdbCollectionGroupRef<T>(
      this.transport,
      this.collectionId,
      {
        scopePrefix: this.scopePrefix,
        minDepth: this.minDepth,
        maxDepth: this.maxDepth,
      },
      next,
    );
  }

  where(field: (keyof T & string) | (string & {}), op: FilterOpInput, value: ZdbValue): ZdbCollectionGroupRef<T> {
    return this.derive((b) => b.where(field, op, value));
  }

  or(...branches: OrBranchInput[]): ZdbCollectionGroupRef<T> {
    return this.derive((b) => b.or(...branches));
  }

  aggregate(spec: Record<string, AggExprDef>): ZdbCollectionGroupRef<T> {
    return this.derive((b) => b.aggregate(spec));
  }

  groupBy(...fields: Array<(keyof T & string) | (string & {})>): ZdbCollectionGroupRef<T> {
    return this.derive((b) => b.groupBy(...fields));
  }

  groupOrderBy(field: string, direction: SortDirectionInput = "asc"): ZdbCollectionGroupRef<T> {
    return this.derive((b) => b.groupOrderBy(field, direction));
  }

  groupLimit(n: number): ZdbCollectionGroupRef<T> {
    return this.derive((b) => b.groupLimit(n));
  }

  nearGeo(field: (keyof T & string) | (string & {}), opts: GeoNear): ZdbCollectionGroupRef<T> {
    return this.derive((b) => b.nearGeo(field, opts));
  }

  withinBox(field: (keyof T & string) | (string & {}), opts: GeoBox): ZdbCollectionGroupRef<T> {
    return this.derive((b) => b.withinBox(field, opts));
  }

  orderBy(field: (keyof T & string) | (string & {}), direction: SortDirectionInput = "asc"): ZdbCollectionGroupRef<T> {
    return this.derive((b) => b.orderBy(field, direction));
  }

  limit(n: number): ZdbCollectionGroupRef<T> {
    return this.derive((b) => b.limit(n));
  }

  select(...fields: Array<(keyof T & string) | (string & {})>): ZdbCollectionGroupRef<T> {
    return this.derive((b) => b.select(...fields));
  }

  include(...refFields: string[]): ZdbCollectionGroupRef<T> {
    return this.derive((b) => b.include(...refFields));
  }

  cursor(pc: PageCursor): ZdbCollectionGroupRef<T> {
    return this.derive((b) => b.cursor(pc));
  }

  async get(): Promise<RecordEnvelope<T>[]> {
    const env = await this.builder.list();
    return env.data;
  }

  async list(): Promise<ResultEnvelope<RecordEnvelope<T>[]>> {
    return this.builder.list();
  }

  async count(): Promise<ResultEnvelope<bigint>> {
    return this.builder.clone().count();
  }

  async explain(): Promise<ExplainReport> {
    return this.builder.explain();
  }
}

function toBigIntOpt(v: bigint | number | undefined): bigint | undefined {
  if (v === undefined) return undefined;
  return typeof v === "bigint" ? v : BigInt(v);
}

function toNullableBigInt(v: bigint | number | null | undefined): bigint | null | undefined {
  if (v === undefined || v === null) return v;
  return typeof v === "bigint" ? v : BigInt(v);
}
