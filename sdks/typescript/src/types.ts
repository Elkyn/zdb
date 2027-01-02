export const ABSENT: unique symbol = Symbol.for("zdb.absent");

export function hasOwn(obj: object, key: PropertyKey): boolean {
  return Object.prototype.hasOwnProperty.call(obj, key);
}

export function defineOwnField<T extends Record<string, unknown>>(obj: T, key: string, value: unknown): void {
  Object.defineProperty(obj, key, {
    value,
    writable: true,
    enumerable: true,
    configurable: true,
  });
}

export interface ZdbRef {
  readonly __zdbType: "ref";
  readonly path: string;
}

export function zdbRef(path: string): ZdbRef {
  if (!path.startsWith("/")) {
    throw new Error(`Invalid ZDB reference path: ${path}`);
  }
  return { __zdbType: "ref", path };
}

export function isZdbRef(v: unknown): v is ZdbRef {
  return (
    typeof v === "object" &&
    v !== null &&
    hasOwn(v, "__zdbType") &&
    hasOwn(v, "path") &&
    (v as ZdbRef).__zdbType === "ref" &&
    typeof (v as ZdbRef).path === "string"
  );
}

export interface ZdbTimestamp {
  readonly __zdbType: "timestamp";
  readonly micros: bigint;
}

export function zdbTimestamp(micros: bigint | number): ZdbTimestamp {
  return {
    __zdbType: "timestamp",
    micros: typeof micros === "bigint" ? micros : BigInt(Math.trunc(micros)),
  };
}

export function isZdbTimestamp(v: unknown): v is ZdbTimestamp {
  return (
    typeof v === "object" &&
    v !== null &&
    hasOwn(v, "__zdbType") &&
    hasOwn(v, "micros") &&
    (v as ZdbTimestamp).__zdbType === "timestamp" &&
    typeof (v as ZdbTimestamp).micros === "bigint"
  );
}

export interface ZdbInt64 {
  readonly __zdbType: "int64";
  readonly value: bigint;
}

export function zdbInt64(v: number | bigint): ZdbInt64 {
  if (typeof v === "bigint") {
    return { __zdbType: "int64", value: v };
  }
  if (!Number.isInteger(v) || !Number.isSafeInteger(v)) {
    throw new RangeError(`zdbInt64 requires a safe integer or bigint, got: ${v}`);
  }
  return { __zdbType: "int64", value: BigInt(v) };
}

export function isZdbInt64(v: unknown): v is ZdbInt64 {
  return (
    typeof v === "object" &&
    v !== null &&
    hasOwn(v, "__zdbType") &&
    hasOwn(v, "value") &&
    (v as ZdbInt64).__zdbType === "int64" &&
    typeof (v as ZdbInt64).value === "bigint"
  );
}

export interface ZdbFloat64 {
  readonly __zdbType: "float64";
  readonly value: number;
}

export function zdbFloat64(v: number): ZdbFloat64 {
  return { __zdbType: "float64", value: v };
}

export function isZdbFloat64(v: unknown): v is ZdbFloat64 {
  return (
    typeof v === "object" &&
    v !== null &&
    hasOwn(v, "__zdbType") &&
    hasOwn(v, "value") &&
    (v as ZdbFloat64).__zdbType === "float64" &&
    typeof (v as ZdbFloat64).value === "number"
  );
}

export function isZdbTaggedValue(v: unknown): v is ZdbRef | ZdbTimestamp | ZdbInt64 | ZdbFloat64 {
  return isZdbRef(v) || isZdbTimestamp(v) || isZdbInt64(v) || isZdbFloat64(v);
}

export type ZdbValue =
  | typeof ABSENT
  | null
  | boolean
  | bigint
  | number
  | ZdbInt64
  | ZdbFloat64
  | ZdbTimestamp
  | string
  | Uint8Array
  | ZdbRef
  | readonly ZdbValue[]
  | { readonly [key: string]: ZdbValue };

export const ValueTag = {
  ABSENT: 0,
  NULL: 1,
  BOOLEAN: 2,
  INT64: 3,
  FLOAT64: 4,
  TIMESTAMP: 5,
  STRING: 6,
  BYTES: 7,
  REFERENCE: 8,
  ARRAY: 9,
  OBJECT: 10,
} as const;
export type ValueTag = (typeof ValueTag)[keyof typeof ValueTag];

export const ErrorCode = {
  OK: 0,
  GENERATION_MISMATCH: 1,
  RECORD_DELETED: 2,
  CAS_CONFLICT: 3,
  TX_CONFLICT: 4,
  CROSS_PARTITION_TX_NOT_SUPPORTED: 5,
  TYPE_MISMATCH: 6,
  NUMERIC_OVERFLOW: 7,
  RECEIPT_EXPIRED: 8,
  BATCH_LIMIT_EXCEEDED: 9,
  INDEX_REQUIRED: 10,
  QUERY_TOO_EXPENSIVE: 11,
  TOO_MANY_PARTITIONS: 12,
  PERMISSION_DENIED: 13,
  CURSOR_EXPIRED: 14,
  FORCE_RESYNC: 15,
  RECORD_TOO_LARGE: 16,
  SCHEMA_VALIDATION_FAILED: 17,
  ARRAY_INDEX_LIMIT_EXCEEDED: 18,
  INVALID_PATH: 19,
  INVALID_ARGUMENT: 20,
  NOT_FOUND: 21,
  NOT_LEADER: 22,
  PARTITION_MOVED: 23,
  PARTITION_SPLIT: 24,
  OUTCOME_UNKNOWN: 25,
  WRITE_BUSY: 26,
  INTERNAL_ERROR: 255,
} as const;
export type ErrorCode = (typeof ErrorCode)[keyof typeof ErrorCode];

export interface SuggestedIndexField {
  name: string;
  direction: "asc" | "desc";
}

export const VectorMetric = {
  COSINE: 0,
  L2: 1,
  DOT: 2,
} as const;
export type VectorMetric = (typeof VectorMetric)[keyof typeof VectorMetric];
export type VectorMetricInput = VectorMetric | "cosine" | "l2" | "dot";

export interface SuggestedIndex {
  name: string;
  collection_pattern: string;
  kind?: IndexKind | "scalar" | "composite" | "array_contains" | "fulltext" | "vector" | "geo";
  fields: SuggestedIndexField[];
  dimensions?: number;
  metric?: VectorMetricInput;
  collection_group?: boolean;
  collectionGroup?: boolean;
}

export type EnsureIndexInput =
  | (Omit<IndexDef, "id"> & { id?: number })
  | (SuggestedIndex & { id?: number; state?: IndexDef["state"]; maxArrayIndexElements?: number });

export type ConnectionState = "disconnected" | "connecting" | "connected" | "reconnecting";
export type ConnectionStateListener = (state: ConnectionState) => void;

export interface ReconnectOptions {
  enabled?: boolean;
  initialDelayMs?: number;
  maxDelayMs?: number;
  multiplier?: number;
  jitterFactor?: number;
  maxAttempts?: number;
}

export class ZdbError extends Error {
  readonly code: ErrorCode;
  readonly detail: string;
  readonly suggestedIndex?: SuggestedIndex;

  constructor(code: ErrorCode, message: string, detail = "") {
    super(message);
    this.name = "ZdbError";
    this.code = code;
    this.detail = detail;
    if (code === ErrorCode.INDEX_REQUIRED) {
      const trimmed = detail.trim();
      if (trimmed.startsWith("{")) {
        try {
          const parsed = JSON.parse(trimmed) as Record<string, unknown>;
          const candidate =
            parsed.suggested_index && typeof parsed.suggested_index === "object"
              ? (parsed.suggested_index as Record<string, unknown>)
              : parsed;
          if (
            typeof candidate.name === "string" &&
            typeof candidate.collection_pattern === "string" &&
            Array.isArray(candidate.fields)
          ) {
            const cgFlag =
              typeof candidate.collection_group === "boolean"
                ? candidate.collection_group
                : typeof candidate.collectionGroup === "boolean"
                  ? candidate.collectionGroup
                  : undefined;
            this.suggestedIndex = {
              name: candidate.name,
              collection_pattern: candidate.collection_pattern,
              ...(candidate.kind !== undefined ? { kind: candidate.kind as SuggestedIndex["kind"] } : {}),
              fields: candidate.fields as SuggestedIndexField[],
              ...(typeof candidate.dimensions === "number" ? { dimensions: candidate.dimensions } : {}),
              ...(candidate.metric !== undefined ? { metric: candidate.metric as VectorMetricInput } : {}),
              ...(cgFlag !== undefined ? { collection_group: cgFlag, collectionGroup: cgFlag } : {}),
            };
          }
        } catch {
          // ignore invalid detail JSON
        }
      }
    }
  }
}

export interface ResultEnvelope<T> {
  data: T;
  source: "cache" | "server";
  complete: boolean;
  pendingWrites: boolean;
  revision: bigint;
  databaseEpoch?: bigint;
  nextPageCursor?: PageCursor;
  includedRefs?: RefResult[];
  /**
   * Vector distances aligned 1:1 with `items`. In hybrid queries, lexical-only hits that did
   * not appear in the vector candidate set carry `NaN` in this array while `items[i].distance`
   * is omitted (`undefined`).
   */
  distances?: number[];
  scores?: number[];
  bm25Scores?: number[];
  groups?: AggregateGroup[];
  /** Great-circle distances in meters aligned 1:1 with `items` for geo NEAR queries. */
  geoDistancesM?: number[];
}

export interface PartitionRevision {
  partitionId: string;
  revision: bigint;
}

export interface Cursor {
  databaseEpoch: bigint;
  partitionId: string;
  revision: bigint;
  queryHash: bigint;
  securityVersion: bigint;
  partitionCursors: PartitionRevision[];
}

export interface PageCursor {
  databaseEpoch: bigint;
  queryHash: bigint;
  securityVersion: bigint;
  snapshotRevision: bigint;
  lastSortTuple: ZdbValue[];
  lastPath: string;
}

export const FilterOp = {
  EQ: 0,
  NE: 1,
  LT: 2,
  LE: 3,
  GT: 4,
  GE: 5,
  IN: 6,
  ARRAY_CONTAINS: 7,
  STARTS_WITH: 8,
  ARRAY_CONTAINS_ANY: 9,
  NOT_IN: 10,
  EXISTS: 11,
} as const;
export type FilterOp = (typeof FilterOp)[keyof typeof FilterOp];

export type FilterOpInput =
  | FilterOp
  | "=="
  | "!="
  | "<"
  | "<="
  | ">"
  | ">="
  | "in"
  | "array-contains"
  | "array_contains"
  | "startsWith"
  | "starts_with"
  | "array-contains-any"
  | "array_contains_any"
  | "not-in"
  | "not_in"
  | "exists";

export const SortDirection = {
  ASC: 0,
  DESC: 1,
} as const;
export type SortDirection = (typeof SortDirection)[keyof typeof SortDirection];

export type SortDirectionInput = SortDirection | "asc" | "desc";

export interface QueryFilter {
  field: string;
  op: FilterOp;
  value: ZdbValue;
}

export interface QueryOrderBy {
  field: string;
  direction: SortDirection;
}

export const FulltextMatchMode = {
  ALL_TERMS: 0,
  ANY_TERM: 1,
} as const;
export type FulltextMatchMode = (typeof FulltextMatchMode)[keyof typeof FulltextMatchMode];
export type FulltextMatchModeInput = FulltextMatchMode | "all" | "all_terms" | "any" | "any_term";

export interface FulltextQuery {
  field: string;
  query: string;
  matchMode?: FulltextMatchModeInput;
}

export interface VectorQuery {
  field: string;
  values: Float32Array | readonly number[];
  metric?: VectorMetricInput;
  efSearch?: number;
  maxDistance?: number;
}

export interface VectorQueryOptions {
  metric?: VectorMetricInput;
  efSearch?: number;
  maxDistance?: number;
}

export interface HybridRrfSpec {
  bm25Only?: boolean;
  rrfK?: number;
  bm25Weight?: number;
  vectorWeight?: number;
  bm25K1?: number;
  bm25B?: number;
  bm25K?: number;
  vectorK?: number;
  candidateMultiplier?: number;
  matchMode?: FulltextMatchModeInput;
}
export type HybridQueryOptions = HybridRrfSpec;

export const AggOp = {
  COUNT: 0,
  SUM: 1,
  AVG: 2,
  MIN: 3,
  MAX: 4,
} as const;
export type AggOp = (typeof AggOp)[keyof typeof AggOp];
export type AggOpInput = AggOp | "count" | "sum" | "avg" | "min" | "max";

export interface AggExprDef {
  op: AggOpInput;
  field?: string;
}

export interface AggExpr {
  alias: string;
  op: AggOp;
  field?: string;
}

export interface AggregateSpec {
  groupBy?: string[];
  aggs: AggExpr[];
  groupLimit?: number;
  groupOrderBy?: QueryOrderBy[];
}

export interface AggregateGroup {
  key: Record<string, ZdbValue>;
  values: Record<string, ZdbValue>;
}

export const GeoCurve = {
  HILBERT64: 0,
} as const;
export type GeoCurve = (typeof GeoCurve)[keyof typeof GeoCurve];
export type GeoCurveInput = GeoCurve | "hilbert64";

export const GeoQueryKind = {
  NEAR: 0,
  WITHIN_BOX: 1,
} as const;
export type GeoQueryKind = (typeof GeoQueryKind)[keyof typeof GeoQueryKind];

export interface GeoNear {
  lat: number;
  lng: number;
  radiusMeters: number;
}

export interface GeoBox {
  minLat: number;
  minLng: number;
  maxLat: number;
  maxLng: number;
}

export interface GeoQuery {
  field: string;
  kind: GeoQueryKind;
  near?: GeoNear;
  box?: GeoBox;
}

export interface CollectionGroupOptions {
  scopePrefix?: string;
  minDepth?: number;
  maxDepth?: number;
}

export interface CollectionGroupSpec extends CollectionGroupOptions {
  collectionId: string;
}

export interface SubscribeQuerySpec {
  filters?: QueryFilter[];
  orGroups?: QueryFilter[][];
  orderBy?: QueryOrderBy[];
  limit?: number;
  fulltext?: FulltextQuery;
  countOnly?: boolean;
}

export interface QueryRequest {
  path: string;
  shallow?: boolean;
  depth?: number;
  filters?: QueryFilter[];
  orGroups?: QueryFilter[][];
  fulltext?: FulltextQuery;
  vector?: VectorQuery;
  hybrid?: HybridRrfSpec;
  aggregate?: AggregateSpec;
  geo?: GeoQuery;
  collectionGroup?: CollectionGroupSpec;
  orderBy?: QueryOrderBy[];
  limit?: number;
  pageCursor?: PageCursor;
  projection?: string[];
  countOnly?: boolean;
  includeRefs?: string[];
  exactGet?: boolean;
}

export interface RecordEnvelope<T = ZdbValue> {
  partitionId: string;
  path: string;
  revision: bigint;
  generation: bigint;
  deleted: boolean;
  payload: T;
  /** Vector distance to query embedding when available (omitted for lexical-only hybrid hits). */
  distance?: number;
  score?: number;
  bm25Score?: number;
  /** Great-circle distance in meters for geo NEAR queries when available. */
  geoDistanceM?: number;
}

export const RefStatus = {
  OK: 0,
  NOT_FOUND: 1,
  PERMISSION_DENIED: 2,
} as const;
export type RefStatus = (typeof RefStatus)[keyof typeof RefStatus];

export interface RefResult {
  path: string;
  status: RefStatus;
  record: RecordEnvelope | null;
}

export interface QueryResponse {
  snapshotRevision: bigint;
  databaseEpoch: bigint;
  count: bigint;
  items: RecordEnvelope[];
  nextPageCursor: PageCursor | null;
  includedRefs: RefResult[];
  /**
   * Vector distances aligned 1:1 with `items`. In hybrid queries, lexical-only hits that did
   * not appear in the vector candidate set carry `NaN` in this array while `items[i].distance`
   * is omitted (`undefined`).
   */
  distances?: number[];
  scores?: number[];
  bm25Scores?: number[];
  groups?: AggregateGroup[];
  /** Great-circle distances in meters aligned 1:1 with `items` for geo NEAR queries. */
  geoDistancesM?: number[];
}

export const MutationOp = {
  SET: 0,
  PATCH: 1,
  INCREMENT: 2,
  COMPARE_AND_SET: 3,
  DELETE: 4,
  TX: 5,
} as const;
export type MutationOp = (typeof MutationOp)[keyof typeof MutationOp];

export interface MutationEnvelope {
  clientId: string;
  mutationId: string;
  baseRevision?: bigint;
  recordGeneration?: bigint | null;
  op: MutationOp;
  path: string;
  payload?: ZdbValue;
  casExpectedRevision?: bigint;
  casExpectedGeneration?: bigint;
}

export interface MutationReceipt {
  revision: bigint;
  generation: bigint;
  status: ErrorCode;
  result: ZdbValue;
}

export interface ReadSetEntry {
  path: string;
  expectedRevision: bigint;
  expectedGeneration: bigint;
}

export interface RangeReadEntry {
  indexId: number;
  startKey: Uint8Array;
  endKey: Uint8Array;
  snapshotRevision: bigint;
}

export interface TxSubOp {
  op: MutationOp;
  path: string;
  recordGeneration?: bigint | null;
  payload?: ZdbValue;
  casExpectedRevision?: bigint;
  casExpectedGeneration?: bigint;
}

export interface TxRequest {
  clientId: string;
  mutationId: string;
  baseRevision?: bigint;
  partitionId: string;
  readSet?: ReadSetEntry[];
  rangeReads?: RangeReadEntry[];
  ops: TxSubOp[];
}

export const ChangeOp = {
  INSERT: 0,
  UPDATE: 1,
  DELETE: 2,
  VIEW_EXIT: 3,
  VIEW_INVALIDATE: 4,
} as const;
export type ChangeOp = (typeof ChangeOp)[keyof typeof ChangeOp];

export interface ChangeEvent {
  /** Record generation at this revision, when supplied by the journal. */
  generation?: bigint;
  partitionId: string;
  revision: bigint;
  ordinal: number;
  txId: bigint;
  mutationId: string;
  recordPath: string;
  op: ChangeOp;
  changedFields: string[];
  beforeIndexedFields: ZdbValue;
  afterOrDelta: ZdbValue;
}

export const SubscriptionKind = {
  EXACT_PATH: 0,
  DIRECT_COLLECTION: 1,
} as const;
export type SubscriptionKind = (typeof SubscriptionKind)[keyof typeof SubscriptionKind];

export const SubscribeResyncReason = {
  CURSOR_EXPIRED: 1,
  EPOCH_CHANGED: 2,
  BACKPRESSURE: 3,
  SECURITY_REVOKED: 4,
  PARTITION_MOVED: 5,
  PARTITION_SPLIT: 6,
} as const;
export type SubscribeResyncReason = (typeof SubscribeResyncReason)[keyof typeof SubscribeResyncReason];

export interface SubscribeAck {
  subscriptionId: bigint;
  cursor: Cursor;
  snapshot: RecordEnvelope[];
  deltas: ChangeEvent[];
}

export interface SubscribeDelta {
  subscriptionId: bigint;
  databaseEpoch: bigint;
  securityVersion: bigint;
  deltas: ChangeEvent[];
}

export interface SubscribeResync {
  subscriptionId: bigint;
  code: ErrorCode;
  reason: SubscribeResyncReason;
  message: string;
}

export interface AuthResp {
  authenticated: boolean;
  subject: string;
  securityVersion: bigint;
}

export interface SyncPullResp {
  databaseEpoch: bigint;
  currentRevision: bigint;
  gcFloorRevision: bigint;
  securityVersion: bigint;
  events: ChangeEvent[];
  hasMore: boolean;
  lastOrdinal: number;
  /** A masked empty response cannot establish completeness. Refresh authorized scopes. */
  snapshotRequired?: boolean;
}

export interface ExplainReport {
  planKind: number;
  indexId: number | null;
  indexName: string;
  recordsScanned: bigint;
  resultsReturned: bigint;
  rlsFiltered: bigint;
  elapsedUs: bigint;
  estimatedCost: bigint;
}

export const IndexKind = {
  SCALAR: 0,
  COMPOSITE: 1,
  ARRAY_CONTAINS: 2,
  FULLTEXT: 3,
  VECTOR: 4,
  GEO: 5,
} as const;
export type IndexKind = (typeof IndexKind)[keyof typeof IndexKind];

export const IndexState = {
  BUILDING: 0,
  READY: 1,
  DROPPING: 2,
} as const;
export type IndexState = (typeof IndexState)[keyof typeof IndexState];

export interface IndexFieldDef {
  name: string;
  direction?: "asc" | "desc" | SortDirection;
}

export interface IndexDef {
  id: number;
  name: string;
  collectionPattern: string;
  kind?: IndexKind | "scalar" | "composite" | "array_contains" | "fulltext" | "vector" | "geo";
  state?: IndexState | "building" | "ready" | "dropping";
  maxArrayIndexElements?: number;
  dimensions?: number;
  metric?: VectorMetricInput;
  m?: number;
  efConstruction?: number;
  geoCurve?: GeoCurveInput;
  geoMinLevel?: number;
  geoMaxLevel?: number;
  collectionGroup?: boolean;
  fields: IndexFieldDef[];
}

export interface PolicyDef {
  canGet?: string;
  canList?: string;
  canCreate?: string;
  canUpdate?: string;
  canDelete?: string;
  memberships?: Array<{ orgId: string; uid: string; role: string }>;
}
