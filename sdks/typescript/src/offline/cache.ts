import {
  ABSENT,
  ChangeOp,
  ErrorCode,
  FilterOp,
  GeoQueryKind,
  SortDirection,
  ZdbError,
  defineOwnField,
  hasOwn,
  isZdbFloat64,
  isZdbInt64,
  isZdbTaggedValue,
  type ChangeEvent,
  type CollectionGroupSpec,
  type GeoBox,
  type PageCursor,
  type QueryFilter,
  type QueryOrderBy,
  type QueryRequest,
  type QueryResponse,
  type RecordEnvelope,
  type SyncPullResp,
  type ZdbValue,
} from "../types.ts";
import { bucketFnv1a, compareValues } from "../wire.ts";
import { getFieldValueByPath, matchesFulltextQuery, matchesOrGroups } from "../builder.ts";
import {
  decodeJsonBytes,
  encodeJsonBytes,
  OpfsStorageAdapter,
  type IntegrityReport,
  type CacheUpdate,
  type StorageBackend,
} from "./idb_opfs_adapter.ts";
import {
  IDENTITY_META_KEY,
  canonicalIdentityKey,
  isIdentityBound,
  normalizeIdentity,
  type OfflineIdentityBinding,
} from "./identity.ts";

export interface BoundaryRuleDef {
  pattern: string;
  partitionSource: string;
  partitionIsLiteral?: boolean;
  bucketVar?: string | null;
  bucketCount?: number;
}

export interface ResolvedBoundary {
  partitionId: string;
  boundaryPath: string;
  subpath: string;
  rulePattern: string;
}

interface ParsedRule {
  def: BoundaryRuleDef;
  segments: Array<{ kind: "literal" | "param"; value: string }>;
  literalCount: number;
}

export class BoundaryRegistryTs {
  private readonly rules: ParsedRule[] = [];
  public autoBoundary = true;

  static createAuto(): BoundaryRegistryTs {
    return new BoundaryRegistryTs();
  }

  addRule(def: BoundaryRuleDef): void {
    if (def.pattern.length < 2 || !def.pattern.startsWith("/") || def.pattern.endsWith("/")) {
      throw new Error(`Invalid boundary pattern: ${def.pattern}`);
    }
    const normalizedDef: BoundaryRuleDef = {
      pattern: def.pattern,
      partitionSource: def.partitionSource,
      partitionIsLiteral: def.partitionIsLiteral ?? false,
      bucketVar: def.bucketVar ?? null,
      bucketCount: def.bucketCount ?? 0,
    };
    const rawSegs = normalizedDef.pattern.slice(1).split("/");
    let literalCount = 0;
    const segments = rawSegs.map((s) => {
      if (s.startsWith("$")) {
        return { kind: "param" as const, value: s.slice(1) };
      }
      literalCount += 1;
      return { kind: "literal" as const, value: s };
    });
    this.rules.push({ def: normalizedDef, segments, literalCount });
  }

  listDefs(): BoundaryRuleDef[] {
    return this.rules.map((r) => r.def);
  }

  resolve(rawPath: string): ResolvedBoundary | null {
    if (!isValidPath(rawPath)) return null;
    const pathSegs = rawPath === "/" ? [] : rawPath.slice(1).split("/");

    let best: ParsedRule | null = null;
    for (const rule of this.rules) {
      if (pathSegs.length < rule.segments.length) continue;
      let matched = true;
      for (let i = 0; i < rule.segments.length; i++) {
        const rs = rule.segments[i];
        if (rs.kind === "literal" && pathSegs[i] !== rs.value) {
          matched = false;
          break;
        }
      }
      if (!matched) continue;
      if (!best) {
        best = rule;
      } else if (
        rule.segments.length > best.segments.length ||
        (rule.segments.length === best.segments.length && rule.literalCount > best.literalCount)
      ) {
        best = rule;
      }
    }

    if (!best) {
      if (this.autoBoundary && pathSegs.length >= 2) {
        const docDepth = (pathSegs.length & 1) === 0 ? pathSegs.length : pathSegs.length - 1;
        const partitionId = pathSegs[0];
        const boundaryPath = "/" + pathSegs.slice(0, docDepth).join("/");
        const subpath = pathSegs.slice(docDepth).join("/");
        return {
          partitionId,
          boundaryPath,
          subpath,
          rulePattern: "/auto",
        };
      }
      return null;
    }

    let partBase: string | null = best.def.partitionIsLiteral ? best.def.partitionSource : null;
    let bucketVal: string | null = null;

    for (let i = 0; i < best.segments.length; i++) {
      const rs = best.segments[i];
      if (rs.kind !== "param") continue;
      if (!best.def.partitionIsLiteral && rs.value === best.def.partitionSource) {
        partBase = pathSegs[i];
      }
      if (best.def.bucketVar && rs.value === best.def.bucketVar) {
        bucketVal = pathSegs[i];
      }
    }

    if (partBase === null) return null;
    let partitionId = partBase;
    const bucketCount = best.def.bucketCount ?? 0;
    if (best.def.bucketVar && bucketCount > 1) {
      if (bucketVal === null) return null;
      const b = bucketFnv1a(bucketVal, bucketCount);
      partitionId = `${partBase}#b${b}`;
    }

    const boundaryPath = "/" + pathSegs.slice(0, best.segments.length).join("/");
    const subpath = pathSegs.slice(best.segments.length).join("/");
    return {
      partitionId,
      boundaryPath,
      subpath,
      rulePattern: best.def.pattern,
    };
  }

  /**
   * Resolves the `partitionId` for a collection or subscription target, matching
   * `BoundaryRegistry.resolveCollectionPartition`:
   * 1. Explicit rule whose parent collection prefix matches `rawPath`.
   * 2. Explicit rule matching `rawPath` directly (without auto-boundary fallback).
   * 3. Zero-config auto-boundary fallback (`segs[0]`) when enabled and `rawPath` is non-root.
   */
  resolveCollectionPartition(rawPath: string): string | null {
    if (!isValidPath(rawPath) || rawPath === "/") return null;
    const segs = rawPath.slice(1).split("/");
    if (segs.length === 0) return null;

    let bestRule: ParsedRule | null = null;
    for (const rule of this.rules) {
      if (rule.segments.length !== segs.length + 1) continue;
      let matched = true;
      for (let i = 0; i < segs.length; i++) {
        const rs = rule.segments[i];
        if (rs.kind === "literal" && rs.value !== segs[i]) {
          matched = false;
          break;
        }
      }
      if (!matched) continue;
      if (!bestRule || rule.literalCount > bestRule.literalCount) {
        bestRule = rule;
      }
    }
    if (bestRule) {
      if (bestRule.def.partitionIsLiteral) return bestRule.def.partitionSource;
      for (let i = 0; i < segs.length; i++) {
        const rs = bestRule.segments[i];
        if (rs.kind === "param" && rs.value === bestRule.def.partitionSource) {
          return segs[i];
        }
      }
    }

    const savedAuto = this.autoBoundary;
    this.autoBoundary = false;
    const direct = this.resolve(rawPath);
    this.autoBoundary = savedAuto;
    if (direct) return direct.partitionId;

    if (this.autoBoundary) {
      return segs[0];
    }
    return null;
  }

  /**
   * Checks whether `rawPath` is an exact record boundary (matching Zig `BoundaryRegistry.isRecordBoundary`).
   */
  isRecordBoundary(rawPath: string): boolean {
    if (!isValidPath(rawPath) || rawPath === "/") return false;
    const segs = rawPath.slice(1).split("/");
    if (segs.length < 2) return false;
    for (const rule of this.rules) {
      if (rule.segments.length !== segs.length) continue;
      let matched = true;
      for (let i = 0; i < rule.segments.length; i++) {
        const rs = rule.segments[i];
        if (rs.kind === "literal" && rs.value !== segs[i]) {
          matched = false;
          break;
        }
      }
      if (matched) return true;
    }
    return (segs.length % 2) === 0;
  }
}

export function isValidPath(raw: string): boolean {
  if (!raw || !raw.startsWith("/")) return false;
  if (raw === "/") return true;
  if (raw.endsWith("/")) return false;
  if (raw.includes("\0")) return false;
  const segs = raw.slice(1).split("/");
  if (segs.length > 32) return false;
  const encoder = new TextEncoder();
  for (const seg of segs) {
    if (seg.length === 0 || seg === "." || seg === "..") return false;
    if (encoder.encode(seg).length > 512) return false;
  }
  return true;
}

export function pathDepth(p: string): number {
  if (p === "/") return 0;
  return p.slice(1).split("/").length;
}

export function pathHasPrefix(path: string, prefix: string): boolean {
  if (prefix === "/") return true;
  if (path.length < prefix.length) return false;
  if (!path.startsWith(prefix)) return false;
  return path.length === prefix.length || path[prefix.length] === "/";
}

export const getFieldByPath = getFieldValueByPath;

export function getRecordSubpath(payload: ZdbValue, fieldPath: string): ZdbValue {
  if (
    payload === ABSENT ||
    payload === null ||
    typeof payload !== "object" ||
    Array.isArray(payload) ||
    payload instanceof Uint8Array ||
    isZdbTaggedValue(payload)
  ) {
    return ABSENT;
  }
  if (fieldPath === "") return payload;
  const segs = fieldPath.split("/");
  let cur: ZdbValue = payload;
  for (const seg of segs) {
    if (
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

export function matchesFilter(payload: ZdbValue, recordPath: string, filter: QueryFilter): boolean {
  const actual = filter.field === "__path__" ? recordPath : getFieldByPath(payload, filter.field);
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

export function matchesAllFilters(payload: ZdbValue, recordPath: string, filters: QueryFilter[]): boolean {
  for (const f of filters) {
    if (!matchesFilter(payload, recordPath, f)) return false;
  }
  return true;
}

function compareUtf8Strings(a: string, b: string): number {
  if (a === b) return 0;
  const enc = new TextEncoder();
  const ba = enc.encode(a);
  const bb = enc.encode(b);
  const n = Math.min(ba.length, bb.length);
  for (let i = 0; i < n; i++) {
    if (ba[i] < bb[i]) return -1;
    if (ba[i] > bb[i]) return 1;
  }
  return ba.length < bb.length ? -1 : 1;
}

export function compareRecords(a: RecordEnvelope, b: RecordEnvelope, orderBy: QueryOrderBy[]): number {
  for (const item of orderBy) {
    if (item.field === "__path__") {
      const pOrd = compareUtf8Strings(a.path, b.path);
      if (pOrd !== 0) {
        return item.direction === SortDirection.ASC ? pOrd : -pOrd;
      }
      continue;
    }
    const va = getFieldByPath(a.payload, item.field);
    const vb = getFieldByPath(b.payload, item.field);
    const ord = compareValues(va, vb);
    if (ord !== 0) {
      return item.direction === SortDirection.ASC ? ord : -ord;
    }
  }
  return compareUtf8Strings(a.path, b.path);
}

export function projectPayload(payload: ZdbValue, fields: string[]): ZdbValue {
  if (
    fields.length === 0 ||
    payload === ABSENT ||
    payload === null ||
    typeof payload !== "object" ||
    Array.isArray(payload) ||
    payload instanceof Uint8Array ||
    isZdbTaggedValue(payload)
  ) {
    return payload;
  }
  const obj = payload as Record<string, ZdbValue>;
  const out: Record<string, ZdbValue> = {};
  // Projection paths select subtrees. Selecting the whole parent wins
  // over any narrower paths, regardless of input order.
  const groups = new Map<string, string[] | null>();
  for (const path of fields) {
    if (!path) continue;
    const dot = path.indexOf(".");
    if (dot < 0) {
      groups.set(path, null);
      continue;
    }
    const key = path.slice(0, dot);
    if (groups.get(key) === null) continue;
    const children = groups.get(key) ?? [];
    children.push(path.slice(dot + 1));
    groups.set(key, children);
  }
  for (const [key, children] of groups) {
    if (!hasOwn(obj, key)) continue;
    const value = obj[key];
    if (value === ABSENT || value === undefined) continue;
    if (children === null) {
      defineOwnField(out, key, value);
    } else if (value !== null && typeof value === "object" && !Array.isArray(value) &&
               !(value instanceof Uint8Array) && !isZdbTaggedValue(value)) {
      const child = projectPayload(value, children);
      if (child !== null && typeof child === "object" && Object.keys(child).length) {
        defineOwnField(out, key, child);
      }
    }
  }
  return out;
}

/** WGS-84 mean spherical Earth radius in meters. */
export const EARTH_RADIUS_METERS = 6_371_000.0;

/** Exact WGS-84 spherical Haversine distance in meters. */
export function haversineMeters(lat1: number, lng1: number, lat2: number, lng2: number): number {
  const rad = Math.PI / 180.0;
  const rLat1 = lat1 * rad;
  const rLat2 = lat2 * rad;
  const dLat = (lat2 - lat1) * rad;
  const dLng = (lng2 - lng1) * rad;
  const sinDLat = Math.sin(dLat * 0.5);
  const sinDLng = Math.sin(dLng * 0.5);
  const a = sinDLat * sinDLat + Math.cos(rLat1) * Math.cos(rLat2) * sinDLng * sinDLng;
  const aClamped = Math.min(1.0, Math.max(0.0, a));
  const c = 2.0 * Math.atan2(Math.sqrt(aClamped), Math.sqrt(1.0 - aClamped));
  return EARTH_RADIUS_METERS * c;
}

/** Exact bounding box check supporting anti-meridian wrap (`minLng > maxLng`). */
export function pointInGeoBox(lat: number, lng: number, box: GeoBox): boolean {
  if (lat < box.minLat || lat > box.maxLat) return false;
  if (box.minLng <= box.maxLng) {
    return lng >= box.minLng && lng <= box.maxLng;
  }
  return lng >= box.minLng || lng <= box.maxLng;
}

function valueToFiniteNumber(v: ZdbValue | undefined): number | null {
  if (v === undefined || v === ABSENT || v === null) return null;
  let n: number;
  if (typeof v === "number") {
    n = v;
  } else if (typeof v === "bigint") {
    n = Number(v);
  } else if (isZdbFloat64(v)) {
    n = v.value;
  } else if (isZdbInt64(v)) {
    n = Number(v.value);
  } else {
    return null;
  }
  if (!Number.isFinite(n)) return null;
  return n === 0 ? 0 : n;
}

/** Extracts validated `{ lat, lng }` from `{ lat, lng }`, `{ lat, lon }`, or GeoJSON `Point`. */
export function extractGeoPoint(val: ZdbValue): { lat: number; lng: number } | null {
  if (
    val === ABSENT ||
    val === undefined ||
    val === null ||
    typeof val !== "object" ||
    Array.isArray(val) ||
    val instanceof Uint8Array ||
    isZdbTaggedValue(val)
  ) {
    return null;
  }
  const obj = val as Record<string, ZdbValue>;
  if (hasOwn(obj, "lat") && obj.lat !== ABSENT && obj.lat !== undefined) {
    const rawLng =
      hasOwn(obj, "lng") && obj.lng !== ABSENT && obj.lng !== undefined
        ? obj.lng
        : hasOwn(obj, "lon")
          ? obj.lon
          : undefined;
    const lat = valueToFiniteNumber(obj.lat);
    const lng = valueToFiniteNumber(rawLng);
    if (lat === null || lng === null) return null;
    if (lat < -90 || lat > 90 || lng < -180 || lng > 180) return null;
    return { lat, lng };
  }
  if (hasOwn(obj, "type") && obj.type === "Point" && hasOwn(obj, "coordinates") && Array.isArray(obj.coordinates)) {
    const coords = obj.coordinates;
    if (coords.length >= 2) {
      const lng = valueToFiniteNumber(coords[0]);
      const lat = valueToFiniteNumber(coords[1]);
      if (lat === null || lng === null) return null;
      if (lat < -90 || lat > 90 || lng < -180 || lng > 180) return null;
      return { lat, lng };
    }
  }
  return null;
}

export function matchesCollectionGroupPath(
  cg: CollectionGroupSpec,
  recordPath: string,
  boundaries?: BoundaryRegistryTs,
): boolean {
  if (!isValidPath(recordPath) || recordPath === "/") return false;
  const segs = recordPath.slice(1).split("/");
  if (segs.length < 2) return false;
  // Direct parent collection segment must match collectionId
  if (segs[segs.length - 2] !== cg.collectionId) return false;
  // Enforce exact record path boundary (even segment count by default, or explicit boundary rule)
  const isBoundary = boundaries ? boundaries.isRecordBoundary(recordPath) : (segs.length % 2) === 0;
  if (!isBoundary) return false;
  if (cg.scopePrefix !== undefined && cg.scopePrefix !== "" && cg.scopePrefix !== "/") {
    if (!pathHasPrefix(recordPath, cg.scopePrefix) || recordPath === cg.scopePrefix) return false;
  }
  const d = segs.length;
  if (cg.minDepth !== undefined && d < cg.minDepth) return false;
  if (cg.maxDepth !== undefined && d > cg.maxDepth) return false;
  return true;
}

function isCandidateAfterCursor(
  rec: RecordEnvelope,
  geoDistanceM: number | undefined,
  sortByGeoDistance: boolean,
  orderBy: QueryOrderBy[],
  pc: PageCursor,
): boolean {
  if (sortByGeoDistance) {
    if (pc.lastSortTuple.length === 0) {
      return compareUtf8Strings(rec.path, pc.lastPath) > 0;
    }
    const cDist = valueToFiniteNumber(pc.lastSortTuple[0]);
    if (cDist === null) {
      return true;
    }
    const d = geoDistanceM ?? Number.POSITIVE_INFINITY;
    if (d > cDist) return true;
    if (d < cDist) return false;
    return compareUtf8Strings(rec.path, pc.lastPath) > 0;
  }
  const len = Math.min(orderBy.length, pc.lastSortTuple.length);
  for (let i = 0; i < len; i++) {
    const item = orderBy[i];
    const va = item.field === "__path__" ? rec.path : getFieldByPath(rec.payload, item.field);
    const vb = pc.lastSortTuple[i];
    const ord = compareValues(va, vb);
    if (ord !== 0) {
      const directed = item.direction === SortDirection.ASC ? ord : -ord;
      return directed > 0;
    }
  }
  return compareUtf8Strings(rec.path, pc.lastPath) > 0;
}

export function evalQueryRecords(
  records: Iterable<RecordEnvelope>,
  req: QueryRequest,
  boundaries?: BoundaryRegistryTs,
): { count: number; items: RecordEnvelope[]; nextPageCursor?: PageCursor; geoDistancesM?: number[] } {
  if (req.hybrid !== undefined) {
    throw new ZdbError(ErrorCode.INVALID_ARGUMENT, "hybrid queries are not supported offline");
  }
  if (req.vector !== undefined) {
    throw new ZdbError(ErrorCode.INVALID_ARGUMENT, "vector queries are not supported offline");
  }
  if (req.aggregate !== undefined) {
    throw new ZdbError(ErrorCode.INVALID_ARGUMENT, "aggregate queries are not supported offline");
  }

  if (req.collectionGroup !== undefined) {
    const cg = req.collectionGroup;
    if (!cg.collectionId || cg.collectionId.length === 0) {
      throw new ZdbError(ErrorCode.INVALID_ARGUMENT, "CollectionGroup query requires a non-empty collectionId");
    }
    if (cg.minDepth !== undefined && (!Number.isInteger(cg.minDepth) || cg.minDepth < 2 || cg.minDepth > 32)) {
      throw new ZdbError(ErrorCode.INVALID_ARGUMENT, `collectionGroup.minDepth out of range 2..32: ${cg.minDepth}`);
    }
    if (cg.maxDepth !== undefined && (!Number.isInteger(cg.maxDepth) || cg.maxDepth < 2 || cg.maxDepth > 32)) {
      throw new ZdbError(ErrorCode.INVALID_ARGUMENT, `collectionGroup.maxDepth out of range 2..32: ${cg.maxDepth}`);
    }
    if (cg.minDepth !== undefined && cg.maxDepth !== undefined && cg.minDepth > cg.maxDepth) {
      throw new ZdbError(ErrorCode.INVALID_ARGUMENT, "collectionGroup.minDepth must be <= maxDepth");
    }
  }

  if (req.geo !== undefined) {
    const gq = req.geo;
    if (gq.kind === GeoQueryKind.NEAR) {
      if (
        !gq.near ||
        !Number.isFinite(gq.near.lat) ||
        !Number.isFinite(gq.near.lng) ||
        !Number.isFinite(gq.near.radiusMeters) ||
        gq.near.lat < -90 ||
        gq.near.lat > 90 ||
        gq.near.lng < -180 ||
        gq.near.lng > 180 ||
        gq.near.radiusMeters < 0
      ) {
        throw new ZdbError(ErrorCode.INVALID_ARGUMENT, "Invalid Geo NEAR parameters");
      }
    } else if (gq.kind === GeoQueryKind.WITHIN_BOX) {
      if (
        !gq.box ||
        !Number.isFinite(gq.box.minLat) ||
        !Number.isFinite(gq.box.minLng) ||
        !Number.isFinite(gq.box.maxLat) ||
        !Number.isFinite(gq.box.maxLng) ||
        gq.box.minLat < -90 ||
        gq.box.minLat > 90 ||
        gq.box.maxLat < -90 ||
        gq.box.maxLat > 90 ||
        gq.box.minLng < -180 ||
        gq.box.minLng > 180 ||
        gq.box.maxLng < -180 ||
        gq.box.maxLng > 180 ||
        gq.box.minLat > gq.box.maxLat
      ) {
        throw new ZdbError(ErrorCode.INVALID_ARGUMENT, "Invalid Geo WITHIN_BOX parameters");
      }
    }
  }

  const baseDepth = pathDepth(req.path);
  const filters = req.filters ?? [];
  const orGroups = req.orGroups ?? [];
  const fulltext = req.fulltext;
  const orderBy = req.orderBy ?? [];
  const projection = req.projection ?? [];
  const isGeoNear = req.geo?.kind === GeoQueryKind.NEAR;
  const candidates: Array<{ rec: RecordEnvelope; geoDistanceM?: number }> = [];

  for (const rec of records) {
    if (rec.deleted) continue;
    if (req.collectionGroup !== undefined) {
      if (!matchesCollectionGroupPath(req.collectionGroup, rec.path, boundaries)) continue;
    } else {
      if (!pathHasPrefix(rec.path, req.path) || rec.path === req.path) continue;
      if (req.shallow) {
        if (pathDepth(rec.path) !== baseDepth + 1) continue;
      } else if (req.depth !== undefined) {
        const d = pathDepth(rec.path);
        if (d < baseDepth || d - baseDepth > req.depth) continue;
      }
    }
    if (orderBy.some(({ field }) => field !== "__path__" && getFieldByPath(rec.payload, field) === ABSENT)) continue;
    if (!matchesAllFilters(rec.payload, rec.path, filters)) continue;
    if (orGroups.length > 0 && !matchesOrGroups(rec.payload, rec.path, orGroups)) continue;
    if (fulltext && !matchesFulltextQuery(rec.payload, fulltext)) continue;

    let geoDistanceM: number | undefined;
    if (req.geo !== undefined) {
      const fval = getFieldValueByPath(rec.payload, req.geo.field);
      const pt = extractGeoPoint(fval);
      if (!pt) continue;
      if (req.geo.kind === GeoQueryKind.NEAR) {
        const gn = req.geo.near!;
        const d = haversineMeters(gn.lat, gn.lng, pt.lat, pt.lng);
        if (d > gn.radiusMeters) continue;
        geoDistanceM = d;
      } else if (req.geo.kind === GeoQueryKind.WITHIN_BOX) {
        const gb = req.geo.box!;
        if (!pointInGeoBox(pt.lat, pt.lng, gb)) continue;
      }
    }

    candidates.push({ rec, geoDistanceM });
  }

  const sortByGeoDistance = isGeoNear && orderBy.length === 0;
  const filteredCandidates =
    req.pageCursor !== undefined
      ? candidates.filter((c) =>
          isCandidateAfterCursor(c.rec, c.geoDistanceM, sortByGeoDistance, orderBy, req.pageCursor!),
        )
      : candidates;

  const totalCount = filteredCandidates.length;
  if (req.countOnly) {
    return { count: totalCount, items: [] };
  }

  filteredCandidates.sort((a, b) => {
    if (sortByGeoDistance) {
      const da = a.geoDistanceM ?? Number.POSITIVE_INFINITY;
      const db = b.geoDistanceM ?? Number.POSITIVE_INFINITY;
      if (da !== db) return da < db ? -1 : 1;
      return compareUtf8Strings(a.rec.path, b.rec.path);
    }
    return compareRecords(a.rec, b.rec, orderBy);
  });

  const hasMore = req.limit !== undefined && filteredCandidates.length > req.limit;
  const sliced = hasMore ? filteredCandidates.slice(0, req.limit) : filteredCandidates;

  let nextPageCursor: PageCursor | undefined;
  if (hasMore && sliced.length > 0) {
    const last = sliced[sliced.length - 1];
    const lastSortTuple: ZdbValue[] = sortByGeoDistance
      ? [last.geoDistanceM!]
      : orderBy.map((item) =>
          item.field === "__path__" ? last.rec.path : cloneValue(getFieldByPath(last.rec.payload, item.field)),
        );
    nextPageCursor = {
      databaseEpoch: req.pageCursor?.databaseEpoch ?? 0n,
      queryHash: 0n,
      securityVersion: req.pageCursor?.securityVersion ?? 0n,
      snapshotRevision: last.rec.revision,
      lastSortTuple,
      lastPath: last.rec.path,
    };
  }

  const outItems: RecordEnvelope[] = sliced.map(({ rec, geoDistanceM }): RecordEnvelope => {
    const clean = stripQueryMetadata(rec);
    const base: RecordEnvelope =
      projection.length > 0
        ? {
            ...clean,
            payload: projectPayload(clean.payload, projection),
          }
        : clean;
    if (geoDistanceM !== undefined) {
      base.geoDistanceM = geoDistanceM;
    }
    return base;
  });

  if (isGeoNear) {
    return {
      count: totalCount,
      items: outItems,
      ...(nextPageCursor !== undefined ? { nextPageCursor } : {}),
      geoDistancesM: sliced.map((c) => c.geoDistanceM!),
    };
  }
  return {
    count: totalCount,
    items: outItems,
    ...(nextPageCursor !== undefined ? { nextPageCursor } : {}),
  };
}

export function cloneValue(val: ZdbValue): ZdbValue {
  if (
    val === ABSENT ||
    val === undefined ||
    val === null ||
    typeof val === "boolean" ||
    typeof val === "bigint" ||
    typeof val === "number" ||
    typeof val === "string"
  ) {
    return val;
  }
  if (val instanceof Uint8Array) {
    return val.slice();
  }
  if (isZdbTaggedValue(val)) {
    return { ...val };
  }
  if (Array.isArray(val)) {
    return val.map((item) => cloneValue(item));
  }
  const out: Record<string, ZdbValue> = {};
  for (const [k, v] of Object.entries(val)) {
    if (v === ABSENT || v === undefined) continue;
    defineOwnField(out, k, cloneValue(v));
  }
  return out;
}

export function stripQueryMetadata(rec: RecordEnvelope): RecordEnvelope {
  return {
    partitionId: rec.partitionId,
    path: rec.path,
    revision: rec.revision,
    generation: rec.generation,
    deleted: rec.deleted,
    payload: cloneValue(rec.payload),
  };
}

export function cloneRecordEnvelope(rec: RecordEnvelope): RecordEnvelope {
  return {
    partitionId: rec.partitionId,
    path: rec.path,
    revision: rec.revision,
    generation: rec.generation,
    deleted: rec.deleted,
    payload: cloneValue(rec.payload),
    ...(rec.distance !== undefined ? { distance: rec.distance } : {}),
    ...(rec.score !== undefined ? { score: rec.score } : {}),
    ...(rec.bm25Score !== undefined ? { bm25Score: rec.bm25Score } : {}),
    ...(rec.geoDistanceM !== undefined ? { geoDistanceM: rec.geoDistanceM } : {}),
  };
}

export interface QueryCoverageEntry {
  queryKey: string;
  /** The complete scope to replay after an authorized empty pull. */
  request?: QueryRequest;
  path: string;
  partitionId: string;
  revision: bigint;
  databaseEpoch: bigint;
  securityVersion: bigint;
  complete: boolean;
  exactGet: boolean;
  shallow?: boolean;
  depth?: number;
  recordPaths: string[];
  updatedAtMs: number;
}

export interface PartitionJournalCheckpoint {
  revision: bigint;
  ordinal: number | null;
}

export interface CacheMetaState {
  databaseEpoch: bigint;
  securityVersion: bigint;
  partitionRevisions: Record<string, bigint>;
  partitionCheckpoints?: Record<string, PartitionJournalCheckpoint>;
  partitionBootstrappedCollections?: Record<string, string[]>;
  identity?: OfflineIdentityBinding | null;
}

function isPathCoveredByCollection(recordPath: string, collectionPath: string): boolean {
  const normCol =
    collectionPath.length > 1 && collectionPath.endsWith("/")
      ? collectionPath.slice(0, -1)
      : collectionPath;
  if (normCol === "/") return true;
  return recordPath === normCol || recordPath.startsWith(normCol + "/");
}

export function isFullUnfilteredCollectionQuery(req: QueryRequest): boolean {
  if (req.exactGet) return false;
  if (req.countOnly) return false;
  if (req.shallow) return false;
  if (req.depth !== undefined) return false;
  if (req.pageCursor !== undefined) return false;
  if (req.filters && req.filters.length > 0) return false;
  if (req.orGroups && req.orGroups.length > 0) return false;
  if (req.fulltext !== undefined) return false;
  if (req.vector !== undefined) return false;
  if (req.hybrid !== undefined) return false;
  if (req.aggregate !== undefined) return false;
  if (req.geo !== undefined) return false;
  if (req.collectionGroup !== undefined) return false;
  if (req.limit !== undefined) return false;
  if (req.projection && req.projection.length > 0) return false;
  return true;
}

function isCheckpointAhead(
  next: PartitionJournalCheckpoint,
  prev: PartitionJournalCheckpoint | undefined,
): boolean {
  if (!prev) return true;
  if (next.revision > prev.revision) return true;
  if (next.revision < prev.revision) return false;
  if (prev.ordinal === null) return false; // whole revision already complete
  if (next.ordinal === null) return true; // advancing from partial ordinal to whole revision complete
  return next.ordinal > prev.ordinal;
}

const META_STATE_KEY = "cache_meta_v1";
const REFRESH_KEY = "cache_refresh_v1";
export const PENDING_RESYNC_PATHS_KEY = "pending_resync_paths_v1";

// The adapter is the unit of ownership. Sessions sharing one adapter must
// serialize cache writes, including identity changes and startup recovery.
const cacheWriters = new WeakMap<StorageBackend, Promise<void>>();

const interrupted = new WeakSet<StorageBackend>();

function withCacheWriter<T>(storage: StorageBackend, write: () => Promise<T>, recovering = false): Promise<T> {
  const previous = cacheWriters.get(storage) ?? Promise.resolve();
  const result = previous.then(async () => {
    if (!recovering && interrupted.has(storage)) {
      throw new ZdbError(ErrorCode.INTERNAL_ERROR, "Reopen the offline store after an interrupted refresh");
    }
    return write();
  });
  const done = result.then(() => {}, () => {});
  cacheWriters.set(storage, done);
  void done.then(() => {
    if (cacheWriters.get(storage) === done) cacheWriters.delete(storage);
  });
  return result;
}

interface PendingRefresh {
  format: 1;
  partition: string;
  owner: string;
  records: PersistedRecordEnvelope[];
  coverage: PersistedQueryCoverageEntry[];
  removeCoverage: string[];
  state: CacheMetaState;
}

interface PersistedRecordEnvelope extends RecordEnvelope {
  _ownerIdentityKey?: string;
}

interface PersistedQueryCoverageEntry extends QueryCoverageEntry {
  _ownerIdentityKey?: string;
}

function ownerKeyMatches(entryOwnerKey: string | undefined, activeIdentityKey: string): boolean {
  if (activeIdentityKey !== "") {
    return entryOwnerKey === activeIdentityKey;
  }
  return entryOwnerKey === undefined || entryOwnerKey === "";
}

export async function readPersistedIdentity(
  storage: StorageBackend,
  strict = false,
): Promise<OfflineIdentityBinding | null> {
  try {
    const idRaw = await storage.get("meta", IDENTITY_META_KEY);
    if (idRaw) {
      const parsedId = decodeJsonBytes<OfflineIdentityBinding>(idRaw);
      if (parsedId && typeof parsedId === "object") {
        const norm = normalizeIdentity(parsedId);
        return isIdentityBound(norm) ? norm : null;
      }
    }
  } catch (error) {
    if (strict) throw error;
    // Ignore corrupt dedicated identity record; fallback to cache_meta_v1 below
  }
  try {
    const metaRaw = await storage.get("meta", META_STATE_KEY);
    if (metaRaw) {
      const meta = decodeJsonBytes<CacheMetaState>(metaRaw);
      if (meta && typeof meta === "object" && meta.identity && typeof meta.identity === "object") {
        const norm = normalizeIdentity(meta.identity);
        return isIdentityBound(norm) ? norm : null;
      }
    }
  } catch (error) {
    if (strict) throw error;
    // Ignore corrupt cache_meta_v1
  }
  return null;
}

/**
 * Discard only the derived cache after a failed refresh recovery.
 * Close all owners first, then reopen with the same identity and resync.
 * The outbox, quarantined writes and dedicated identity remain intact.
 */
export async function discardInterruptedRefresh(storage: StorageBackend): Promise<boolean> {
  return withCacheWriter(storage, async () => {
    if (await storage.get("meta", REFRESH_KEY) === null &&
        await storage.get("meta", PENDING_RESYNC_PATHS_KEY) === null) return false;
    // Older stores can have the only owner binding in the metadata we drop.
    const owner = await readPersistedIdentity(storage, true);
    if (owner && await storage.get("meta", IDENTITY_META_KEY) === null) {
      await storage.set("meta", IDENTITY_META_KEY, encodeJsonBytes(owner));
    }
    interrupted.add(storage);
    // Make any partial reset fail closed, even if the original plan was
    // readable. The caller can retry this operation after an I/O failure.
    await storage.set("meta", REFRESH_KEY, encodeJsonBytes({ format: "discard-in-progress" }));
    await storage.clearNamespace("records");
    await storage.clearNamespace("queryCoverage");
    await storage.delete("meta", META_STATE_KEY);
    await storage.delete("meta", PENDING_RESYNC_PATHS_KEY);
    await storage.delete("meta", REFRESH_KEY);
    interrupted.delete(storage);
    return true;
  }, true);
}

export function canonicalQueryKey(req: QueryRequest): string {
  const keyObj = {
    path: req.path,
    exactGet: Boolean(req.exactGet),
    shallow: Boolean(req.shallow),
    depth: req.depth ?? null,
    filters: (req.filters ?? []).map((f) => ({
      field: f.field,
      op: f.op,
      value: new TextDecoder().decode(encodeJsonBytes(f.value)),
    })),
    orGroups: (req.orGroups ?? []).map((g) =>
      g.map((f) => ({
        field: f.field,
        op: f.op,
        value: new TextDecoder().decode(encodeJsonBytes(f.value)),
      })),
    ),
    fulltext: req.fulltext ?? null,
    vector: req.vector
      ? {
          field: req.vector.field,
          values: Array.from(req.vector.values),
          metric: req.vector.metric ?? null,
          efSearch: req.vector.efSearch ?? null,
          maxDistance: req.vector.maxDistance ?? null,
        }
      : null,
    hybrid: req.hybrid ?? null,
    aggregate: req.aggregate ?? null,
    geo: req.geo ?? null,
    collectionGroup: req.collectionGroup ?? null,
    orderBy: req.limit !== undefined ? (req.orderBy ?? []) : [],
    limit: req.limit ?? null,
    countOnly: Boolean(req.countOnly),
  };
  return JSON.stringify(keyObj);
}

// Bounded scalar query scopes remain replayable across a restart. Ranked
// results and cross-partition views are refreshed by their live owners.
function refreshScope(req: QueryRequest): QueryRequest | undefined {
  if (req.exactGet || req.collectionGroup || req.vector || req.hybrid || req.aggregate || req.geo) return;
  return { ...req, pageCursor: undefined, projection: undefined, includeRefs: undefined };
}

export interface RefreshedScope {
  request: QueryRequest;
  revision: bigint;
  paths: string[];
}

export class NormalizedRecordCache {
  private readonly storage: StorageBackend;
  private readonly boundaries: BoundaryRegistryTs;
  private readonly records = new Map<string, RecordEnvelope>();
  private readonly coverage = new Map<string, QueryCoverageEntry>();
  private readonly partitionRevisions = new Map<string, bigint>();
  private readonly partitionCheckpoints = new Map<string, PartitionJournalCheckpoint>();
  /**
   * Tracks partitions whose initial journal checkpoint was bootstrapped from one or more
   * collection-scoped queries rather than an authoritative partition-wide `sync_pull`.
   * Cleared as soon as `applySyncPullPage` or `updatePartitionCursor` advances the partition.
   */
  private readonly partitionBootstrappedCollections = new Map<string, Set<string>>();
  private databaseEpoch = 0n;
  private securityVersion = 0n;
  private persistedIdentity: OfflineIdentityBinding | null = null;
  private authGeneration = 1;
  private recoveryRequired = false;
  private onOwnershipLost?: (observedPersisted: OfflineIdentityBinding | null) => void;

  constructor(storage: StorageBackend, boundaries = BoundaryRegistryTs.createAuto()) {
    this.storage = storage;
    this.boundaries = boundaries;
  }

  setOnOwnershipLost(cb?: (observedPersisted: OfflineIdentityBinding | null) => void): void {
    this.onOwnershipLost = cb;
  }

  getIdentityKey(): string {
    return canonicalIdentityKey(this.persistedIdentity);
  }

  invalidateInMemoryOnly(): void {
    this.authGeneration += 1;
    this.records.clear();
    this.coverage.clear();
    this.partitionRevisions.clear();
    this.partitionCheckpoints.clear();
    this.partitionBootstrappedCollections.clear();
    this.databaseEpoch = 0n;
    this.securityVersion = 0n;
  }

  async assertStorageOwnership(expectedGeneration?: number): Promise<void> {
    this.assertGeneration(expectedGeneration);
    if (this.recoveryRequired) {
      throw new ZdbError(ErrorCode.INTERNAL_ERROR, "Reopen the offline cache to finish a pending refresh");
    }
    const storageIdentity = await readPersistedIdentity(this.storage);
    const expectedKey = this.getIdentityKey();
    const actualKey = canonicalIdentityKey(storageIdentity);
    if (actualKey !== expectedKey) {
      this.invalidateInMemoryOnly();
      this.onOwnershipLost?.(storageIdentity);
      throw new ZdbError(
        ErrorCode.PERMISSION_DENIED,
        "Offline store ownership changed to another identity",
      );
    }
    this.assertGeneration(expectedGeneration);
  }

  async writeIdentityFence(
    identity: OfflineIdentityBinding | null,
    expectedGeneration?: number,
  ): Promise<void> {
    const gen = expectedGeneration ?? this.authGeneration;
    return withCacheWriter(this.storage, () => this.writeIdentityFenceLocked(identity, gen));
  }

  private async writeIdentityFenceLocked(
    identity: OfflineIdentityBinding | null,
    expectedGeneration?: number,
  ): Promise<void> {
    const gen = expectedGeneration ?? this.authGeneration;
    this.assertGeneration(gen);
    const normalized = identity && isIdentityBound(identity) ? normalizeIdentity(identity) : null;
    if (normalized) {
      await this.storage.set("meta", IDENTITY_META_KEY, encodeJsonBytes(normalized));
    } else {
      await this.storage.delete("meta", IDENTITY_META_KEY);
    }
    this.assertGeneration(gen);
  }

  getAuthGeneration(): number {
    return this.authGeneration;
  }

  advanceAuthGeneration(): number {
    this.authGeneration += 1;
    return this.authGeneration;
  }

  private assertGeneration(expectedGeneration?: number): void {
    if (expectedGeneration !== undefined && this.authGeneration !== expectedGeneration) {
      throw new ZdbError(
        ErrorCode.PERMISSION_DENIED,
        `Stale auth generation (${expectedGeneration} != ${this.authGeneration}); refusing cache mutation`,
      );
    }
  }

  getIdentityBinding(): OfflineIdentityBinding | null {
    return this.persistedIdentity ? { ...this.persistedIdentity } : null;
  }

  async setIdentityBinding(
    identity: OfflineIdentityBinding | null,
    expectedGeneration?: number,
  ): Promise<void> {
    const gen = expectedGeneration ?? this.authGeneration;
    return withCacheWriter(this.storage, () => this.setIdentityBindingLocked(identity, gen));
  }

  private async setIdentityBindingLocked(
    identity: OfflineIdentityBinding | null,
    expectedGeneration?: number,
  ): Promise<void> {
    const gen = expectedGeneration ?? this.authGeneration;
    this.assertGeneration(gen);
    const normalized = identity && isIdentityBound(identity) ? normalizeIdentity(identity) : null;
    this.persistedIdentity = normalized;
    if (normalized) {
      await this.storage.set("meta", IDENTITY_META_KEY, encodeJsonBytes(normalized));
    } else {
      await this.storage.delete("meta", IDENTITY_META_KEY);
    }
    this.assertGeneration(gen);
    await this.persistMeta(gen, { skipOwnershipCheck: true });
  }

  async adoptIdentityKey(expectedGeneration?: number): Promise<void> {
    const gen = expectedGeneration ?? this.authGeneration;
    return withCacheWriter(this.storage, () => this.adoptIdentityKeyLocked(gen));
  }

  private async adoptIdentityKeyLocked(expectedGeneration?: number): Promise<void> {
    const gen = expectedGeneration ?? this.authGeneration;
    await this.assertStorageOwnership(gen);
    for (const rec of this.records.values()) {
      await this.persistRecord(rec, gen);
    }
    for (const cov of this.coverage.values()) {
      await this.persistCoverage(cov, gen);
    }
    await this.persistMeta(gen);
  }

  async hasDurableRecord(boundaryPath: string): Promise<boolean> {
    try {
      const raw = await this.storage.get("records", boundaryPath);
      if (!raw) return false;
      const parsed = decodeJsonBytes<PersistedRecordEnvelope>(raw);
      if (!parsed || typeof parsed !== "object") return false;
      const entryOwnerKey =
        typeof parsed._ownerIdentityKey === "string" ? parsed._ownerIdentityKey : undefined;
      return ownerKeyMatches(entryOwnerKey, this.getIdentityKey());
    } catch {
      return false;
    }
  }

  getDatabaseEpoch(): bigint {
    return this.databaseEpoch;
  }

  getSecurityVersion(): bigint {
    return this.securityVersion;
  }

  getPartitionRevision(partitionId: string): bigint {
    return this.partitionRevisions.get(partitionId) ?? 0n;
  }

  listPartitionRevisions(): Map<string, bigint> {
    return new Map(this.partitionRevisions);
  }

  getPartitionCheckpoint(partitionId: string): PartitionJournalCheckpoint {
    const cp = this.partitionCheckpoints.get(partitionId);
    return cp ? { revision: cp.revision, ordinal: cp.ordinal } : { revision: 0n, ordinal: null };
  }

  listPartitionCheckpoints(): Map<string, PartitionJournalCheckpoint> {
    const out = new Map<string, PartitionJournalCheckpoint>();
    for (const [k, v] of this.partitionCheckpoints.entries()) {
      out.set(k, { revision: v.revision, ordinal: v.ordinal });
    }
    return out;
  }

  setSecurityVersion(version: bigint): void {
    this.securityVersion = version;
  }

  async load(): Promise<{ evicted: boolean; report: IntegrityReport }> {
    return withCacheWriter(this.storage, async () => {
      const report = await this.loadLocked();
      interrupted.delete(this.storage);
      return report;
    }, true);
  }

  private async loadLocked(): Promise<{ evicted: boolean; report: IntegrityReport }> {
    // Integrity checks may discard an unfinished view. Finish a committed
    // refresh first and never expose rows while the adapter is unavailable.
    const pending = await this.storage.get("meta", REFRESH_KEY);
    if (pending !== null) {
      interrupted.add(this.storage);
      this.recoveryRequired = true;
      try {
        // OPFS creates a zero-length directory entry before the first
        // writable closes. No row writes can precede a committed plan.
        if (pending.byteLength === 0 && this.storage instanceof OpfsStorageAdapter) {
          await this.storage.delete("meta", REFRESH_KEY);
        } else {
          await this.materializeRefresh(decodeJsonBytes<PendingRefresh>(pending));
        }
      } catch (error) {
        this.invalidateInMemoryOnly();
        this.onOwnershipLost?.(this.persistedIdentity);
        throw error;
      }
    }
    this.recoveryRequired = false;
    const report = await this.storage.checkIntegrityOrReset();
    this.records.clear();
    this.coverage.clear();
    this.partitionRevisions.clear();
    this.partitionCheckpoints.clear();
    this.partitionBootstrappedCollections.clear();
    this.databaseEpoch = 0n;
    this.securityVersion = 0n;
    this.persistedIdentity = null;

    // Load dedicated identity binding key even if cache was evicted/reset
    try {
      const idRaw = await this.storage.get("meta", IDENTITY_META_KEY);
      if (idRaw) {
        const parsedId = decodeJsonBytes<OfflineIdentityBinding>(idRaw);
        if (parsedId && typeof parsedId === "object") {
          const norm = normalizeIdentity(parsedId);
          this.persistedIdentity = isIdentityBound(norm) ? norm : null;
        }
      }
    } catch {
      // Ignore corrupt dedicated identity record; fallback to cache_meta_v1 below
    }

    if (!report.intact) {
      await this.persistMeta(undefined, { skipOwnershipCheck: true });
      return { evicted: true, report };
    }

    try {
      const metaRaw = await this.storage.get("meta", META_STATE_KEY);
      if (metaRaw) {
        const meta = decodeJsonBytes<CacheMetaState>(metaRaw);
        if (
          !meta ||
          typeof meta !== "object" ||
          typeof meta.databaseEpoch !== "bigint" ||
          typeof meta.securityVersion !== "bigint" ||
          !meta.partitionRevisions ||
          typeof meta.partitionRevisions !== "object"
        ) {
          throw new Error("corrupt_cache_meta");
        }
        this.databaseEpoch = meta.databaseEpoch;
        this.securityVersion = meta.securityVersion;
        if (!this.persistedIdentity && meta.identity && typeof meta.identity === "object") {
          const norm = normalizeIdentity(meta.identity);
          this.persistedIdentity = isIdentityBound(norm) ? norm : null;
        }
        for (const [pid, rev] of Object.entries(meta.partitionRevisions)) {
          this.partitionRevisions.set(pid, typeof rev === "bigint" ? rev : BigInt(rev));
        }
        if (meta.partitionCheckpoints && typeof meta.partitionCheckpoints === "object") {
          for (const [pid, cp] of Object.entries(meta.partitionCheckpoints)) {
            if (!cp || typeof cp !== "object") {
              throw new Error("corrupt_cache_checkpoint");
            }
            const rev = typeof cp.revision === "bigint" ? cp.revision : BigInt(cp.revision);
            const ord = cp.ordinal === null || cp.ordinal === undefined ? null : Number(cp.ordinal);
            if (ord !== null && (!Number.isInteger(ord) || ord < 0 || ord > 0xffffffff)) {
              throw new Error("corrupt_cache_checkpoint_ordinal");
            }
            this.partitionCheckpoints.set(pid, {
              revision: rev,
              ordinal: ord === 0xffffffff ? null : ord,
            });
          }
        }
        if (
          meta.partitionBootstrappedCollections &&
          typeof meta.partitionBootstrappedCollections === "object"
        ) {
          for (const [pid, cols] of Object.entries(meta.partitionBootstrappedCollections)) {
            if (Array.isArray(cols)) {
              const validCols = cols.filter((c): c is string => typeof c === "string" && c.length > 0);
              if (validCols.length > 0) {
                this.partitionBootstrappedCollections.set(pid, new Set(validCols));
              }
            }
          }
        }
      }

      const activeIdentityKey = this.getIdentityKey();

      const recEntries = await this.storage.entries("records");
      for (const e of recEntries) {
        const rawRec = decodeJsonBytes<PersistedRecordEnvelope>(e.value);
        if (!rawRec || typeof rawRec !== "object" || typeof rawRec.path !== "string" || typeof rawRec.partitionId !== "string") {
          throw new Error("corrupt_cache_record");
        }
        const entryOwnerKey =
          typeof rawRec._ownerIdentityKey === "string" ? rawRec._ownerIdentityKey : undefined;
        if (!ownerKeyMatches(entryOwnerKey, activeIdentityKey)) {
          await this.storage.delete("records", e.key).catch(() => {});
          continue;
        }
        const rec: RecordEnvelope = {
          partitionId: rawRec.partitionId,
          path: rawRec.path,
          revision: rawRec.revision,
          generation: rawRec.generation,
          deleted: rawRec.deleted,
          payload: rawRec.payload,
        };
        this.records.set(rec.path, rec);
      }

      const covEntries = await this.storage.entries("queryCoverage");
      for (const e of covEntries) {
        const rawCov = decodeJsonBytes<PersistedQueryCoverageEntry>(e.value);
        if (!rawCov || typeof rawCov !== "object" || typeof rawCov.queryKey !== "string" || typeof rawCov.path !== "string") {
          throw new Error("corrupt_cache_coverage");
        }
        const entryOwnerKey =
          typeof rawCov._ownerIdentityKey === "string" ? rawCov._ownerIdentityKey : undefined;
        if (!ownerKeyMatches(entryOwnerKey, activeIdentityKey)) {
          await this.storage.delete("queryCoverage", e.key).catch(() => {});
          continue;
        }
        const { _ownerIdentityKey: _ignoredOwner, ...cov } = rawCov;
        this.coverage.set(cov.queryKey, cov);
      }
      if (this.coverage.size > NormalizedRecordCache.MAX_COVERAGE_ENTRIES) {
        const sorted = Array.from(this.coverage.values()).sort(
          (a, b) => (a.updatedAtMs ?? 0) - (b.updatedAtMs ?? 0),
        );
        const excess = sorted.length - NormalizedRecordCache.MAX_COVERAGE_ENTRIES;
        this.coverage.clear();
        for (let i = 0; i < sorted.length; i++) {
          if (i < excess) {
            await this.storage.delete("queryCoverage", sorted[i].queryKey).catch(() => {});
          } else {
            this.coverage.set(sorted[i].queryKey, sorted[i]);
          }
        }
      }

      return { evicted: false, report };
    } catch (err) {
      // Corrupt cache JSON/UTF-8 bytes in storage -> recoverable cache reset, preserve outbox!
      this.records.clear();
      this.coverage.clear();
      this.partitionRevisions.clear();
      this.partitionCheckpoints.clear();
      this.partitionBootstrappedCollections.clear();
      this.databaseEpoch = 0n;
      this.securityVersion = 0n;
      await this.storage.clearNamespace("records");
      await this.storage.clearNamespace("queryCoverage");
      await this.persistMeta(undefined, { skipOwnershipCheck: true });
      const reason = `corrupt_cache_data:${err instanceof Error ? err.message : String(err)}`;
      return {
        evicted: true,
        report: {
          intact: false,
          resetPerformed: true,
          reason,
        },
      };
    }
  }

  private async persistRecord(rec: RecordEnvelope, expectedGeneration?: number): Promise<void> {
    await this.assertStorageOwnership(expectedGeneration);
    const persisted: PersistedRecordEnvelope = {
      partitionId: rec.partitionId,
      path: rec.path,
      revision: rec.revision,
      generation: rec.generation,
      deleted: rec.deleted,
      payload: rec.payload,
      _ownerIdentityKey: this.getIdentityKey(),
    };
    await this.storage.set("records", rec.path, encodeJsonBytes(persisted));
    this.assertGeneration(expectedGeneration);
  }

  private async persistCoverage(cov: QueryCoverageEntry, expectedGeneration?: number): Promise<void> {
    await this.assertStorageOwnership(expectedGeneration);
    const persisted: PersistedQueryCoverageEntry = {
      ...cov,
      _ownerIdentityKey: this.getIdentityKey(),
    };
    await this.storage.set("queryCoverage", cov.queryKey, encodeJsonBytes(persisted));
    this.assertGeneration(expectedGeneration);
  }

  private async persistMeta(
    expectedGeneration?: number,
    opts?: { skipOwnershipCheck?: boolean },
  ): Promise<void> {
    if (opts?.skipOwnershipCheck) {
      this.assertGeneration(expectedGeneration);
    } else {
      await this.assertStorageOwnership(expectedGeneration);
    }
    await this.storage.set("meta", META_STATE_KEY, encodeJsonBytes(this.metaState(this.databaseEpoch)));
    this.assertGeneration(expectedGeneration);
  }

  private metaState(epoch: bigint): CacheMetaState {
    const partObj: Record<string, bigint> = {};
    for (const [pid, rev] of this.partitionRevisions.entries()) {
      defineOwnField(partObj, pid, rev);
    }
    const cpObj: Record<string, PartitionJournalCheckpoint> = {};
    for (const [pid, cp] of this.partitionCheckpoints.entries()) {
      defineOwnField(cpObj, pid, { revision: cp.revision, ordinal: cp.ordinal });
    }
    const bootObj: Record<string, string[]> = {};
    for (const [pid, cols] of this.partitionBootstrappedCollections.entries()) {
      if (cols.size > 0) {
        defineOwnField(bootObj, pid, Array.from(cols));
      }
    }
    return {
      databaseEpoch: epoch,
      securityVersion: this.securityVersion,
      partitionRevisions: partObj,
      partitionCheckpoints: cpObj,
      partitionBootstrappedCollections: bootObj,
      identity: this.persistedIdentity,
    };
  }

  // A successful write of REFRESH_KEY is the commit point. Replaying the
  // same replacements is idempotent, even after a crash during a deletion.
  // Keep the marker through the final durable metadata update.
  private async commitRefresh(plan: PendingRefresh, gen: number): Promise<void> {
    const bytes = encodeJsonBytes(plan);
    try {
      this.assertGeneration(gen);
      interrupted.add(this.storage);
      await this.storage.set("meta", REFRESH_KEY, bytes);
      await this.materializeRefresh(plan);
      interrupted.delete(this.storage);
      await this.assertStorageOwnership(gen);
    } catch (err) {
      // The commit point may have been reached. Do not serve this cache
      // until a fresh load has resolved any outstanding publication.
      if (gen === this.authGeneration) {
        this.recoveryRequired = true;
        this.invalidateInMemoryOnly();
        this.onOwnershipLost?.(this.persistedIdentity);
      }
      throw err;
    }
  }

  private async materializeRefresh(plan: PendingRefresh): Promise<void> {
    const owner = canonicalIdentityKey(await readPersistedIdentity(this.storage, true));
    const matches = (item: PersistedRecordEnvelope | PersistedQueryCoverageEntry) =>
      item.partitionId === plan.partition && item._ownerIdentityKey === owner;
    if (plan.format !== 1 || plan.owner !== owner ||
        canonicalIdentityKey(plan.state.identity ?? null) !== owner ||
        !Array.isArray(plan.records) || !Array.isArray(plan.coverage) ||
        !Array.isArray(plan.removeCoverage) ||
        !plan.records.every((r) => matches(r) && typeof r.path === "string") ||
        !plan.coverage.every((c) => matches(c) && typeof c.queryKey === "string") ||
        !plan.removeCoverage.every((key) => typeof key === "string")) {
      throw new ZdbError(ErrorCode.PERMISSION_DENIED, "Cannot publish a refresh for another offline identity");
    }
    const updates: CacheUpdate[] = [];
    for (const row of plan.records) {
      updates.push({ namespace: "records", key: row.path, value: encodeJsonBytes(row) });
    }
    for (const key of plan.removeCoverage) updates.push({ namespace: "queryCoverage", key, value: null });
    for (const entry of plan.coverage) {
      updates.push({ namespace: "queryCoverage", key: entry.queryKey, value: encodeJsonBytes(entry) });
    }
    if (this.storage.applyCacheUpdates) {
      await this.storage.applyCacheUpdates(updates);
    } else {
      for (const { namespace, key, value } of updates) {
        if (value === null) await this.storage.delete(namespace, key);
        else await this.storage.set(namespace, key, value);
      }
    }
    await this.storage.set("meta", META_STATE_KEY, encodeJsonBytes(plan.state));
    await this.storage.delete("meta", REFRESH_KEY);
  }

  getRecord(boundaryPath: string): RecordEnvelope | undefined {
    const rec = this.records.get(boundaryPath);
    return rec ? cloneRecordEnvelope(rec) : undefined;
  }

  getAllRecords(): RecordEnvelope[] {
    const out: RecordEnvelope[] = [];
    for (const rec of this.records.values()) {
      out.push(cloneRecordEnvelope(rec));
    }
    return out;
  }

  getRecordsMap(): Map<string, RecordEnvelope> {
    const out = new Map<string, RecordEnvelope>();
    for (const [k, v] of this.records.entries()) {
      out.set(k, cloneRecordEnvelope(v));
    }
    return out;
  }

  private bootstrapPartitionCheckpointFromCollectionQuery(
    pid: string,
    req: QueryRequest,
    snapshotRevision: bigint,
  ): void {
    if (!pid || !isFullUnfilteredCollectionQuery(req) || snapshotRevision <= 0n) {
      return;
    }

    const existingCp = this.partitionCheckpoints.get(pid);
    if (existingCp) {
      // If the partition already has an authoritative journal checkpoint (not bootstrapped), keep it.
      const covered = this.partitionBootstrappedCollections.get(pid);
      if (!covered) {
        return;
      }
      covered.add(req.path);
      // Never skip past an older collection snapshot when combining collection-bootstrapped cursors.
      if (snapshotRevision < existingCp.revision) {
        this.partitionCheckpoints.set(pid, { revision: snapshotRevision, ordinal: null });
      }
      return;
    }

    // No partition checkpoint exists yet. Inspect sibling collections in the same partition:
    // if ANY cached record or query coverage outside `req.path` exists at an older revision,
    // clamp the initial checkpoint to the minimum sibling revision so `sync_pull` never skips
    // updates for sibling collections (multi-collection partition checkpoint isolation).
    let minSiblingRev: bigint | null = null;
    for (const rec of this.records.values()) {
      if (rec.partitionId === pid && !isPathCoveredByCollection(rec.path, req.path)) {
        if (minSiblingRev === null || rec.revision < minSiblingRev) {
          minSiblingRev = rec.revision;
        }
      }
    }
    for (const cov of this.coverage.values()) {
      if (cov.partitionId === pid && !isPathCoveredByCollection(cov.path, req.path)) {
        if (minSiblingRev === null || cov.revision < minSiblingRev) {
          minSiblingRev = cov.revision;
        }
      }
    }

    const clampedRev =
      minSiblingRev !== null && minSiblingRev < snapshotRevision ? minSiblingRev : snapshotRevision;
    this.partitionCheckpoints.set(pid, { revision: clampedRev, ordinal: null });
    if (!(req.path === "/" && !req.shallow && req.depth === undefined)) {
      this.partitionBootstrappedCollections.set(pid, new Set([req.path]));
    }
  }

  private clampBootstrappedCheckpointForPath(
    pid: string,
    recordPath: string,
    knownValidRevision: bigint,
  ): boolean {
    if (!pid) return false;
    const covered = this.partitionBootstrappedCollections.get(pid);
    if (!covered) return false;
    for (const col of covered) {
      if (isPathCoveredByCollection(recordPath, col)) {
        return false;
      }
    }
    const cp = this.partitionCheckpoints.get(pid);
    if (cp && knownValidRevision < cp.revision) {
      this.partitionCheckpoints.set(pid, { revision: knownValidRevision, ordinal: null });
      return true;
    }
    return false;
  }

  async putRecord(rec: RecordEnvelope, expectedGeneration?: number): Promise<void> {
    const gen = expectedGeneration ?? this.authGeneration;
    return withCacheWriter(this.storage, () => this.putRecordLocked(rec, gen));
  }

  async confirmGeneration(path: string, revision: bigint, generation: bigint, authGeneration: number): Promise<void> {
    await withCacheWriter(this.storage, async () => {
      await this.assertStorageOwnership(authGeneration);
      const current = this.records.get(path);
      if (!current || current.revision !== revision || generation <= 0n || current.generation === generation) return;
      const confirmed = { ...current, generation };
      await this.persistRecord(confirmed, authGeneration);
      this.records.set(path, confirmed);
    });
  }

  private async putRecordLocked(rec: RecordEnvelope, expectedGeneration?: number): Promise<void> {
    const gen = expectedGeneration ?? this.authGeneration;
    await this.assertStorageOwnership(gen);
    const cloned = stripQueryMetadata(rec);
    const current = this.records.get(cloned.path);
    if (current && current.revision > cloned.revision) return;
    await this.persistRecord(cloned, gen);
    this.records.set(cloned.path, cloned);
    let metaDirty = this.clampBootstrappedCheckpointForPath(
      cloned.partitionId,
      cloned.path,
      cloned.revision,
    );
    const prevRev = this.partitionRevisions.get(cloned.partitionId) ?? 0n;
    if (cloned.revision > prevRev) {
      this.partitionRevisions.set(cloned.partitionId, cloned.revision);
      metaDirty = true;
    }
    if (metaDirty) {
      await this.persistMeta(gen);
    }
  }

  async putRecords(recs: RecordEnvelope[], expectedGeneration?: number): Promise<void> {
    const gen = expectedGeneration ?? this.authGeneration;
    return withCacheWriter(this.storage, () => this.putRecordsLocked(recs, gen));
  }

  private async putRecordsLocked(recs: RecordEnvelope[], expectedGeneration?: number): Promise<void> {
    const gen = expectedGeneration ?? this.authGeneration;
    await this.assertStorageOwnership(gen);
    let metaDirty = false;
    for (const rec of recs) {
      await this.assertStorageOwnership(gen);
      const cloned = stripQueryMetadata(rec);
      const existing = this.records.get(cloned.path);
      if (existing && existing.revision > cloned.revision) {
        continue;
      }
      await this.persistRecord(cloned, gen);
      this.records.set(cloned.path, cloned);
      if (this.clampBootstrappedCheckpointForPath(cloned.partitionId, cloned.path, cloned.revision)) {
        metaDirty = true;
      }
      const prevRev = this.partitionRevisions.get(cloned.partitionId) ?? 0n;
      if (cloned.revision > prevRev) {
        this.partitionRevisions.set(cloned.partitionId, cloned.revision);
        metaDirty = true;
      }
    }
    if (metaDirty) {
      await this.persistMeta(gen);
    }
  }

  async applyQueryResponse(
    req: QueryRequest,
    resp: QueryResponse,
    expectedGeneration?: number,
  ): Promise<boolean> {
    const gen = expectedGeneration ?? this.authGeneration;
    return withCacheWriter(this.storage, () => this.applyQueryResponseLocked(req, resp, gen));
  }

  private async applyQueryResponseLocked(
    req: QueryRequest,
    resp: QueryResponse,
    expectedGeneration?: number,
  ): Promise<boolean> {
    const gen = expectedGeneration ?? this.authGeneration;
    await this.assertStorageOwnership(gen);
    let epochReset = false;
    if (this.databaseEpoch !== 0n && resp.databaseEpoch !== this.databaseEpoch) {
      await this.resetForEpochChangeLocked(resp.databaseEpoch, gen);
      epochReset = true;
    } else if (this.databaseEpoch === 0n && resp.databaseEpoch !== 0n) {
      this.databaseEpoch = resp.databaseEpoch;
    }
    await this.assertStorageOwnership(gen);

    const isCollectionGroup = req.collectionGroup !== undefined;
    const resolved = !isCollectionGroup && req.exactGet ? this.boundaries.resolve(req.path) : null;
    const resolvedPid = isCollectionGroup
      ? null
      : resolved
        ? resolved.partitionId
        : this.boundaries.resolveCollectionPartition(req.path);
    // A remote boundary can be more specific than the local automatic
    // mapping. A mixed result cannot bootstrap any single journal.
    const first = resp.items[0]?.partitionId;
    const pid = isCollectionGroup ? "" : first
      ? (resp.items.every((row) => row.partitionId === first) ? first : "")
      : (this.coverage.get(canonicalQueryKey(req))?.partitionId ?? resolvedPid ?? "");
    if (!isCollectionGroup && pid) {
      const prevRev = this.partitionRevisions.get(pid) ?? 0n;
      if (resp.snapshotRevision > prevRev) {
        this.partitionRevisions.set(pid, resp.snapshotRevision);
      }
    }

    const isProjected = Boolean(req.projection && req.projection.length > 0);

    // Store normalized primary items (strip query-specific metadata so unrelated queries never inherit stale scores/distances).
    // Never overwrite normalized cached records with partial projected payloads.
    if (!isProjected) {
      for (const item of resp.items) {
        await this.assertStorageOwnership(gen);
        const cloned = stripQueryMetadata(item);
        const existing = this.records.get(cloned.path);
        if (existing && existing.revision > cloned.revision) {
          continue;
        }
        await this.persistRecord(cloned, gen);
        this.records.set(cloned.path, cloned);
        const itemRev = this.partitionRevisions.get(cloned.partitionId) ?? 0n;
        if (cloned.revision > itemRev) {
          this.partitionRevisions.set(cloned.partitionId, cloned.revision);
        }
        this.clampBootstrappedCheckpointForPath(
          cloned.partitionId,
          cloned.path,
          !isCollectionGroup && resp.snapshotRevision > 0n ? resp.snapshotRevision : cloned.revision,
        );
      }
    }

    // Store normalized includedRefs records
    for (const ref of resp.includedRefs) {
      if (ref.record) {
        await this.assertStorageOwnership(gen);
        const cloned = stripQueryMetadata(ref.record);
        const existing = this.records.get(cloned.path);
        if (existing && existing.revision > cloned.revision) {
          continue;
        }
        await this.persistRecord(cloned, gen);
        this.records.set(cloned.path, cloned);
        this.clampBootstrappedCheckpointForPath(
          cloned.partitionId,
          cloned.path,
          cloned.revision,
        );
      }
    }

    // If exactGet returned no items and target is a boundary path, record tombstone/absence at snapshotRevision
    if (req.exactGet && resp.items.length === 0 && resolved && resolved.subpath === "") {
      await this.assertStorageOwnership(gen);
      const existing = this.records.get(resolved.boundaryPath);
      if (!existing || resp.snapshotRevision >= existing.revision) {
        const tomb: RecordEnvelope = {
          partitionId: resolved.partitionId,
          path: resolved.boundaryPath,
          revision: resp.snapshotRevision,
          generation: existing?.generation ?? 0n,
          deleted: true,
          payload: {},
        };
        await this.persistRecord(tomb, gen);
        this.records.set(tomb.path, tomb);
      }
      this.clampBootstrappedCheckpointForPath(
        resolved.partitionId,
        resolved.boundaryPath,
        resp.snapshotRevision,
      );
    }

    // Only bootstrap a partition's journal sync checkpoint from a complete, unfiltered collection
    // snapshot AFTER storing items/includedRefs, clamping against any older sibling-collection
    // records or coverage in the same partition.
    if (pid && resp.nextPageCursor === null && resp.snapshotRevision > 0n) {
      this.bootstrapPartitionCheckpointFromCollectionQuery(pid, req, resp.snapshotRevision);
    }

    if (!req.pageCursor && !req.countOnly && !isProjected) {
      await this.assertStorageOwnership(gen);
      const qKey = canonicalQueryKey(req);
      const cov: QueryCoverageEntry = {
        queryKey: qKey,
        request: refreshScope(req),
        path: req.path,
        partitionId: pid,
        revision: resp.snapshotRevision,
        databaseEpoch: resp.databaseEpoch,
        securityVersion: this.securityVersion,
        complete: resp.nextPageCursor === null,
        exactGet: Boolean(req.exactGet),
        shallow: Boolean(req.shallow),
        depth: req.depth,
        recordPaths: resp.items.map((it) => it.path),
        updatedAtMs: Date.now(),
      };
      await this.setCoverageCapped(qKey, cov, gen);
    }

    await this.persistMeta(gen);
    return epochReset;
  }

  async applyChangeEvent(
    ev: ChangeEvent,
    newSecurityVersion?: bigint,
    expectedGeneration?: number,
    opts?: { skipPersistMeta?: boolean },
  ): Promise<void> {
    const gen = expectedGeneration ?? this.authGeneration;
    return withCacheWriter(this.storage, () => this.applyChangeEventLocked(ev, newSecurityVersion, gen, opts));
  }

  private async applyChangeEventLocked(
    ev: ChangeEvent,
    newSecurityVersion?: bigint,
    expectedGeneration?: number,
    opts?: { skipPersistMeta?: boolean },
  ): Promise<void> {
    const gen = expectedGeneration ?? this.authGeneration;
    await this.assertStorageOwnership(gen);
    if (newSecurityVersion !== undefined) {
      this.securityVersion = newSecurityVersion;
    }

    // VIEW_INVALIDATE signals a single subscription to re-query; never mutate shared records or epoch.
    if (ev.op === ChangeOp.VIEW_INVALIDATE) {
      return;
    }

    // VIEW_EXIT removes a record from ONE filtered watch view only; NEVER tombstone/delete it in shared cache!
    if (ev.op === ChangeOp.VIEW_EXIT) {
      if (ev.afterOrDelta === ABSENT) {
        return;
      }
      const existing = this.records.get(ev.recordPath);
      if (existing && ev.revision < existing.revision) {
        return;
      }
      const updated: RecordEnvelope = {
        partitionId: ev.partitionId,
        path: ev.recordPath,
        revision: ev.revision,
        generation: ev.generation ?? existing?.generation ?? 0n,
        deleted: false,
        payload: cloneValue(ev.afterOrDelta),
      };
      await this.persistRecord(updated, gen);
      this.records.set(updated.path, updated);
      if (!opts?.skipPersistMeta) {
        await this.persistMeta(gen);
      }
      return;
    }

    const prevRev = this.partitionRevisions.get(ev.partitionId) ?? 0n;
    if (ev.revision > prevRev) {
      this.partitionRevisions.set(ev.partitionId, ev.revision);
    }

    const existing = this.records.get(ev.recordPath);
    if (existing && ev.revision < existing.revision) {
      return;
    }
    if (ev.op === ChangeOp.DELETE) {
      const tomb: RecordEnvelope = {
        partitionId: ev.partitionId,
        path: ev.recordPath,
        revision: ev.revision,
        generation: ev.generation ?? existing?.generation ?? 0n,
        deleted: true,
        payload: {},
      };
      await this.persistRecord(tomb, gen);
      this.records.set(tomb.path, tomb);
    } else {
      // A legacy page can begin midway through the life of a record.
      const prior = existing?.generation ?? 0n;
      const nextGen = ev.generation ?? (
        ev.op === ChangeOp.INSERT && existing?.deleted
          ? prior > 0n && prior < 0xffff_ffff_ffff_ffffn ? prior + 1n : 0n
          : prior
      );
      const updated: RecordEnvelope = {
        partitionId: ev.partitionId,
        path: ev.recordPath,
        revision: ev.revision,
        generation: nextGen,
        deleted: false,
        payload: cloneValue(ev.afterOrDelta === ABSENT ? {} : ev.afterOrDelta),
      };
      await this.persistRecord(updated, gen);
      this.records.set(updated.path, updated);
    }

    // Do NOT blindly advance unrelated query coverage revisions on individual watch/change deltas;
    // coverage revisions only advance on authoritative query snapshots so stale baselines never appear fresh.

    if (!opts?.skipPersistMeta) {
      await this.persistMeta(gen);
    }
  }

  /**
   * Applies all change events from a `SyncPullResp` page and persists the durable
   * `(revision, ordinal)` journal checkpoint atomically after all event records are stored.
   * Mid-revision truncated pages (`hasMore && lastOrdinal !== 0xffffffff`) persist
   * `(currentRevision, lastOrdinal)` so crash/disconnect recovery resumes without skipping events.
   */
  async applySyncPullPage(
    partitionId: string,
    resp: SyncPullResp,
    expectedGeneration?: number,
  ): Promise<{ epochReset: boolean; nextCheckpoint: PartitionJournalCheckpoint }> {
    const gen = expectedGeneration ?? this.authGeneration;
    return withCacheWriter(this.storage, () => this.applySyncPullPageLocked(partitionId, resp, gen));
  }

  private async applySyncPullPageLocked(
    partitionId: string,
    resp: SyncPullResp,
    expectedGeneration?: number,
  ): Promise<{ epochReset: boolean; nextCheckpoint: PartitionJournalCheckpoint }> {
    const gen = expectedGeneration ?? this.authGeneration;
    await this.assertStorageOwnership(gen);

    if (this.databaseEpoch !== 0n && resp.databaseEpoch !== this.databaseEpoch) {
      return {
        epochReset: true,
        nextCheckpoint: this.getPartitionCheckpoint(partitionId),
      };
    }
    if (this.databaseEpoch === 0n && resp.databaseEpoch !== 0n) {
      this.databaseEpoch = resp.databaseEpoch;
    }
    this.securityVersion = resp.securityVersion;

    // 1. Persist all event records before advancing the durable journal checkpoint
    for (const ev of resp.events) {
      this.assertGeneration(gen);
      await this.applyChangeEventLocked(ev, resp.securityVersion, gen, { skipPersistMeta: true });
    }
    this.assertGeneration(gen);

    // 2. Compute next durable (revision, ordinal) checkpoint:
    //    only advance to (currentRevision, null) when lastOrdinal === 0xffffffff (whole revision complete).
    const isWholeRevisionComplete =
      resp.lastOrdinal === undefined || resp.lastOrdinal === 0xffffffff;
    const candidate: PartitionJournalCheckpoint = {
      revision: resp.currentRevision,
      ordinal: isWholeRevisionComplete ? null : resp.lastOrdinal,
    };

    const prevCp = this.partitionCheckpoints.get(partitionId);
    if (isCheckpointAhead(candidate, prevCp)) {
      this.partitionCheckpoints.set(partitionId, candidate);
    }
    // Authoritative partition-wide journal pull now covers all collections in this partition.
    this.partitionBootstrappedCollections.delete(partitionId);

    const prevRev = this.partitionRevisions.get(partitionId) ?? 0n;
    if (resp.currentRevision > prevRev) {
      this.partitionRevisions.set(partitionId, resp.currentRevision);
    }

    await this.persistMeta(gen);
    return {
      epochReset: false,
      nextCheckpoint: this.getPartitionCheckpoint(partitionId),
    };
  }

  async updatePartitionCursor(
    partitionId: string,
    revision: bigint,
    databaseEpoch: bigint,
    securityVersion: bigint,
    expectedGeneration?: number,
    ordinal: number | null = null,
  ): Promise<boolean> {
    const gen = expectedGeneration ?? this.authGeneration;
    return withCacheWriter(this.storage, () => this.updatePartitionCursorLocked(partitionId, revision, databaseEpoch, securityVersion, gen, ordinal));
  }

  private async updatePartitionCursorLocked(
    partitionId: string,
    revision: bigint,
    databaseEpoch: bigint,
    securityVersion: bigint,
    expectedGeneration?: number,
    ordinal: number | null = null,
  ): Promise<boolean> {
    const gen = expectedGeneration ?? this.authGeneration;
    await this.assertStorageOwnership(gen);
    let reset = false;
    if (this.databaseEpoch !== 0n && databaseEpoch !== this.databaseEpoch) {
      await this.resetForEpochChangeLocked(databaseEpoch, gen);
      reset = true;
    } else {
      this.databaseEpoch = databaseEpoch;
    }
    this.assertGeneration(gen);
    this.securityVersion = securityVersion;
    const prev = this.partitionRevisions.get(partitionId) ?? 0n;
    if (revision > prev) {
      this.partitionRevisions.set(partitionId, revision);
    }
    const normalizedOrdinal = ordinal === 0xffffffff ? null : ordinal;
    const candidate: PartitionJournalCheckpoint = { revision, ordinal: normalizedOrdinal };
    if (isCheckpointAhead(candidate, this.partitionCheckpoints.get(partitionId))) {
      this.partitionCheckpoints.set(partitionId, candidate);
    }
    this.partitionBootstrappedCollections.delete(partitionId);
    await this.persistMeta(gen);
    return reset;
  }

  checkQueryCoverage(req: QueryRequest): { covered: boolean; complete: boolean; revision: bigint } {
    const qKey = canonicalQueryKey(req);
    const cov = this.coverage.get(qKey);
    if (cov) {
      // Refresh LRU recency on read
      this.coverage.delete(qKey);
      this.coverage.set(qKey, cov);
      return {
        covered: true,
        complete: cov.complete,
        revision: cov.revision,
      };
    }

    // For exactGet, check if the boundary record itself is cached (even if loaded from another query)
    if (req.exactGet) {
      const resolved = this.boundaries.resolve(req.path);
      if (resolved) {
        const rec = this.records.get(resolved.boundaryPath);
        if (rec) {
          return {
            covered: true,
            complete: true,
            revision: rec.revision,
          };
        }
      }
    }

    const isCollectionGroup = req.collectionGroup !== undefined;
    const partId = isCollectionGroup
      ? null
      : req.exactGet
        ? this.boundaries.resolve(req.path)?.partitionId
        : this.boundaries.resolveCollectionPartition(req.path);
    const partRev = partId ? this.getPartitionRevision(partId) : 0n;
    return {
      covered: false,
      complete: false,
      revision: partRev,
    };
  }

  async markQueryCoverageComplete(
    req: QueryRequest,
    revision: bigint,
    databaseEpoch: bigint,
    recordPaths: string[],
    partitionIdHint?: string,
    expectedGeneration?: number,
  ): Promise<void> {
    const gen = expectedGeneration ?? this.authGeneration;
    return withCacheWriter(this.storage, () => this.markQueryCoverageCompleteLocked(req, revision, databaseEpoch, recordPaths, partitionIdHint, gen));
  }

  private async markQueryCoverageCompleteLocked(
    req: QueryRequest,
    revision: bigint,
    databaseEpoch: bigint,
    recordPaths: string[],
    partitionIdHint?: string,
    expectedGeneration?: number,
  ): Promise<void> {
    const gen = expectedGeneration ?? this.authGeneration;
    await this.assertStorageOwnership(gen);
    if (req.projection && req.projection.length > 0) {
      return;
    }
    if (this.databaseEpoch === 0n && databaseEpoch !== 0n) {
      this.databaseEpoch = databaseEpoch;
    }
    const isCollectionGroup = req.collectionGroup !== undefined;
    const resolvedPid = isCollectionGroup
      ? null
      : req.exactGet
        ? this.boundaries.resolve(req.path)?.partitionId
        : this.boundaries.resolveCollectionPartition(req.path);
    const pid = isCollectionGroup ? "" : (resolvedPid ?? partitionIdHint ?? "");
    if (!isCollectionGroup && pid) {
      const prevRev = this.partitionRevisions.get(pid) ?? 0n;
      if (revision > prevRev) {
        this.partitionRevisions.set(pid, revision);
      }
      this.bootstrapPartitionCheckpointFromCollectionQuery(pid, req, revision);
    }
    const qKey = canonicalQueryKey({ ...req, pageCursor: undefined });
    const cov: QueryCoverageEntry = {
      queryKey: qKey,
      request: refreshScope(req),
      path: req.path,
      partitionId: pid,
      revision,
      databaseEpoch: databaseEpoch || this.databaseEpoch,
      securityVersion: this.securityVersion,
      complete: true,
      exactGet: Boolean(req.exactGet),
      shallow: Boolean(req.shallow),
      depth: req.depth,
      recordPaths,
      updatedAtMs: Date.now(),
    };
    await this.setCoverageCapped(qKey, cov, gen);
    await this.persistMeta(gen);
  }

  private static readonly MAX_COVERAGE_ENTRIES = 256;

  private async setCoverageCapped(
    qKey: string,
    cov: QueryCoverageEntry,
    gen: number,
  ): Promise<void> {
    await this.persistCoverage(cov, gen);
    if (this.coverage.has(qKey)) {
      this.coverage.delete(qKey);
    }
    this.coverage.set(qKey, cov);
    while (this.coverage.size > NormalizedRecordCache.MAX_COVERAGE_ENTRIES) {
      const oldestKey = this.coverage.keys().next().value;
      if (oldestKey === undefined) break;
      this.coverage.delete(oldestKey);
      await this.storage.delete("queryCoverage", oldestKey);
    }
  }

  coveredPartition(req: QueryRequest): string | undefined {
    return this.coverage.get(canonicalQueryKey(req))?.partitionId || undefined;
  }

  listCoveredQueries(): QueryCoverageEntry[] {
    return Array.from(this.coverage.values());
  }

  /**
   * Collect reads without changing the visible cache. Preserve the journal
   * position because the response can hide the partition's real revision.
   */
  preparePartitionRefresh(id: string, gen: number) {
    this.assertGeneration(gen);
    const epoch = this.databaseEpoch;
    const version = this.securityVersion;
    const checkpoint = this.partitionCheckpoints.get(id);
    const existing = new Map<string, RecordEnvelope>();
    for (const row of this.records.values()) {
      if (row.partitionId === id) existing.set(row.path, row);
    }
    const coverage = this.listCoveredQueries().filter((entry) => entry.partitionId === id);
    const current = () => {
      this.assertGeneration(gen);
      if (this.databaseEpoch !== epoch || this.securityVersion !== version ||
          this.partitionCheckpoints.get(id) !== checkpoint) return false;
      let count = 0;
      for (const row of this.records.values()) {
        if (row.partitionId !== id) continue;
        if (existing.get(row.path) !== row) return false;
        count++;
      }
      let covered = 0;
      for (const entry of this.coverage.values()) if (entry.partitionId === id) covered++;
      return count === existing.size && covered === coverage.length &&
        coverage.every((c) => this.coverage.get(c.queryKey) === c);
    };
    const publish = async (
      replacements: ReadonlyMap<string, RecordEnvelope>,
      scopes: readonly RefreshedScope[],
      snapshotEpoch: bigint,
      rebuilding = false,
    ): Promise<boolean> => withCacheWriter(this.storage, async () => {
      await this.assertStorageOwnership(gen);
      if ((!scopes.length && !replacements.size) || !current() || (epoch !== 0n && epoch !== snapshotEpoch)) return false;
      const rows = new Map<string, RecordEnvelope>();
      for (const [path, row] of replacements) {
        if (row.partitionId !== id || path !== row.path ||
            (this.records.has(path) && !existing.has(path))) return false;
        rows.set(path, stripQueryMetadata(row));
      }
      for (const [path, old] of existing) {
        if (!rows.has(path) && !old.deleted) {
          // An authorized empty get can be masked to revision zero. Never
          // leave a previously visible row in the cache on that basis.
          rows.set(path, { ...old, payload: {}, deleted: true });
        }
      }
      const updated = new Map<string, QueryCoverageEntry>();
      // A refresh reads several independently versioned scopes. Only their
      // common prefix is complete. A masked response has no usable revision.
      let floor = scopes[0]?.revision ?? 0n;
      const previous = this.getPartitionRevision(id);
      const bootstrap = new Set<string>();
      const slots = NormalizedRecordCache.MAX_COVERAGE_ENTRIES - this.coverage.size + coverage.length;
      for (const { request, revision, paths } of scopes) {
        if (revision < floor) floor = revision;
        if (isFullUnfilteredCollectionQuery(request)) bootstrap.add(request.path);
        const key = canonicalQueryKey(request);
        const old = this.coverage.get(key);
        if (old && old.partitionId !== id) return false;
        if ((!old && !rebuilding) || updated.size >= slots) continue;
        updated.set(key, {
          queryKey: key, request: refreshScope(request), path: request.path, partitionId: id,
          revision, databaseEpoch: snapshotEpoch, securityVersion: version, complete: true,
          exactGet: Boolean(request.exactGet), shallow: Boolean(request.shallow), depth: request.depth,
          recordPaths: paths, updatedAtMs: Date.now(),
        });
      }

      const owner = this.getIdentityKey();
      const plan: PendingRefresh = {
        format: 1, partition: id, owner,
        records: Array.from(rows.values(), (row) => ({ ...row, _ownerIdentityKey: owner })),
        coverage: Array.from(updated.values(), (entry) => ({ ...entry, _ownerIdentityKey: owner })),
        removeCoverage: coverage.filter((entry) => !updated.has(entry.queryKey)).map((entry) => entry.queryKey),
        state: this.metaState(epoch === 0n ? snapshotEpoch : epoch),
      };
      // Rebuilding from point reads, filtered or shallow queries alone
      // cannot bootstrap a journal. Keep the observed high water separate.
      const advance = floor > (checkpoint?.revision ?? 0n) && (!rebuilding || bootstrap.size > 0);
      const scoped = rebuilding && !bootstrap.has("/");
      if (advance) {
        defineOwnField(plan.state.partitionCheckpoints ??= {}, id, { revision: floor, ordinal: null });
        if (scoped) {
          defineOwnField(plan.state.partitionBootstrappedCollections ??= {}, id, Array.from(bootstrap));
        } else if (plan.state.partitionBootstrappedCollections) {
          delete plan.state.partitionBootstrappedCollections[id];
        }
      }
      const highWater = floor > previous ? floor : previous;
      defineOwnField(plan.state.partitionRevisions, id, highWater);
      await this.commitRefresh(plan, gen);
      this.partitionRevisions.set(id, highWater);
      if (advance) {
        this.partitionCheckpoints.set(id, { revision: floor, ordinal: null });
        if (scoped) this.partitionBootstrappedCollections.set(id, bootstrap);
        else this.partitionBootstrappedCollections.delete(id);
      }
      for (const row of rows.values()) this.records.set(row.path, row);
      for (const old of coverage) this.coverage.delete(old.queryKey);
      for (const [key, value] of updated) this.coverage.set(key, value);
      this.databaseEpoch = plan.state.databaseEpoch;
      return true;
    });
    return {
      // Retain tombstones for conflict checks, never use them as read
      // obligations. A masked miss would hold the floor at zero forever.
      paths: Array.from(existing.values()).filter((row) => !row.deleted).map((row) => row.path),
      coverage,
      publish,
    };
  }

  // Keep the tombstone durable. A separate delete could run after a
  // newer writer and erase a record that is already visible in memory.
  async invalidateDeniedPath(path: string, gen: number): Promise<void> {
    return withCacheWriter(this.storage, async () => {
      await this.assertStorageOwnership(gen);
      const existing = this.records.get(path);
      if (!existing || existing.deleted) return;
      const partition = existing.partitionId;
      const owner = this.getIdentityKey();
      const tombstone = { ...existing, deleted: true, payload: {}, _ownerIdentityKey: owner };
      const removeCoverage = this.listCoveredQueries()
        .filter((entry) => entry.partitionId === partition && entry.exactGet && entry.path === path)
        .map((entry) => entry.queryKey);
      await this.commitRefresh({
        format: 1, owner, partition, records: [tombstone], coverage: [], removeCoverage,
        state: this.metaState(this.databaseEpoch),
      }, gen);
      this.records.set(path, stripQueryMetadata(tombstone));
      for (const key of removeCoverage) this.coverage.delete(key);
    });
  }

  // Denial covers the current partition, including records added while
  // the network fetch was pending. Ignore a stale fetch's old path list.
  async invalidateDeniedPartition(partition: string, gen: number): Promise<void> {
    return withCacheWriter(this.storage, async () => {
      await this.assertStorageOwnership(gen);
      const owner = this.getIdentityKey();
      const records: PersistedRecordEnvelope[] = [];
      for (const row of this.records.values()) {
        if (row.partitionId === partition && !row.deleted) {
          records.push({ ...row, deleted: true, payload: {}, _ownerIdentityKey: owner });
        }
      }
      const removeCoverage = this.listCoveredQueries()
        .filter((entry) => entry.partitionId === partition).map((entry) => entry.queryKey);
      await this.commitRefresh({
        format: 1, owner, partition, records, coverage: [], removeCoverage, state: this.metaState(this.databaseEpoch),
      }, gen);
      for (const row of records) this.records.set(row.path, stripQueryMetadata(row));
      for (const key of removeCoverage) this.coverage.delete(key);
    });
  }

  async resetForEpochChange(newEpoch: bigint, expectedGeneration?: number): Promise<void> {
    const gen = expectedGeneration ?? this.authGeneration;
    return withCacheWriter(this.storage, () => this.resetForEpochChangeLocked(newEpoch, gen));
  }

  private async resetForEpochChangeLocked(newEpoch: bigint, expectedGeneration?: number): Promise<void> {
    const gen = expectedGeneration ?? this.authGeneration;
    await this.assertStorageOwnership(gen);
    this.records.clear();
    this.coverage.clear();
    this.partitionRevisions.clear();
    this.partitionCheckpoints.clear();
    this.partitionBootstrappedCollections.clear();
    this.databaseEpoch = newEpoch;
    await this.storage.clearNamespace("records");
    await this.assertStorageOwnership(gen);
    await this.storage.clearNamespace("queryCoverage");
    await this.assertStorageOwnership(gen);
    await this.persistMeta(gen);
  }

  async resetForIdentityChange(
    newIdentity: OfflineIdentityBinding | null,
    expectedGeneration?: number,
  ): Promise<void> {
    const gen = expectedGeneration ?? this.advanceAuthGeneration();
    return withCacheWriter(this.storage, () => this.resetForIdentityChangeLocked(newIdentity, gen));
  }

  private async resetForIdentityChangeLocked(
    newIdentity: OfflineIdentityBinding | null,
    expectedGeneration?: number,
  ): Promise<void> {
    if (expectedGeneration !== undefined) {
      this.assertGeneration(expectedGeneration);
    }
    const gen = expectedGeneration ?? this.advanceAuthGeneration();
    const normalized = newIdentity && isIdentityBound(newIdentity) ? normalizeIdentity(newIdentity) : null;
    this.records.clear();
    this.coverage.clear();
    this.partitionRevisions.clear();
    this.partitionCheckpoints.clear();
    this.partitionBootstrappedCollections.clear();
    this.databaseEpoch = 0n;
    this.securityVersion = 0n;
    this.persistedIdentity = normalized;
    await this.writeIdentityFenceLocked(normalized, gen);
    await this.storage.clearNamespace("records");
    this.assertGeneration(gen);
    await this.storage.clearNamespace("queryCoverage");
    this.assertGeneration(gen);
    await this.persistMeta(gen, { skipOwnershipCheck: true });
  }

  async evictAndReset(expectedGeneration?: number): Promise<void> {
    await this.resetForEpochChange(0n, expectedGeneration);
  }
}
