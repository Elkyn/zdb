import { ZdbBuilder, type AuthChangePhase, type WatchEvent, type ZdbTransport } from "../../typescript/src/builder.ts";
import {
  ABSENT,
  ChangeOp,
  ErrorCode,
  FilterOp,
  GeoQueryKind,
  MutationOp,
  SortDirection,
  SubscriptionKind,
  ZdbError,
  isZdbFloat64,
  isZdbInt64,
  isZdbRef,
  isZdbTimestamp,
  type AggExprDef,
  type AggregateGroup,
  type CollectionGroupSpec,
  type ConnectionState,
  type FilterOpInput,
  type FulltextQuery,
  type GeoQuery,
  type HybridRrfSpec,
  type MutationReceipt,
  type QueryFilter,
  type RecordEnvelope,
  type SortDirectionInput,
  type SubscribeQuerySpec,
  type VectorQuery,
  type ZdbValue,
} from "../../typescript/src/types.ts";
import {
  compareValues,
  hasSubscribeQuerySpec,
  normalizeFilterOp,
  normalizeSortDirection,
} from "../../typescript/src/wire.ts";

export type ReactiveFilterOp = FilterOpInput | "prefix";

export interface ReactiveAggregateOptions {
  aggs: Record<string, AggExprDef>;
  groupBy?: string[];
  groupOrderBy?: Array<{ field: string; direction?: SortDirectionInput }>;
  groupLimit?: number;
}

export interface ReactiveQueryOptions {
  where?: Array<{ field: string; op: ReactiveFilterOp; value: ZdbValue }>;
  orderBy?: Array<{ field: string; direction?: SortDirectionInput }>;
  limit?: number;
  fulltext?: FulltextQuery;
  vector?: VectorQuery;
  hybrid?: HybridRrfSpec;
  aggregate?: ReactiveAggregateOptions;
  geo?: GeoQuery;
  collectionGroup?: CollectionGroupSpec;
  realtime?: boolean;
}

export interface ReactiveDocOptions {
  realtime?: boolean;
}

export interface ReactiveQueryState<T = ZdbValue> {
  items: Array<{
    path: string;
    revision: bigint;
    generation: bigint;
    data: T;
    pending?: boolean;
    distance?: number;
    score?: number;
    bm25Score?: number;
    geoDistanceM?: number;
  }>;
  loading: boolean;
  error: Error | null;
  subError: Error | null;
  connectionState: ConnectionState;
  pendingCount: number;
  distances?: number[];
  scores?: number[];
  bm25Scores?: number[];
  groups?: AggregateGroup[];
  geoDistancesM?: number[];
}

export interface ReactiveDocState<T = ZdbValue> {
  data: T | null;
  revision: bigint;
  generation: bigint;
  loading: boolean;
  error: Error | null;
  subError: Error | null;
  connectionState: ConnectionState;
  pending: boolean;
}

interface PendingOptimistic {
  op: "set" | "patch" | "delete";
  path: string;
  payload?: Record<string, unknown>;
}

interface RecordQueryMeta {
  distance?: number;
  score?: number;
  bm25Score?: number;
  geoDistanceM?: number;
}

interface QuerySubEntry {
  key: string;
  collection: string;
  opts: ReactiveQueryOptions;
  serverRecords: Map<string, RecordEnvelope>;
  recordMetaByPath: Map<string, RecordQueryMeta>;
  lastKnownGeneration: Map<string, bigint>;
  hasDistances: boolean;
  hasScores: boolean;
  hasBm25Scores: boolean;
  hasGeoDistancesM: boolean;
  groups?: AggregateGroup[];
  loading: boolean;
  error: Error | null;
  subError: Error | null;
  listeners: Set<() => void>;
  cachedSnapshot: ReactiveQueryState<unknown>;
  unsubscribeWs?: () => Promise<void>;
  active: boolean;
}

interface DocSubEntry {
  key: string;
  path: string;
  opts: ReactiveDocOptions;
  serverRecord: RecordEnvelope | null;
  lastKnownGeneration: bigint;
  loading: boolean;
  error: Error | null;
  subError: Error | null;
  listeners: Set<() => void>;
  cachedSnapshot: ReactiveDocState<unknown>;
  unsubscribeWs?: () => Promise<void>;
  active: boolean;
}

/**
 * Framework-agnostic reactive store powering `@zdb/react` (`useSyncExternalStore`).
 * Combines live ZDB WebSocket subscriptions with 0ms optimistic local mutations and automatic rollback.
 */
export class ZdbReactiveStore {
  readonly transport: ZdbTransport;
  private readonly queries = new Map<string, QuerySubEntry>();
  private readonly docs = new Map<string, DocSubEntry>();
  private readonly pendingMutations = new Map<string, PendingOptimistic>();
  private readonly connectionListeners = new Set<() => void>();
  private authGeneration: number;
  private connectionState: ConnectionState;
  private unsubscribeAuthChange?: () => void;
  private unsubscribeConnState?: () => void;

  constructor(transport: ZdbTransport) {
    this.transport = transport;
    this.authGeneration = typeof transport.getAuthGeneration === "function" ? transport.getAuthGeneration() : 0;
    this.connectionState =
      typeof transport.getConnectionState === "function" ? transport.getConnectionState() : "connected";
    if (typeof transport.onAuthChange === "function") {
      this.unsubscribeAuthChange = transport.onAuthChange((generation, phase) => {
        this.handleAuthChange(generation, phase);
      });
    }
    if (typeof transport.onConnectionStateChange === "function") {
      this.unsubscribeConnState = transport.onConnectionStateChange((nextState) => {
        this.handleConnectionStateChange(nextState);
      });
    }
  }

  getConnectionState(): ConnectionState {
    if (typeof this.transport.getConnectionState === "function") {
      const live = this.transport.getConnectionState();
      if (live !== this.connectionState) {
        this.connectionState = live;
      }
    }
    return this.connectionState;
  }

  subscribeConnectionState(listener: () => void): () => void {
    this.connectionListeners.add(listener);
    return () => {
      this.connectionListeners.delete(listener);
    };
  }

  private handleConnectionStateChange(nextState: ConnectionState): void {
    if (this.connectionState === nextState) return;
    this.connectionState = nextState;
    for (const fn of [...this.connectionListeners]) {
      try {
        fn();
      } catch {
        // ignore listener error
      }
    }
    this.recomputeAllSnapshots();
  }

  dispose(): void {
    const unsubAuth = this.unsubscribeAuthChange;
    this.unsubscribeAuthChange = undefined;
    if (unsubAuth) unsubAuth();
    const unsubConn = this.unsubscribeConnState;
    this.unsubscribeConnState = undefined;
    if (unsubConn) unsubConn();
    this.authGeneration += 1;
    this.pendingMutations.clear();
    for (const entry of this.queries.values()) {
      entry.active = false;
      const unsub = entry.unsubscribeWs;
      entry.unsubscribeWs = undefined;
      if (unsub) void unsub().catch(() => {});
      entry.serverRecords.clear();
      entry.recordMetaByPath.clear();
      entry.lastKnownGeneration.clear();
      entry.hasDistances = false;
      entry.hasScores = false;
      entry.hasBm25Scores = false;
      entry.hasGeoDistancesM = false;
      entry.groups = undefined;
    }
    this.queries.clear();
    for (const entry of this.docs.values()) {
      entry.active = false;
      const unsub = entry.unsubscribeWs;
      entry.unsubscribeWs = undefined;
      if (unsub) void unsub().catch(() => {});
      entry.serverRecord = null;
    }
    this.docs.clear();
    this.connectionListeners.clear();
  }

  /**
   * Explicitly purges all cached records, pending optimistic state, and live subscriptions
   * across authentication identity transitions. Called automatically whenever the underlying
   * transport emits `onAuthChange`.
   */
  resetForAuthChange(restartActive = false): void {
    this.authGeneration += 1;
    this.pendingMutations.clear();
    for (const entry of this.queries.values()) {
      const unsub = entry.unsubscribeWs;
      entry.unsubscribeWs = undefined;
      if (unsub) void unsub().catch(() => {});
      entry.serverRecords.clear();
      entry.recordMetaByPath.clear();
      entry.lastKnownGeneration.clear();
      entry.hasDistances = false;
      entry.hasScores = false;
      entry.hasBm25Scores = false;
      entry.hasGeoDistancesM = false;
      entry.groups = undefined;
      entry.loading = true;
      entry.error = null;
      entry.subError = null;
      this.recomputeQuerySnapshot(entry);
      if (restartActive && entry.active && entry.listeners.size > 0) {
        void this.startQuery(entry, this.authGeneration);
      }
    }
    for (const entry of this.docs.values()) {
      const unsub = entry.unsubscribeWs;
      entry.unsubscribeWs = undefined;
      if (unsub) void unsub().catch(() => {});
      entry.serverRecord = null;
      entry.lastKnownGeneration = 0n;
      entry.loading = true;
      entry.error = null;
      entry.subError = null;
      this.recomputeDocSnapshot(entry);
      if (restartActive && entry.active && entry.listeners.size > 0) {
        void this.startDoc(entry, this.authGeneration);
      }
    }
  }

  private handleAuthChange(generation: number, phase: AuthChangePhase): void {
    this.authGeneration = Math.max(this.authGeneration + 1, generation);
    this.pendingMutations.clear();
    for (const entry of this.queries.values()) {
      const unsub = entry.unsubscribeWs;
      entry.unsubscribeWs = undefined;
      if (unsub) void unsub().catch(() => {});
      entry.serverRecords.clear();
      entry.recordMetaByPath.clear();
      entry.lastKnownGeneration.clear();
      entry.hasDistances = false;
      entry.hasScores = false;
      entry.hasBm25Scores = false;
      entry.hasGeoDistancesM = false;
      entry.groups = undefined;
      entry.loading = true;
      entry.error = null;
      entry.subError = null;
      this.recomputeQuerySnapshot(entry);
      if (phase === "ready" && entry.active && entry.listeners.size > 0) {
        void this.startQuery(entry, this.authGeneration);
      }
    }
    for (const entry of this.docs.values()) {
      const unsub = entry.unsubscribeWs;
      entry.unsubscribeWs = undefined;
      if (unsub) void unsub().catch(() => {});
      entry.serverRecord = null;
      entry.lastKnownGeneration = 0n;
      entry.loading = true;
      entry.error = null;
      entry.subError = null;
      this.recomputeDocSnapshot(entry);
      if (phase === "ready" && entry.active && entry.listeners.size > 0) {
        void this.startDoc(entry, this.authGeneration);
      }
    }
  }

  private syncTransportGeneration(): void {
    if (typeof this.transport.getAuthGeneration !== "function") return;
    const tGen = this.transport.getAuthGeneration();
    if (tGen > this.authGeneration) {
      this.handleAuthChange(tGen, "ready");
    }
  }

  queryKey(collection: string, opts: ReactiveQueryOptions = {}): string {
    return stableStringify({
      collection,
      where: opts.where ?? [],
      orderBy: opts.orderBy ?? [],
      limit: opts.limit ?? null,
      fulltext: opts.fulltext ?? null,
      vector: opts.vector
        ? {
            field: opts.vector.field,
            values: Array.from(opts.vector.values),
            metric: opts.vector.metric ?? null,
            efSearch: opts.vector.efSearch ?? null,
            maxDistance: opts.vector.maxDistance ?? null,
          }
        : null,
      hybrid: opts.hybrid ?? null,
      aggregate: opts.aggregate ?? null,
      geo: opts.geo ?? null,
      collectionGroup: opts.collectionGroup ?? null,
      realtime: resolveEffectiveRealtime(opts),
    });
  }

  docKey(path: string, opts: ReactiveDocOptions = {}): string {
    return JSON.stringify({
      path,
      realtime: opts.realtime ?? true,
    });
  }

  getQuerySnapshot<T = ZdbValue>(collection: string, opts: ReactiveQueryOptions = {}): ReactiveQueryState<T> {
    this.syncTransportGeneration();
    const entry = this.getOrCreateQuery(collection, opts);
    return entry.cachedSnapshot as ReactiveQueryState<T>;
  }

  subscribeQuery(collection: string, opts: ReactiveQueryOptions, listener: () => void): () => void {
    this.syncTransportGeneration();
    const entry = this.getOrCreateQuery(collection, opts);
    entry.listeners.add(listener);
    if (!entry.active) {
      entry.active = true;
      void this.startQuery(entry, this.authGeneration);
    }
    return () => {
      entry.listeners.delete(listener);
      if (entry.listeners.size === 0) {
        entry.active = false;
        const unsub = entry.unsubscribeWs;
        entry.unsubscribeWs = undefined;
        if (unsub) void unsub().catch(() => {});
        this.queries.delete(entry.key);
      }
    };
  }

  getDocSnapshot<T = ZdbValue>(path: string, opts: ReactiveDocOptions = {}): ReactiveDocState<T> {
    this.syncTransportGeneration();
    const entry = this.getOrCreateDoc(path, opts);
    return entry.cachedSnapshot as ReactiveDocState<T>;
  }

  subscribeDoc(path: string, opts: ReactiveDocOptions, listener: () => void): () => void {
    this.syncTransportGeneration();
    const entry = this.getOrCreateDoc(path, opts);
    entry.listeners.add(listener);
    if (!entry.active) {
      entry.active = true;
      void this.startDoc(entry, this.authGeneration);
    }
    return () => {
      entry.listeners.delete(listener);
      if (entry.listeners.size === 0) {
        entry.active = false;
        const unsub = entry.unsubscribeWs;
        entry.unsubscribeWs = undefined;
        if (unsub) void unsub().catch(() => {});
        this.docs.delete(entry.key);
      }
    };
  }

  async mutateOptimistic(
    op: "set" | "patch" | "delete",
    path: string,
    payload?: Record<string, unknown>,
  ): Promise<MutationReceipt> {
    this.syncTransportGeneration();
    const gen = this.authGeneration;
    const mutId = this.transport.nextMutationId();
    this.pendingMutations.set(mutId, { op, path, payload });
    this.recomputeAllSnapshots();

    try {
      const mutOp = op === "set" ? MutationOp.SET : op === "patch" ? MutationOp.PATCH : MutationOp.DELETE;
      const receipt = await this.transport.executeMutate({
        clientId: this.transport.defaultClientId,
        mutationId: mutId,
        baseRevision: 0n,
        recordGeneration: null,
        op: mutOp,
        path,
        payload: (op === "delete" ? ABSENT : payload ?? {}) as ZdbValue,
        casExpectedRevision: 0n,
        casExpectedGeneration: 0n,
      });

      this.pendingMutations.delete(mutId);
      if (gen !== this.authGeneration) {
        return receipt;
      }

      // Merge confirmed state immediately into matching cached collections
      for (const entry of this.queries.values()) {
        if (!path.startsWith(entry.collection + "/")) continue;
        if (op === "delete") {
          const prev = entry.serverRecords.get(path);
          if (prev) entry.lastKnownGeneration.set(path, prev.generation);
          entry.serverRecords.delete(path);
        } else {
          const prev = entry.serverRecords.get(path);
          const merged =
            op === "patch" && prev && typeof prev.payload === "object" && prev.payload !== null
              ? { ...(prev.payload as Record<string, unknown>), ...(payload ?? {}) }
              : { ...(payload ?? {}) };
          entry.lastKnownGeneration.set(path, receipt.generation);
          entry.serverRecords.set(path, {
            partitionId: prev?.partitionId ?? "",
            path,
            revision: receipt.revision,
            generation: receipt.generation,
            deleted: false,
            payload: merged as ZdbValue,
          });
        }
      }

      // Merge confirmed state immediately into matching cached single-doc subscriptions
      for (const docEntry of this.docs.values()) {
        if (docEntry.path !== path) continue;
        if (op === "delete") {
          if (docEntry.serverRecord) {
            docEntry.lastKnownGeneration = docEntry.serverRecord.generation;
          }
          docEntry.serverRecord = null;
        } else {
          const prev = docEntry.serverRecord;
          const merged =
            op === "patch" && prev && typeof prev.payload === "object" && prev.payload !== null
              ? { ...(prev.payload as Record<string, unknown>), ...(payload ?? {}) }
              : { ...(payload ?? {}) };
          docEntry.lastKnownGeneration = receipt.generation;
          docEntry.serverRecord = {
            partitionId: prev?.partitionId ?? "",
            path,
            revision: receipt.revision,
            generation: receipt.generation,
            deleted: false,
            payload: merged as ZdbValue,
          };
        }
      }

      this.recomputeAllSnapshots();
      return receipt;
    } catch (err) {
      // Automatic optimistic rollback on server / RLS error
      this.pendingMutations.delete(mutId);
      if (gen === this.authGeneration) {
        this.recomputeAllSnapshots();
      }
      throw err;
    }
  }

  private getOrCreateQuery(collection: string, opts: ReactiveQueryOptions): QuerySubEntry {
    const key = this.queryKey(collection, opts);
    let entry = this.queries.get(key);
    if (!entry) {
      entry = {
        key,
        collection,
        opts,
        serverRecords: new Map(),
        recordMetaByPath: new Map(),
        lastKnownGeneration: new Map(),
        hasDistances: false,
        hasScores: false,
        hasBm25Scores: false,
        hasGeoDistancesM: false,
        loading: true,
        error: null,
        subError: null,
        listeners: new Set(),
        cachedSnapshot: {
          items: [],
          loading: true,
          error: null,
          subError: null,
          connectionState: this.getConnectionState(),
          pendingCount: 0,
        },
        active: false,
      };
      this.queries.set(key, entry);
    }
    return entry;
  }

  private getOrCreateDoc(path: string, opts: ReactiveDocOptions): DocSubEntry {
    const key = this.docKey(path, opts);
    let entry = this.docs.get(key);
    if (!entry) {
      entry = {
        key,
        path,
        opts,
        serverRecord: null,
        lastKnownGeneration: 0n,
        loading: true,
        error: null,
        subError: null,
        listeners: new Set(),
        cachedSnapshot: {
          data: null,
          revision: 0n,
          generation: 0n,
          loading: true,
          error: null,
          subError: null,
          connectionState: this.getConnectionState(),
          pending: false,
        },
        active: false,
      };
      this.docs.set(key, entry);
    }
    return entry;
  }

  private buildSubscribeQuerySpec(opts: ReactiveQueryOptions): SubscribeQuerySpec | undefined {
    const filters: QueryFilter[] = (opts.where ?? [])
      .filter((w) => canEncodeWireFilterOp(w.op))
      .map((w): QueryFilter => ({
        field: w.field,
        op: normalizeFilterOp(w.op === "prefix" ? "startsWith" : (w.op as FilterOpInput)),
        value: w.value,
      }));
    const orderBy = (opts.orderBy ?? []).map((ob) => ({
      field: ob.field,
      direction: normalizeSortDirection(ob.direction ?? "asc"),
    }));
    const spec: SubscribeQuerySpec = {
      filters: filters.length > 0 ? filters : undefined,
      orderBy: orderBy.length > 0 ? orderBy : undefined,
      limit: opts.limit,
      fulltext: opts.fulltext ? { ...opts.fulltext } : undefined,
    };
    return hasSubscribeQuerySpec(spec) ? spec : undefined;
  }

  private async startQuery(entry: QuerySubEntry, expectedGen: number): Promise<void> {
    await this.refreshQuery(entry, expectedGen);
    if (!entry.active || expectedGen !== this.authGeneration) return;

    const unsupportedRealtimeMode = getUnsupportedRealtimeMode(entry.opts);
    const effectiveRealtime = resolveEffectiveRealtime(entry.opts);
    if (effectiveRealtime && unsupportedRealtimeMode !== null) {
      entry.subError = new ZdbError(
        ErrorCode.INVALID_ARGUMENT,
        `Realtime subscriptions are not supported on ${unsupportedRealtimeMode} queries; set realtime: false`,
      );
      this.recomputeQuerySnapshot(entry);
      return;
    }

    if (effectiveRealtime && typeof this.transport.subscribe === "function") {
      try {
        const querySpec = this.buildSubscribeQuerySpec(entry.opts);
        const sub = await this.transport.subscribe(
          entry.collection,
          SubscriptionKind.DIRECT_COLLECTION,
          (ev: WatchEvent) => this.onQueryWatchEvent(entry, ev, expectedGen),
          undefined,
          querySpec,
        );
        if (!entry.active || expectedGen !== this.authGeneration) {
          void sub.unsubscribe().catch(() => {});
          return;
        }
        entry.unsubscribeWs = sub.unsubscribe;
        if (entry.subError !== null) {
          entry.subError = null;
          this.recomputeQuerySnapshot(entry);
        }
      } catch (err) {
        if (!entry.active || expectedGen !== this.authGeneration) return;
        // Surface subscription error honestly while preserving the initial query snapshot
        entry.subError = err instanceof Error ? err : new Error(String(err));
        this.recomputeQuerySnapshot(entry);
      }
    }
  }

  private async refreshQuery(entry: QuerySubEntry, expectedGen: number): Promise<void> {
    try {
      const basePath = entry.opts.collectionGroup ? (entry.opts.collectionGroup.scopePrefix ?? "/") : entry.collection;
      const b = new ZdbBuilder(this.transport, basePath);
      if (entry.opts.collectionGroup) {
        b.collectionGroup(entry.opts.collectionGroup.collectionId, entry.opts.collectionGroup);
      }
      for (const w of entry.opts.where ?? []) {
        if (canEncodeWireFilterOp(w.op)) {
          b.where(w.field, w.op === "prefix" ? "startsWith" : (w.op as FilterOpInput), w.value);
        }
      }
      if (entry.opts.fulltext) {
        b.fulltext(entry.opts.fulltext.field, entry.opts.fulltext.query, {
          matchMode: entry.opts.fulltext.matchMode,
        });
      }
      if (entry.opts.vector) {
        b.nearVector(entry.opts.vector.field, entry.opts.vector.values, {
          metric: entry.opts.vector.metric,
          efSearch: entry.opts.vector.efSearch,
          maxDistance: entry.opts.vector.maxDistance,
        });
      }
      if (entry.opts.hybrid) {
        b.hybrid(entry.opts.hybrid);
      }
      if (entry.opts.aggregate) {
        b.aggregate(entry.opts.aggregate.aggs);
        if (entry.opts.aggregate.groupBy && entry.opts.aggregate.groupBy.length > 0) {
          b.groupBy(...entry.opts.aggregate.groupBy);
        }
        for (const gob of entry.opts.aggregate.groupOrderBy ?? []) {
          b.groupOrderBy(gob.field, gob.direction ?? "asc");
        }
        if (entry.opts.aggregate.groupLimit !== undefined) {
          b.groupLimit(entry.opts.aggregate.groupLimit);
        }
      }
      if (entry.opts.geo) {
        if (entry.opts.geo.kind === GeoQueryKind.NEAR && entry.opts.geo.near) {
          b.nearGeo(entry.opts.geo.field, entry.opts.geo.near);
        } else if (entry.opts.geo.kind === GeoQueryKind.WITHIN_BOX && entry.opts.geo.box) {
          b.withinBox(entry.opts.geo.field, entry.opts.geo.box);
        }
      }
      for (const ob of entry.opts.orderBy ?? []) b.orderBy(ob.field, ob.direction ?? "asc");
      if (entry.opts.limit != null) b.limit(entry.opts.limit);

      const res = await b.list();
      if (!entry.active || expectedGen !== this.authGeneration) return;
      entry.serverRecords.clear();
      entry.recordMetaByPath.clear();
      entry.hasDistances = res.distances !== undefined;
      entry.hasScores = res.scores !== undefined;
      entry.hasBm25Scores = res.bm25Scores !== undefined;
      entry.hasGeoDistancesM = res.geoDistancesM !== undefined;
      for (let i = 0; i < res.data.length; i++) {
        const item = res.data[i];
        if (!item.deleted) {
          const rawDistance = res.distances !== undefined && i < res.distances.length ? res.distances[i] : item.distance;
          const rawScore = res.scores !== undefined && i < res.scores.length ? res.scores[i] : item.score;
          const rawBm25Score =
            res.bm25Scores !== undefined && i < res.bm25Scores.length ? res.bm25Scores[i] : item.bm25Score;
          const rawGeoDistanceM =
            res.geoDistancesM !== undefined && i < res.geoDistancesM.length
              ? res.geoDistancesM[i]
              : item.geoDistanceM;
          entry.recordMetaByPath.set(item.path, {
            ...(rawDistance !== undefined ? { distance: rawDistance } : {}),
            ...(rawScore !== undefined ? { score: rawScore } : {}),
            ...(rawBm25Score !== undefined ? { bm25Score: rawBm25Score } : {}),
            ...(rawGeoDistanceM !== undefined ? { geoDistanceM: rawGeoDistanceM } : {}),
          });
          entry.serverRecords.set(item.path, {
            ...item,
            distance: rawDistance !== undefined && Number.isFinite(rawDistance) ? rawDistance : undefined,
            score: rawScore !== undefined && Number.isFinite(rawScore) ? rawScore : undefined,
            bm25Score: rawBm25Score !== undefined && Number.isFinite(rawBm25Score) ? rawBm25Score : undefined,
            geoDistanceM:
              rawGeoDistanceM !== undefined && Number.isFinite(rawGeoDistanceM) ? rawGeoDistanceM : undefined,
          });
          entry.lastKnownGeneration.set(item.path, item.generation);
        }
      }
      entry.groups = res.groups;
      entry.loading = false;
      entry.error = null;
      this.recomputeQuerySnapshot(entry);
    } catch (err) {
      if (!entry.active || expectedGen !== this.authGeneration) return;
      // Never retain prior records when a refresh fails (e.g., PERMISSION_DENIED after auth change)
      entry.serverRecords.clear();
      entry.recordMetaByPath.clear();
      entry.hasDistances = false;
      entry.hasScores = false;
      entry.hasBm25Scores = false;
      entry.hasGeoDistancesM = false;
      entry.groups = undefined;
      entry.loading = false;
      entry.error = err instanceof Error ? err : new Error(String(err));
      this.recomputeQuerySnapshot(entry);
    }
  }

  private onQueryWatchEvent(entry: QuerySubEntry, ev: WatchEvent, expectedGen: number): void {
    if (!entry.active || expectedGen !== this.authGeneration) return;
    if (ev.type === "resync") {
      void this.refreshQuery(entry, expectedGen);
      return;
    }
    if (ev.type === "snapshot" && ev.snapshot) {
      entry.serverRecords.clear();
      for (const rec of ev.snapshot) {
        if (!rec.deleted) {
          entry.serverRecords.set(rec.path, rec);
          entry.lastKnownGeneration.set(rec.path, rec.generation);
        }
      }
      this.recomputeQuerySnapshot(entry);
      return;
    }
    if (ev.type === "delta" && ev.deltas) {
      if (ev.deltas.some((d) => d.op === ChangeOp.VIEW_INVALIDATE)) {
        // Trigger targeted re-query for THIS subscription ONLY (never database-wide reset!)
        void this.refreshQuery(entry, expectedGen);
        return;
      }
      for (const d of ev.deltas) {
        if (d.op === ChangeOp.VIEW_EXIT) {
          // Remove from THIS filtered query view only (do NOT touch other queries/docs or mark deleted)
          entry.serverRecords.delete(d.recordPath);
        } else if (d.op === ChangeOp.DELETE) {
          const prev = entry.serverRecords.get(d.recordPath);
          if (prev) entry.lastKnownGeneration.set(d.recordPath, prev.generation);
          entry.serverRecords.delete(d.recordPath);
        } else {
          const prev = entry.serverRecords.get(d.recordPath);
          if (prev && d.revision < prev.revision) continue;
          const prevKnownGen = prev?.generation ?? entry.lastKnownGeneration.get(d.recordPath);
          const nextGen =
            d.op === ChangeOp.INSERT
              ? prev
                ? prev.deleted
                  ? prev.generation + 1n
                  : prev.generation
                : prevKnownGen !== undefined
                  ? prevKnownGen + 1n
                  : 1n
              : prevKnownGen ?? 1n;
          entry.lastKnownGeneration.set(d.recordPath, nextGen);
          entry.serverRecords.set(d.recordPath, {
            partitionId: d.partitionId,
            path: d.recordPath,
            revision: d.revision,
            generation: nextGen,
            deleted: false,
            payload: d.afterOrDelta,
          });
        }
      }
      this.recomputeQuerySnapshot(entry);
    }
  }

  private async startDoc(entry: DocSubEntry, expectedGen: number): Promise<void> {
    await this.refreshDoc(entry, expectedGen);
    if (!entry.active || expectedGen !== this.authGeneration) return;

    if (entry.opts.realtime !== false && typeof this.transport.subscribe === "function") {
      try {
        const sub = await this.transport.subscribe(
          entry.path,
          SubscriptionKind.EXACT_PATH,
          (ev: WatchEvent) => this.onDocWatchEvent(entry, ev, expectedGen),
        );
        if (!entry.active || expectedGen !== this.authGeneration) {
          void sub.unsubscribe().catch(() => {});
          return;
        }
        entry.unsubscribeWs = sub.unsubscribe;
        if (entry.subError !== null) {
          entry.subError = null;
          this.recomputeDocSnapshot(entry);
        }
      } catch (err) {
        if (!entry.active || expectedGen !== this.authGeneration) return;
        entry.subError = err instanceof Error ? err : new Error(String(err));
        this.recomputeDocSnapshot(entry);
      }
    }
  }

  private async refreshDoc(entry: DocSubEntry, expectedGen: number): Promise<void> {
    try {
      const resp = await this.transport.executeQuery({
        path: entry.path,
        exactGet: true,
      });
      if (!entry.active || expectedGen !== this.authGeneration) return;
      const rec = resp.items.length > 0 && !resp.items[0].deleted ? resp.items[0] : null;
      entry.serverRecord = rec;
      if (rec) {
        entry.lastKnownGeneration = rec.generation;
      }
      entry.loading = false;
      entry.error = null;
      this.recomputeDocSnapshot(entry);
    } catch (err) {
      if (!entry.active || expectedGen !== this.authGeneration) return;
      entry.serverRecord = null;
      entry.loading = false;
      entry.error = err instanceof Error ? err : new Error(String(err));
      this.recomputeDocSnapshot(entry);
    }
  }

  private onDocWatchEvent(entry: DocSubEntry, ev: WatchEvent, expectedGen: number): void {
    if (!entry.active || expectedGen !== this.authGeneration) return;
    if (ev.type === "resync") {
      void this.refreshDoc(entry, expectedGen);
      return;
    }
    if (ev.type === "snapshot" && ev.snapshot) {
      const match = ev.snapshot.find((rec) => rec.path === entry.path && !rec.deleted) ?? null;
      entry.serverRecord = match;
      if (match) entry.lastKnownGeneration = match.generation;
      this.recomputeDocSnapshot(entry);
      return;
    }
    if (ev.type === "delta" && ev.deltas) {
      if (ev.deltas.some((d) => d.op === ChangeOp.VIEW_INVALIDATE)) {
        // Trigger targeted re-query for THIS document subscription ONLY
        void this.refreshDoc(entry, expectedGen);
        return;
      }
      let changed = false;
      for (const d of ev.deltas) {
        if (d.recordPath !== entry.path) continue;
        changed = true;
        if (d.op === ChangeOp.VIEW_EXIT) {
          entry.serverRecord = null;
        } else if (d.op === ChangeOp.DELETE) {
          if (entry.serverRecord) {
            entry.lastKnownGeneration = entry.serverRecord.generation;
          }
          entry.serverRecord = null;
        } else {
          const prev = entry.serverRecord;
          if (prev && d.revision < prev.revision) continue;
          const prevKnownGen = prev?.generation ?? entry.lastKnownGeneration;
          const nextGen =
            d.op === ChangeOp.INSERT
              ? prev
                ? prev.deleted
                  ? prev.generation + 1n
                  : prev.generation
                : prevKnownGen > 0n
                  ? prevKnownGen + 1n
                  : 1n
              : prevKnownGen > 0n
                ? prevKnownGen
                : 1n;
          entry.lastKnownGeneration = nextGen;
          entry.serverRecord = {
            partitionId: d.partitionId,
            path: d.recordPath,
            revision: d.revision,
            generation: nextGen,
            deleted: false,
            payload: d.afterOrDelta,
          };
        }
      }
      if (changed) {
        this.recomputeDocSnapshot(entry);
      }
    }
  }

  private recomputeAllSnapshots(): void {
    for (const entry of this.queries.values()) {
      this.recomputeQuerySnapshot(entry);
    }
    for (const entry of this.docs.values()) {
      this.recomputeDocSnapshot(entry);
    }
  }

  private recomputeQuerySnapshot(entry: QuerySubEntry): void {
    const merged = new Map<
      string,
      {
        path: string;
        revision: bigint;
        generation: bigint;
        data: unknown;
        pending?: boolean;
        distance?: number;
        score?: number;
        bm25Score?: number;
        geoDistanceM?: number;
      }
    >();
    for (const [p, rec] of entry.serverRecords) {
      const meta = entry.recordMetaByPath.get(p);
      const itemDist = rec.distance ?? (meta?.distance !== undefined && Number.isFinite(meta.distance) ? meta.distance : undefined);
      const itemScore = rec.score ?? (meta?.score !== undefined && Number.isFinite(meta.score) ? meta.score : undefined);
      const itemBm25 =
        rec.bm25Score ?? (meta?.bm25Score !== undefined && Number.isFinite(meta.bm25Score) ? meta.bm25Score : undefined);
      const itemGeo =
        rec.geoDistanceM ??
        (meta?.geoDistanceM !== undefined && Number.isFinite(meta.geoDistanceM) ? meta.geoDistanceM : undefined);
      merged.set(p, {
        path: p,
        revision: rec.revision,
        generation: rec.generation,
        data: rec.payload,
        ...(itemDist !== undefined ? { distance: itemDist } : {}),
        ...(itemScore !== undefined ? { score: itemScore } : {}),
        ...(itemBm25 !== undefined ? { bm25Score: itemBm25 } : {}),
        ...(itemGeo !== undefined ? { geoDistanceM: itemGeo } : {}),
      });
    }

    let pendingCount = 0;
    const isServerComputedMode = Boolean(
      entry.opts.aggregate || entry.opts.collectionGroup || entry.opts.vector || entry.opts.hybrid || entry.opts.geo,
    );
    if (!isServerComputedMode) {
      for (const pm of this.pendingMutations.values()) {
        if (!pm.path.startsWith(entry.collection + "/")) continue;
        pendingCount++;
        if (pm.op === "delete") {
          merged.delete(pm.path);
        } else {
          const cur = merged.get(pm.path);
          const nextData =
            pm.op === "patch" && cur && typeof cur.data === "object" && cur.data !== null
              ? { ...(cur.data as Record<string, unknown>), ...(pm.payload ?? {}) }
              : { ...(pm.payload ?? {}) };
          merged.set(pm.path, {
            path: pm.path,
            revision: cur?.revision ?? 0n,
            generation: cur?.generation ?? 0n,
            data: nextData,
            pending: true,
          });
        }
      }
    }

    let items = Array.from(merged.values());
    if (!entry.opts.aggregate && entry.opts.where && entry.opts.where.length > 0) {
      items = items.filter((item) => matchesWhereClauses(item.data, item.path, entry.opts.where!));
    }
    if (entry.opts.orderBy && entry.opts.orderBy.length > 0) {
      const orderBys = entry.opts.orderBy;
      items.sort((a, b) => {
        for (const ob of orderBys) {
          const isDesc = ob.direction === "desc" || ob.direction === SortDirection.DESC;
          const mult = isDesc ? -1 : 1;
          const av = ob.field === "__path__" ? a.path : getNestedField(a.data, ob.field);
          const bv = ob.field === "__path__" ? b.path : getNestedField(b.data, ob.field);
          if (av === bv) continue;
          if (av == null) return -1 * mult;
          if (bv == null) return 1 * mult;
          const cmp = compareOrderable(av, bv);
          if (cmp !== null && cmp !== 0) return cmp * mult;
          if (typeof av === "boolean" && typeof bv === "boolean") {
            if (av !== bv) return (av ? 1 : -1) * mult;
          } else {
            const sCmp = compareValues(String(av), String(bv));
            if (sCmp !== 0) return sCmp * mult;
          }
        }
        return compareValues(a.path, b.path);
      });
    }

    const finalItems = entry.opts.limit != null ? items.slice(0, entry.opts.limit) : items;

    // Project metadata arrays from the final filtered/sorted/sliced items so array indices
    // NEVER desynchronize from `items`.
    const alignedDistances = entry.hasDistances
      ? finalItems.map((it) => {
          const meta = entry.recordMetaByPath.get(it.path);
          return meta?.distance !== undefined ? meta.distance : Number.NaN;
        })
      : undefined;
    const alignedScores = entry.hasScores
      ? finalItems.map((it) => {
          const meta = entry.recordMetaByPath.get(it.path);
          return meta?.score !== undefined ? meta.score : Number.NaN;
        })
      : undefined;
    const alignedBm25Scores = entry.hasBm25Scores
      ? finalItems.map((it) => {
          const meta = entry.recordMetaByPath.get(it.path);
          return meta?.bm25Score !== undefined ? meta.bm25Score : Number.NaN;
        })
      : undefined;
    const alignedGeoDistancesM = entry.hasGeoDistancesM
      ? finalItems.map((it) => {
          const meta = entry.recordMetaByPath.get(it.path);
          return meta?.geoDistanceM !== undefined ? meta.geoDistanceM : Number.NaN;
        })
      : undefined;

    entry.cachedSnapshot = {
      items: finalItems,
      loading: entry.loading,
      error: entry.error,
      subError: entry.subError,
      connectionState: this.getConnectionState(),
      pendingCount,
      ...(alignedDistances !== undefined ? { distances: alignedDistances } : {}),
      ...(alignedScores !== undefined ? { scores: alignedScores } : {}),
      ...(alignedBm25Scores !== undefined ? { bm25Scores: alignedBm25Scores } : {}),
      ...(entry.groups !== undefined ? { groups: entry.groups } : {}),
      ...(alignedGeoDistancesM !== undefined ? { geoDistancesM: alignedGeoDistancesM } : {}),
    };

    for (const fn of entry.listeners) fn();
  }

  private recomputeDocSnapshot(entry: DocSubEntry): void {
    let data: unknown = entry.serverRecord ? entry.serverRecord.payload : null;
    let revision = entry.serverRecord ? entry.serverRecord.revision : 0n;
    let generation = entry.serverRecord ? entry.serverRecord.generation : 0n;
    let pending = false;

    for (const pm of this.pendingMutations.values()) {
      if (pm.path !== entry.path) continue;
      pending = true;
      if (pm.op === "delete") {
        data = null;
      } else if (pm.op === "patch" && data !== null && typeof data === "object") {
        data = { ...(data as Record<string, unknown>), ...(pm.payload ?? {}) };
      } else {
        data = { ...(pm.payload ?? {}) };
      }
    }

    entry.cachedSnapshot = {
      data,
      revision,
      generation,
      loading: entry.loading,
      error: entry.error,
      subError: entry.subError,
      connectionState: this.getConnectionState(),
      pending,
    };

    for (const fn of entry.listeners) fn();
  }
}

export function stableStringify(val: unknown): string {
  if (val === ABSENT) return '{"$t":"absent"}';
  if (val === undefined) return '{"$t":"undefined"}';
  if (val === null) return "null";
  if (typeof val === "boolean") return val ? "true" : "false";
  if (typeof val === "bigint") return `{"$t":"bigint","v":${JSON.stringify(val.toString())}}`;
  if (typeof val === "number") {
    if (Number.isNaN(val)) return '{"$t":"number","v":"NaN"}';
    if (!Number.isFinite(val)) return `{"$t":"number","v":${JSON.stringify(val > 0 ? "Infinity" : "-Infinity")}}`;
    if (Object.is(val, -0)) return '{"$t":"number","v":"-0"}';
    return JSON.stringify(val);
  }
  if (typeof val === "string") return JSON.stringify(val);
  if (val instanceof Uint8Array) {
    return `{"$t":"bytes","v":[${Array.from(val).join(",")}]}`;
  }
  if (val instanceof Float32Array) {
    return `{"$t":"f32","v":[${Array.from(val).map((n) => stableStringify(n)).join(",")}]}`;
  }
  if (val instanceof Date) {
    return `{"$t":"date","v":${Number.isNaN(val.getTime()) ? '"NaN"' : val.getTime()}}`;
  }
  if (Array.isArray(val)) {
    return `[${val.map((item) => stableStringify(item)).join(",")}]`;
  }
  if (typeof val === "object") {
    const obj = val as Record<string, unknown>;
    const keys = Object.keys(obj).sort();
    const entries = keys.map((k) => `${JSON.stringify(k)}:${stableStringify(obj[k])}`);
    return `{"$t":"obj","v":{${entries.join(",")}}}`;
  }
  return JSON.stringify(String(val));
}

function getUnsupportedRealtimeMode(opts: ReactiveQueryOptions): string | null {
  if (opts.hybrid !== undefined) return "hybrid";
  if (opts.vector !== undefined) return "vector";
  if (opts.aggregate !== undefined) return "aggregate";
  if (opts.collectionGroup !== undefined) return "collectionGroup";
  if (opts.geo !== undefined) return "geo";
  return null;
}

function resolveEffectiveRealtime(opts: ReactiveQueryOptions): boolean {
  if (opts.realtime !== undefined) return opts.realtime;
  return getUnsupportedRealtimeMode(opts) === null;
}

function canEncodeWireFilterOp(op: ReactiveFilterOp): boolean {
  if (typeof op === "number") return true;
  return (
    op === "==" ||
    op === "!=" ||
    op === "<" ||
    op === "<=" ||
    op === ">" ||
    op === ">=" ||
    op === "in" ||
    op === "array-contains" ||
    op === "array_contains" ||
    op === "startsWith" ||
    op === "starts_with" ||
    op === "prefix" ||
    op === "array-contains-any" ||
    op === "array_contains_any" ||
    op === "not-in" ||
    op === "not_in" ||
    op === "exists"
  );
}

function normalizeReactiveOp(op: ReactiveFilterOp): string {
  if (typeof op === "number") {
    switch (op) {
      case FilterOp.EQ:
        return "==";
      case FilterOp.NE:
        return "!=";
      case FilterOp.LT:
        return "<";
      case FilterOp.LE:
        return "<=";
      case FilterOp.GT:
        return ">";
      case FilterOp.GE:
        return ">=";
      case FilterOp.IN:
        return "in";
      case FilterOp.ARRAY_CONTAINS:
        return "array-contains";
      case FilterOp.STARTS_WITH:
        return "startsWith";
      case FilterOp.ARRAY_CONTAINS_ANY:
        return "array-contains-any";
      case FilterOp.NOT_IN:
        return "not-in";
      case FilterOp.EXISTS:
        return "exists";
      default:
        return "__unknown__";
    }
  }
  if (op === "array_contains") return "array-contains";
  if (op === "array_contains_any") return "array-contains-any";
  if (op === "starts_with" || op === "prefix") return "startsWith";
  if (op === "not_in") return "not-in";
  return op;
}

function getNestedField(obj: unknown, fieldPath: string): unknown {
  if (obj == null || typeof obj !== "object") return undefined;
  const parts = fieldPath.includes("/") ? fieldPath.split("/") : fieldPath.split(".");
  let cur: unknown = obj;
  for (const part of parts) {
    if (cur == null || typeof cur !== "object") return undefined;
    if (!Object.prototype.hasOwnProperty.call(cur, part)) return undefined;
    cur = (cur as Record<string, unknown>)[part];
  }
  return cur;
}

function isNumeric(v: unknown): boolean {
  return (
    (typeof v === "number" && !Number.isNaN(v)) ||
    typeof v === "bigint" ||
    isZdbInt64(v) ||
    (isZdbFloat64(v) && !Number.isNaN(v.value))
  );
}

function compareOrderable(a: unknown, b: unknown): number | null {
  if (a == null || b == null) return null;
  if (isNumeric(a) && isNumeric(b)) {
    return compareValues(a as ZdbValue, b as ZdbValue);
  }
  if (isZdbTimestamp(a) && isZdbTimestamp(b)) {
    return compareValues(a, b);
  }
  if (isZdbRef(a) && isZdbRef(b)) {
    return compareValues(a, b);
  }
  if (a instanceof Uint8Array && b instanceof Uint8Array) {
    return compareValues(a, b);
  }
  if (typeof a === "string" && typeof b === "string") {
    return compareValues(a, b);
  }
  return null;
}

export function valuesEqual(a: unknown, b: unknown): boolean {
  if (Object.is(a, b)) return true;
  if (a instanceof Date || b instanceof Date) {
    return a instanceof Date && b instanceof Date && a.getTime() === b.getTime();
  }
  return compareValues(a as ZdbValue, b as ZdbValue) === 0;
}

function matchesWhereClauses(
  data: unknown,
  recordPath: string,
  clauses: NonNullable<ReactiveQueryOptions["where"]>,
): boolean {
  for (const c of clauses) {
    const v = c.field === "__path__" ? recordPath : getNestedField(data, c.field);
    const op = normalizeReactiveOp(c.op);
    if (op === "exists") {
      if (typeof c.value !== "boolean") return false;
      const isPresent = v !== undefined && v !== ABSENT;
      if (isPresent !== c.value) return false;
      continue;
    }
    // ZDB SPEC §3.1 / executor.zig matchesAllFilters: any non-exists comparison involving an absent (undefined) field evaluates to false.
    if (v === undefined || v === ABSENT) return false;
    switch (op) {
      case "==":
        if (!valuesEqual(v, c.value)) return false;
        break;
      case "!=":
        if (valuesEqual(v, c.value)) return false;
        break;
      case "<": {
        const cmp = compareOrderable(v, c.value);
        if (cmp === null || cmp >= 0) return false;
        break;
      }
      case "<=": {
        const cmp = compareOrderable(v, c.value);
        if (cmp === null || cmp > 0) return false;
        break;
      }
      case ">": {
        const cmp = compareOrderable(v, c.value);
        if (cmp === null || cmp <= 0) return false;
        break;
      }
      case ">=": {
        const cmp = compareOrderable(v, c.value);
        if (cmp === null || cmp < 0) return false;
        break;
      }
      case "in":
        if (!Array.isArray(c.value) || !c.value.some((x) => valuesEqual(v, x))) return false;
        break;
      case "not-in":
        if (!Array.isArray(c.value) || c.value.some((x) => valuesEqual(v, x))) return false;
        break;
      case "array-contains":
        if (!Array.isArray(v) || !v.some((x) => valuesEqual(x, c.value))) return false;
        break;
      case "array-contains-any":
        if (!Array.isArray(v) || !Array.isArray(c.value) || c.value.length === 0 || !c.value.some((x) => v.some((y) => valuesEqual(y, x)))) return false;
        break;
      case "startsWith":
        if (typeof v !== "string" || typeof c.value !== "string" || !v.startsWith(c.value)) return false;
        break;
      default:
        // Fail closed on unrecognized operators instead of silently accepting all docs
        return false;
    }
  }
  return true;
}
