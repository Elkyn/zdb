import { ZdbBuilder, type AuthChangePhase, type WatchEvent, type ZdbTransport } from "../../typescript/src/builder.ts";
import {
  MutationOp,
  SubscriptionKind,
  type FilterOpInput,
  type MutationReceipt,
  type RecordEnvelope,
  type SortDirectionInput,
  type ZdbValue,
} from "../../typescript/src/types.ts";

export interface ReactiveQueryOptions {
  where?: Array<{ field: string; op: FilterOpInput; value: ZdbValue }>;
  orderBy?: Array<{ field: string; direction?: SortDirectionInput }>;
  limit?: number;
  realtime?: boolean;
}

export interface ReactiveQueryState<T = Record<string, unknown>> {
  items: Array<{ path: string; revision: bigint; generation: bigint; data: T; pending?: boolean }>;
  loading: boolean;
  error: Error | null;
  pendingCount: number;
}

export interface ReactiveDocState<T = Record<string, unknown>> {
  data: T | null;
  revision: bigint;
  loading: boolean;
  error: Error | null;
  pending: boolean;
}

interface PendingOptimistic {
  op: "set" | "patch" | "delete";
  path: string;
  payload?: Record<string, unknown>;
}

interface QuerySubEntry {
  key: string;
  collection: string;
  opts: ReactiveQueryOptions;
  serverRecords: Map<string, RecordEnvelope>;
  loading: boolean;
  error: Error | null;
  listeners: Set<() => void>;
  cachedSnapshot: ReactiveQueryState<any>;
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
  private readonly pendingMutations = new Map<string, PendingOptimistic>();
  private authGeneration: number;
  private unsubscribeAuthChange?: () => void;

  constructor(transport: ZdbTransport) {
    this.transport = transport;
    this.authGeneration = typeof transport.getAuthGeneration === "function" ? transport.getAuthGeneration() : 0;
    if (typeof transport.onAuthChange === "function") {
      this.unsubscribeAuthChange = transport.onAuthChange((generation, phase) => {
        this.handleAuthChange(generation, phase);
      });
    }
  }

  dispose(): void {
    const unsubAuth = this.unsubscribeAuthChange;
    this.unsubscribeAuthChange = undefined;
    if (unsubAuth) unsubAuth();
    this.authGeneration += 1;
    this.pendingMutations.clear();
    for (const entry of this.queries.values()) {
      entry.active = false;
      const unsub = entry.unsubscribeWs;
      entry.unsubscribeWs = undefined;
      if (unsub) void unsub().catch(() => {});
      entry.serverRecords.clear();
    }
    this.queries.clear();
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
      entry.loading = true;
      entry.error = null;
      this.recomputeSnapshot(entry);
      if (restartActive && entry.active && entry.listeners.size > 0) {
        void this.startQuery(entry, this.authGeneration);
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
      entry.loading = true;
      entry.error = null;
      this.recomputeSnapshot(entry);
      if (phase === "ready" && entry.active && entry.listeners.size > 0) {
        void this.startQuery(entry, this.authGeneration);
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
    return JSON.stringify(
      {
        collection,
        where: opts.where ?? [],
        orderBy: opts.orderBy ?? [],
        limit: opts.limit ?? null,
      },
      (_k, v) => (typeof v === "bigint" ? `${v.toString()}n` : v),
    );
  }

  getQuerySnapshot<T = Record<string, unknown>>(collection: string, opts: ReactiveQueryOptions = {}): ReactiveQueryState<T> {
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
        payload: (op === "delete" ? null : payload ?? {}) as ZdbValue,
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
          entry.serverRecords.delete(path);
        } else {
          const prev = entry.serverRecords.get(path);
          const merged =
            op === "patch" && prev && typeof prev.payload === "object" && prev.payload !== null
              ? { ...(prev.payload as Record<string, unknown>), ...(payload ?? {}) }
              : { ...(payload ?? {}) };
          entry.serverRecords.set(path, {
            path,
            revision: receipt.revision,
            generation: receipt.generation,
            deleted: false,
            payload: merged as ZdbValue,
          });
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
        loading: true,
        error: null,
        listeners: new Set(),
        cachedSnapshot: { items: [], loading: true, error: null, pendingCount: 0 },
        active: false,
      };
      this.queries.set(key, entry);
    }
    return entry;
  }

  private async startQuery(entry: QuerySubEntry, expectedGen: number): Promise<void> {
    await this.refreshQuery(entry, expectedGen);
    if (!entry.active || expectedGen !== this.authGeneration) return;

    if (entry.opts.realtime !== false && typeof this.transport.subscribe === "function") {
      try {
        const sub = await this.transport.subscribe(
          entry.collection,
          SubscriptionKind.DIRECT_COLLECTION,
          (ev: WatchEvent) => this.onWatchEvent(entry, ev, expectedGen),
        );
        if (!entry.active || expectedGen !== this.authGeneration) {
          void sub.unsubscribe().catch(() => {});
          return;
        }
        entry.unsubscribeWs = sub.unsubscribe;
      } catch {
        // Fallback: initial query result already rendered
      }
    }
  }

  private async refreshQuery(entry: QuerySubEntry, expectedGen: number): Promise<void> {
    try {
      const b = new ZdbBuilder(this.transport, entry.collection);
      for (const w of entry.opts.where ?? []) b.where(w.field, w.op, w.value);
      for (const ob of entry.opts.orderBy ?? []) b.orderBy(ob.field, ob.direction ?? "asc");
      if (entry.opts.limit != null) b.limit(entry.opts.limit);

      const res = await b.list();
      if (!entry.active || expectedGen !== this.authGeneration) return;
      entry.serverRecords.clear();
      for (const item of res.data) {
        if (!item.deleted) entry.serverRecords.set(item.path, item);
      }
      entry.loading = false;
      entry.error = null;
      this.recomputeSnapshot(entry);
    } catch (err) {
      if (!entry.active || expectedGen !== this.authGeneration) return;
      // Never retain prior records when a refresh fails (e.g., PERMISSION_DENIED after auth change)
      entry.serverRecords.clear();
      entry.loading = false;
      entry.error = err instanceof Error ? err : new Error(String(err));
      this.recomputeSnapshot(entry);
    }
  }

  private onWatchEvent(entry: QuerySubEntry, ev: WatchEvent, expectedGen: number): void {
    if (!entry.active || expectedGen !== this.authGeneration) return;
    if (ev.type === "resync") {
      void this.refreshQuery(entry, expectedGen);
      return;
    }
    if (ev.type === "snapshot" && ev.snapshot) {
      entry.serverRecords.clear();
      for (const rec of ev.snapshot) {
        if (!rec.deleted) entry.serverRecords.set(rec.path, rec);
      }
      this.recomputeSnapshot(entry);
      return;
    }
    if (ev.type === "delta" && ev.deltas) {
      for (const d of ev.deltas) {
        if (d.op === 2) {
          entry.serverRecords.delete(d.recordPath);
        } else {
          const prev = entry.serverRecords.get(d.recordPath);
          if (prev && d.revision < prev.revision) continue;
          entry.serverRecords.set(d.recordPath, {
            path: d.recordPath,
            revision: d.revision,
            generation: d.generation,
            deleted: false,
            payload: d.afterOrDelta,
          });
        }
      }
      this.recomputeSnapshot(entry);
    }
  }

  private recomputeAllSnapshots(): void {
    for (const entry of this.queries.values()) {
      this.recomputeSnapshot(entry);
    }
  }

  private recomputeSnapshot(entry: QuerySubEntry): void {
    const merged = new Map<string, { path: string; revision: bigint; generation: bigint; data: any; pending?: boolean }>();
    for (const [p, rec] of entry.serverRecords) {
      merged.set(p, { path: p, revision: rec.revision, generation: rec.generation, data: rec.payload });
    }

    let pendingCount = 0;
    for (const pm of this.pendingMutations.values()) {
      if (!pm.path.startsWith(entry.collection + "/")) continue;
      pendingCount++;
      if (pm.op === "delete") {
        merged.delete(pm.path);
      } else {
        const cur = merged.get(pm.path);
        const nextData =
          pm.op === "patch" && cur && typeof cur.data === "object" && cur.data !== null
            ? { ...cur.data, ...(pm.payload ?? {}) }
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

    let items = Array.from(merged.values());
    if (entry.opts.where && entry.opts.where.length > 0) {
      items = items.filter((item) => matchesWhereClauses(item.data, entry.opts.where!));
    }
    if (entry.opts.orderBy && entry.opts.orderBy.length > 0) {
      const orderBys = entry.opts.orderBy;
      items.sort((a, b) => {
        for (const ob of orderBys) {
          const mult = ob.direction === "desc" ? -1 : 1;
          const av = getNestedField(a.data, ob.field);
          const bv = getNestedField(b.data, ob.field);
          if (av === bv) continue;
          if (av == null) return -1 * mult;
          if (bv == null) return 1 * mult;
          if (av < bv) return -1 * mult;
          if (av > bv) return 1 * mult;
        }
        return a.path.localeCompare(b.path);
      });
    }

    entry.cachedSnapshot = {
      items: entry.opts.limit != null ? items.slice(0, entry.opts.limit) : items,
      loading: entry.loading,
      error: entry.error,
      pendingCount,
    };

    for (const fn of entry.listeners) fn();
  }
}

function getNestedField(obj: unknown, fieldPath: string): unknown {
  if (obj == null || typeof obj !== "object") return undefined;
  const parts = fieldPath.split(".");
  let cur: unknown = obj;
  for (const part of parts) {
    if (cur == null || typeof cur !== "object") return undefined;
    if (!Object.prototype.hasOwnProperty.call(cur, part)) return undefined;
    cur = (cur as Record<string, unknown>)[part];
  }
  return cur;
}

function isNumeric(v: unknown): v is number | bigint {
  return (typeof v === "number" && !Number.isNaN(v)) || typeof v === "bigint";
}

function compareOrderable(a: unknown, b: unknown): number | null {
  if (a == null || b == null) return null;
  if (isNumeric(a) && isNumeric(b)) {
    if (a < b) return -1;
    if (a > b) return 1;
    return 0;
  }
  if (typeof a === "string" && typeof b === "string") {
    if (a < b) return -1;
    if (a > b) return 1;
    return 0;
  }
  return null;
}

function valuesEqual(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (isNumeric(a) && isNumeric(b)) return a == b;
  return false;
}

function matchesWhereClauses(
  data: unknown,
  clauses: NonNullable<ReactiveQueryOptions["where"]>,
): boolean {
  for (const c of clauses) {
    const v = getNestedField(data, c.field);
    // ZDB SPEC §3.1: any comparison involving an absent (undefined) field evaluates to false.
    if (v === undefined) return false;
    switch (c.op) {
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
      case "array-contains":
        if (!Array.isArray(v) || !v.some((x) => valuesEqual(x, c.value))) return false;
        break;
      case "array-contains-any":
        if (!Array.isArray(v) || !Array.isArray(c.value) || !c.value.some((x) => v.some((y) => valuesEqual(y, x)))) return false;
        break;
      case "prefix":
        if (typeof v !== "string" || typeof c.value !== "string" || !v.startsWith(c.value)) return false;
        break;
      default:
        break;
    }
  }
  return true;
}
