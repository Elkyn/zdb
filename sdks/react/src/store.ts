import { ZdbBuilder, type WatchEvent, type ZdbTransport } from "../../typescript/src/builder.ts";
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

  constructor(transport: ZdbTransport) {
    this.transport = transport;
  }

  queryKey(collection: string, opts: ReactiveQueryOptions = {}): string {
    return JSON.stringify({ collection, ...opts });
  }

  getQuerySnapshot<T = Record<string, unknown>>(collection: string, opts: ReactiveQueryOptions = {}): ReactiveQueryState<T> {
    const entry = this.getOrCreateQuery(collection, opts);
    return entry.cachedSnapshot as ReactiveQueryState<T>;
  }

  subscribeQuery(collection: string, opts: ReactiveQueryOptions, listener: () => void): () => void {
    const entry = this.getOrCreateQuery(collection, opts);
    entry.listeners.add(listener);
    if (!entry.active) {
      entry.active = true;
      void this.startQuery(entry);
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
      this.recomputeAllSnapshots();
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

  private async startQuery(entry: QuerySubEntry): Promise<void> {
    await this.refreshQuery(entry);
    if (!entry.active) return;

    if (entry.opts.realtime !== false && typeof this.transport.subscribe === "function") {
      try {
        const sub = await this.transport.subscribe(
          entry.collection,
          SubscriptionKind.DIRECT_COLLECTION,
          (ev: WatchEvent) => this.onWatchEvent(entry, ev),
        );
        if (!entry.active) {
          void sub.unsubscribe().catch(() => {});
          return;
        }
        entry.unsubscribeWs = sub.unsubscribe;
      } catch {
        // Fallback: initial query result already rendered
      }
    }
  }

  private async refreshQuery(entry: QuerySubEntry): Promise<void> {
    try {
      const b = new ZdbBuilder(this.transport, entry.collection);
      for (const w of entry.opts.where ?? []) b.where(w.field, w.op, w.value);
      for (const ob of entry.opts.orderBy ?? []) b.orderBy(ob.field, ob.direction ?? "asc");
      if (entry.opts.limit != null) b.limit(entry.opts.limit);

      const res = await b.get();
      if (!entry.active) return;
      entry.serverRecords.clear();
      for (const item of res.items) {
        if (!item.deleted) entry.serverRecords.set(item.path, item);
      }
      entry.loading = false;
      entry.error = null;
      this.recomputeSnapshot(entry);
    } catch (err) {
      if (!entry.active) return;
      entry.loading = false;
      entry.error = err instanceof Error ? err : new Error(String(err));
      this.recomputeSnapshot(entry);
    }
  }

  private onWatchEvent(entry: QuerySubEntry, ev: WatchEvent): void {
    if (!entry.active) return;
    if (ev.type === "resync") {
      void this.refreshQuery(entry);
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
          const nextPayload =
            d.op === 1 && prev && typeof prev.payload === "object" && prev.payload !== null && typeof d.afterOrDelta === "object" && d.afterOrDelta !== null
              ? { ...(prev.payload as Record<string, unknown>), ...(d.afterOrDelta as Record<string, unknown>) }
              : d.afterOrDelta;
          entry.serverRecords.set(d.recordPath, {
            path: d.recordPath,
            revision: d.revision,
            generation: d.generation,
            deleted: false,
            payload: nextPayload,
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

    const items = Array.from(merged.values());
    if (entry.opts.orderBy && entry.opts.orderBy.length > 0) {
      const ob = entry.opts.orderBy[0];
      const mult = ob.direction === "desc" ? -1 : 1;
      items.sort((a, b) => {
        const av = a.data?.[ob.field];
        const bv = b.data?.[ob.field];
        if (av === bv) return a.path.localeCompare(b.path);
        if (av == null) return -1 * mult;
        if (bv == null) return 1 * mult;
        return (av < bv ? -1 : 1) * mult;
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
