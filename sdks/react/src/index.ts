import React, { createContext, useCallback, useContext, useEffect, useMemo, useSyncExternalStore } from "react";
import type { ZdbTransport } from "../../typescript/src/builder.ts";
import type { MutationReceipt } from "../../typescript/src/types.ts";
import {
  ZdbReactiveStore,
  type ReactiveDocState,
  type ReactiveQueryOptions,
  type ReactiveQueryState,
} from "./store.ts";

export { ZdbReactiveStore, type ReactiveDocState, type ReactiveQueryOptions, type ReactiveQueryState };

const ZdbStoreContext = createContext<ZdbReactiveStore | null>(null);

export interface ZdbProviderProps {
  client: ZdbTransport;
  children?: React.ReactNode;
}

export function ZdbProvider({ client, children }: ZdbProviderProps): React.ReactElement {
  const store = useMemo(() => new ZdbReactiveStore(client), [client]);
  useEffect(() => () => store.dispose(), [store]);
  return React.createElement(ZdbStoreContext.Provider, { value: store }, children);
}

export function useZdbStore(): ZdbReactiveStore {
  const store = useContext(ZdbStoreContext);
  if (!store) {
    throw new Error("useZdbStore() must be called inside a <ZdbProvider client={...}>");
  }
  return store;
}

export function useZdbQuery<T = Record<string, unknown>>(
  collection: string,
  opts: ReactiveQueryOptions = {},
): ReactiveQueryState<T> {
  const store = useZdbStore();
  const stableKey = store.queryKey(collection, opts);
  const stableOpts = useMemo(() => opts, [stableKey]);

  const subscribe = useCallback(
    (onStoreChange: () => void) => store.subscribeQuery(collection, stableOpts, onStoreChange),
    [store, collection, stableOpts],
  );
  const getSnapshot = useCallback(
    () => store.getQuerySnapshot<T>(collection, stableOpts),
    [store, collection, stableOpts],
  );

  return useSyncExternalStore(subscribe, getSnapshot, getSnapshot);
}

export function useZdbDoc<T = Record<string, unknown>>(path: string): ReactiveDocState<T> {
  const lastSlash = path.lastIndexOf("/");
  const collection = lastSlash > 0 ? path.slice(0, lastSlash) : "/";
  const q = useZdbQuery<T>(collection, { realtime: true });
  const match = q.items.find((it) => it.path === path);
  return {
    data: match ? match.data : null,
    revision: match ? match.revision : 0n,
    loading: q.loading,
    error: q.error,
    pending: Boolean(match?.pending),
  };
}

export function useZdbMutation() {
  const store = useZdbStore();
  const set = useCallback(
    (path: string, payload: Record<string, unknown>): Promise<MutationReceipt> =>
      store.mutateOptimistic("set", path, payload),
    [store],
  );
  const patch = useCallback(
    (path: string, payload: Record<string, unknown>): Promise<MutationReceipt> =>
      store.mutateOptimistic("patch", path, payload),
    [store],
  );
  const remove = useCallback(
    (path: string): Promise<MutationReceipt> => store.mutateOptimistic("delete", path),
    [store],
  );
  return { set, patch, remove };
}
