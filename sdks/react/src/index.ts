import React, { createContext, useCallback, useContext, useEffect, useMemo, useSyncExternalStore } from "react";
import type { ZdbTransport } from "../../typescript/src/builder.ts";
import type { ConnectionState, MutationReceipt, ZdbValue } from "../../typescript/src/types.ts";
import {
  ZdbReactiveStore,
  type ReactiveAggregateOptions,
  type ReactiveDocOptions,
  type ReactiveDocState,
  type ReactiveFilterOp,
  type ReactiveQueryOptions,
  type ReactiveQueryState,
} from "./store.ts";

export {
  ZdbReactiveStore,
  type ReactiveAggregateOptions,
  type ReactiveDocOptions,
  type ReactiveDocState,
  type ReactiveFilterOp,
  type ReactiveQueryOptions,
  type ReactiveQueryState,
};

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

export function useZdbConnectionState(): ConnectionState {
  const store = useZdbStore();
  const subscribe = useCallback(
    (onStoreChange: () => void) => store.subscribeConnectionState(onStoreChange),
    [store],
  );
  const getSnapshot = useCallback(() => store.getConnectionState(), [store]);
  return useSyncExternalStore(subscribe, getSnapshot, getSnapshot);
}

export function useZdbQuery<T = ZdbValue>(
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

export function useZdbDoc<T = ZdbValue>(
  path: string,
  opts: ReactiveDocOptions = {},
): ReactiveDocState<T> {
  const store = useZdbStore();
  const stableKey = store.docKey(path, opts);
  const stableOpts = useMemo(() => opts, [stableKey]);

  const subscribe = useCallback(
    (onStoreChange: () => void) => store.subscribeDoc(path, stableOpts, onStoreChange),
    [store, path, stableOpts],
  );
  const getSnapshot = useCallback(
    () => store.getDocSnapshot<T>(path, stableOpts),
    [store, path, stableOpts],
  );

  return useSyncExternalStore(subscribe, getSnapshot, getSnapshot);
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

export {
  ZdbProvider as HemefoxProvider,
  type ZdbProviderProps as HemefoxProviderProps,
  ZdbReactiveStore as HemefoxReactiveStore,
  useZdbStore as useHemefoxStore,
  useZdbConnectionState as useHemefoxConnectionState,
  useZdbQuery as useHemefoxQuery,
  useZdbDoc as useHemefoxDoc,
  useZdbMutation as useHemefoxMutation,
};
