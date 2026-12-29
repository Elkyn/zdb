# `@zdb/react`

React 18/19 hooks and optimistic reactive store for [ZDB](https://ludoviclafole.github.io/zdb/). Built on `useSyncExternalStore` with 0 ms optimistic writes, automatic rollback on rejection, live WebSocket synchronization, and seamless support for both online (`ZdbClient`) and offline-first (`OfflineZdbClient`) transports.

- **Documentation**: https://ludoviclafole.github.io/zdb/
- **Repository**: https://github.com/ludoviclafole/zdb
- **Peer Dependencies**: `@zdb/sdk ^0.1.0`, `react >= 18.0.0`

## Install

```bash
npm install @zdb/react @zdb/sdk react
```

## Quickstart

Wrap your component tree with `<ZdbProvider client={db}>` and read live collections or documents with `useZdbQuery`, `useZdbDoc`, `useZdbMutation`, and `useZdbConnectionState`.

```tsx
import { ZdbClient } from "@zdb/sdk";
import {
  ZdbProvider,
  useZdbConnectionState,
  useZdbDoc,
  useZdbMutation,
  useZdbQuery,
} from "@zdb/react";

interface Task {
  title: string;
  status: "todo" | "done";
  priority: number;
}

const client = new ZdbClient({ url: "ws://127.0.0.1:8080/ws" });
void client.connect();

export function App() {
  return (
    <ZdbProvider client={client}>
      <TaskList />
    </ZdbProvider>
  );
}

function TaskList() {
  const connectionState = useZdbConnectionState();
  const { items, loading, error, subError, pendingCount } = useZdbQuery<Task>("/tasks", {
    where: [{ field: "status", op: "==", value: "todo" }],
    orderBy: [{ field: "priority", direction: "asc" }],
    limit: 50,
  });
  const { set, patch, remove } = useZdbMutation();

  if (loading) return <p>Loading...</p>;
  if (error) return <p>Query error: {error.message}</p>;

  return (
    <section>
      <header>
        Status: {connectionState} (pending writes: {pendingCount})
        {subError ? ` — live watch error: ${subError.message}` : null}
      </header>

      <button
        onClick={() =>
          void set(`/tasks/${crypto.randomUUID()}`, {
            title: "New task",
            status: "todo",
            priority: 1,
          })
        }
      >
        Add Task
      </button>

      <ul>
        {items.map((item) => (
          <li key={item.path}>
            {item.data.title} {item.pending ? "(saving...)" : ""}
            <button onClick={() => void patch(item.path, { status: "done" })}>Done</button>
            <button onClick={() => void remove(item.path)}>Delete</button>
          </li>
        ))}
      </ul>
    </section>
  );
}

function TaskDetail({ id }: { id: string }) {
  const { data, loading, pending } = useZdbDoc<Task>(`/tasks/${id}`);
  if (loading) return <p>Loading...</p>;
  if (!data) return <p>Not found</p>;
  return <h2>{data.title} {pending ? "(syncing...)" : ""}</h2>;
}
```

## Offline-First Usage

Pass an `OfflineZdbClient` from `@zdb/sdk/offline` directly to `<ZdbProvider>` — all hooks work identically with local persistence and background outbox replay:

```tsx
import { OfflineZdbClient } from "@zdb/sdk/offline";
import { ZdbProvider } from "@zdb/react";

const offline = new OfflineZdbClient({ url: "ws://127.0.0.1:8080/ws" });
void offline.init();

export function OfflineApp({ children }: { children: React.ReactNode }) {
  return <ZdbProvider client={offline}>{children}</ZdbProvider>;
}
```

## Direct Store Access (`@zdb/react/store`)

`ZdbReactiveStore` is framework-agnostic and can also be used directly in unit tests or non-React state containers:

```ts
import { ZdbReactiveStore } from "@zdb/react/store";

const store = new ZdbReactiveStore(client);
const unsub = store.subscribeQuery("/tasks", { limit: 20 }, () => {
  const snap = store.getQuerySnapshot("/tasks", { limit: 20 });
  console.log(snap.items);
});
```

## Build & Test

From the repository root (after `zig build server`):

```bash
# Build standalone ESM + declarations into dist/ (rewrites @zdb/sdk imports)
npm --prefix sdks/react run build

# Run the React SDK test suite
node --test sdks/react/test/*.test.ts

# Or inside sdks/react/
cd sdks/react && npm test
```

## License

Apache-2.0 — see [LICENSE](./LICENSE).
