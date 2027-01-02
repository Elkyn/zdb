# Hemefox for React

Use the hooks with React 18 or 19. The provider accepts a connected WebSocket client or an offline client. Each query shares its subscription with components using the same query and options.

## Install from the checkout

Build and pack the [TypeScript client](../typescript/README.md) and the hooks from the repository root. Install the resulting local tarballs in your application with React as a peer dependency.

```sh
npm install --prefix sdks/typescript --no-package-lock
npm install --prefix sdks/react --no-package-lock --legacy-peer-deps
npm run prepublishOnly --prefix sdks/typescript
npm run prepublishOnly --prefix sdks/react
npm pack ./sdks/typescript
npm pack ./sdks/react
```

## Quickstart

Wrap your component tree with `<HemefoxProvider client={db}>` and read live collections or documents with `useHemefoxQuery`, `useHemefoxDoc`, `useHemefoxMutation`, and `useHemefoxConnectionState`.

```tsx
import { HemefoxClient } from "@hemefox/sdk";
import {
  HemefoxProvider,
  useHemefoxConnectionState,
  useHemefoxDoc,
  useHemefoxMutation,
  useHemefoxQuery,
} from "@hemefox/react";

interface Task {
  title: string;
  status: "todo" | "done";
  priority: number;
}

const client = new HemefoxClient({ url: "ws://127.0.0.1:7654/ws" });
void client.connect();

export function App() {
  return (
    <HemefoxProvider client={client}>
      <TaskList />
    </HemefoxProvider>
  );
}

function TaskList() {
  const connectionState = useHemefoxConnectionState();
  const { items, loading, error, subError, pendingCount } = useHemefoxQuery<Task>("/tasks", {
    where: [{ field: "status", op: "==", value: "todo" }],
    orderBy: [{ field: "priority", direction: "asc" }],
    limit: 50,
  });
  const { set, patch, remove } = useHemefoxMutation();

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
  const { data, loading, pending } = useHemefoxDoc<Task>(`/tasks/${id}`);
  if (loading) return <p>Loading...</p>;
  if (!data) return <p>Not found</p>;
  return <h2>{data.title} {pending ? "(syncing...)" : ""}</h2>;
}
```

## Offline writes

Pass an `OfflineHemefoxClient` from `@hemefox/sdk/offline` directly to `<HemefoxProvider>`. Initialize the client before mounting the provider. Local persistence and pending writes belong to the offline client.

```tsx
import { OfflineHemefoxClient } from "@hemefox/sdk/offline";
import { HemefoxProvider } from "@hemefox/react";

const offline = new OfflineHemefoxClient({ url: "ws://127.0.0.1:7654/ws" });
await offline.init();

export function OfflineApp({ children }: { children: React.ReactNode }) {
  return <HemefoxProvider client={offline}>{children}</HemefoxProvider>;
}
```

## Direct store access (`@hemefox/react/store`)

`HemefoxReactiveStore` exposes the same subscriptions outside React. Call the returned function to unsubscribe.

```ts
import { HemefoxReactiveStore } from "@hemefox/react/store";

const store = new HemefoxReactiveStore(client);
const unsub = store.subscribeQuery("/tasks", { limit: 20 }, () => {
  const snap = store.getQuerySnapshot("/tasks", { limit: 20 });
  console.log(snap.items);
});
```

## Test from the repository root

```sh
scripts/build.sh server
npm --prefix sdks/react run build
node --test sdks/react/test/*.test.ts
```
