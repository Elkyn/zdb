# ZDB Realtime Offline-First Kanban Demo

Flagship example demonstrating the real `@zdb/sdk` developer experience with zero build step and zero HTTP polling:

1. **Strongly typed collections** (`kanban-db.ts` -> `db.collection<KanbanCard>("/boards/main/cards")`).
2. **Auto-index provisioning** via `client.ensureIndex(...)` and `withAutoIndex(...)` (catches `ErrorCode.INDEX_REQUIRED` and automatically creates `err.suggestedIndex`).
3. **Native WebSocket live queries** via `.where(...).orderBy(...).watch(...)` — instant cross-tab updates with **no polling**.
4. **Offline-first optimistic UX** powered by `OfflineZdbClient` (IndexedDB cache + persistent outbox + 0ms RAM reactive overlay + automatic reconnect flush & delta sync).
5. **Live telemetry** — real-time `connectionState` indicator (`connected` / `reconnecting` / `offline`), outbox queue counter, and live `EXPLAIN` query plan readout.
6. **Embedded ZDB Studio** proxied directly at `/studio`.

## Quickstart (1 command)

Requires Node.js >= 22 (native TypeScript stripping) and a built `zdb-server` binary:

```bash
zig build server
node examples/kanban-realtime/server.mjs
```

`server.mjs` automatically starts `zdb-server --dev`, provisions indexes & starter cards through `ZdbClient` over WebSocket, proxies `/ws` and `/studio`, and serves the Kanban app.

Then open:
- **Kanban Board**: `http://127.0.0.1:3000` (open in two tabs to watch real-time WebSocket deltas!)
- **ZDB Studio**: `http://127.0.0.1:3000/studio`

## Connect to an existing `zdb-server --dev`

If you already have `zdb-server --dev` running in another terminal:

```bash
# Terminal 1
./zig-out/bin/zdb-server --dev

# Terminal 2
ZDB_URL=http://127.0.0.1:7654 node examples/kanban-realtime/server.mjs
```

### Environment variables / flags

| Option | Env var | Default | Description |
| --- | --- | --- | --- |
| `--port` | `WEB_PORT` | `3000` | HTTP/WebSocket port for the Kanban web server |
| `--zdb-port` | `ZDB_PORT` | `7654` | Port for auto-spawned `zdb-server --dev` |
| `--zdb-url` | `ZDB_URL` | *(auto-spawn)* | Attach to an already-running `zdb-server` |
| `--data-dir` | `ZDB_DATA_DIR` | `./.zdb_kanban_data` | Data directory when auto-spawning `zdb-server --dev` |

## Try the Offline-First Flow

1. Open `http://127.0.0.1:3000` in two browser tabs.
2. Drag a card between **Todo**, **Doing**, and **Done** in Tab 1 — Tab 2 updates immediately over ZDB's native WebSocket wire protocol.
3. Click **✈ Go Offline** in Tab 1, then create, edit, and drag cards. Notice the 0ms optimistic updates, dashed `queued offline` card badges, and the `outbox` counter.
4. Click **🌐 Reconnect & Sync** — `OfflineZdbClient.reconnect()` flushes the IndexedDB outbox idempotently, pulls server deltas, and syncs both tabs.
