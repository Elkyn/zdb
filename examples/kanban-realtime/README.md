# ZDB Realtime Offline-First Kanban Demo

Demonstrates the complete ZDB developer workflow:
1. **Declarative schema** in [`zdb.json`](./zdb.json) (dynamic custom boundary `/workspaces/$wsId/tasks/$taskId` + secondary index `tasks_priority_asc`).
2. **CLI apply** via [`cli/zdb.mjs`](../../cli/zdb.mjs).
3. **Blazing-fast queries** with live `EXPLAIN` microsecond latency readout.
4. **Offline / Airplane mode** with 0ms optimistic local overlay + persistent outbox + automatic reconnect flush.
5. **Embedded ZDB Studio** available directly at `/studio`.

## Run in 1 command

```bash
zig build server
node examples/kanban-realtime/server.mjs
```

Then open:
- Kanban Board: `http://127.0.0.1:3000`
- ZDB Studio: `http://127.0.0.1:3000/studio`
