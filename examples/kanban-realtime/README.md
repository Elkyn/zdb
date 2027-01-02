# Hemefox Kanban

This example uses a Hemefox collection at `/boards/main/cards`. The [TypeScript SDK](../../sdks/typescript/README.md) subscribes to the board, stores pending edits in IndexedDB and sends them when the connection returns.

## Start the board

Use Blood 0.0.28 and Node.js 22.18 or newer. From the repository root, run the following commands.

```sh
scripts/build.sh server
node examples/kanban-realtime/server.mjs
```

Open [the board](http://127.0.0.1:3000) in two browser profiles. The launcher starts a development server on port 7654, creates the indexes and adds sample cards to an empty board. [Studio](http://127.0.0.1:3000/studio) uses the same database. Keep the anonymous development instance on loopback.

1. Create a card in one window and look for it in the other.
2. Select **Go Offline** in the first window. Edit the card and check the pending count. The other window still shows the committed version.
3. Reconnect. The first window sends queued changes, and the second receives them through its subscription.

## Use different ports

```sh
node examples/kanban-realtime/server.mjs --port 3100 --hemefox-port 7754 --data-dir ./hemefox_data/board
```

Visit `http://127.0.0.1:3100`. The launcher passes that origin to its server. Set `HEMEFOX_SERVER_BIN` to use a different binary. To connect to a separate local development instance, pass `--hemefox-url http://127.0.0.1:7754`. Start that instance with `--allowed-origins=http://127.0.0.1:3100` if the board runs on port 3100. Use a dedicated directory since the example creates indexes and writes data.
