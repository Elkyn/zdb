# Hemefox Swift SDK

Use `ZdbClient` to open a local database, or `ZdbRemoteClient` to connect over WebSocket. The Swift module is `ZDB`. It exposes `Codable` values and `AsyncSequence` subscriptions.

## Build the native library

Use a local checkout with Blood 0.0.28, a C compiler and Node.js. The tests require Swift Testing. The package declares macOS 14 and iOS 16 as minimum platforms. The command here builds a host archive for macOS. A device build needs a separate archive for its target.

Run this from the repository root.

```bash
scripts/build.sh bindings
```

SwiftPM links `build/lib/libzdb.a` and uses `ffi/include`. The package uses `unsafeFlags` to find these files, so add it by local path.

## Add a local SwiftPM dependency

```swift
// Package.swift
dependencies: [
    .package(path: "../zdb/sdks/swift"),
],
targets: [
    .target(
        name: "MyApp",
        dependencies: [
            .product(name: "ZDB", package: "swift"),
        ]
    ),
]
```

---

## Quickstart

### Embedded Local Engine (`libzdb` via C-ABI)

```swift
import Foundation
import ZDB

struct TaskItem: Codable, Sendable, Equatable {
    let title: String
    let done: Bool
    let createdAt: Date
}

let db = try ZdbClient.openEmbedded(
    dataDir: "./hemefox_swift_data",
    offlineDir: URL(fileURLWithPath: "./hemefox_swift_offline")
)

// Typed Codable collection (native Date -> timestamp, Data -> bytes, ZdbRef -> reference)
let tasks = db.collection(path: "/tasks", as: TaskItem.self)
_ = try await tasks.set(
    id: "t1",
    value: TaskItem(title: "Ship Swift SDK", done: false, createdAt: Date())
)

let fetched: TaskItem? = try await tasks.get(id: "t1")

// Raw fluent query & subpath mutation
_ = try await db.at("/tasks/t1/done").set(.bool(true))
let allTasks = try await db.at("/tasks").list()
```

### Remote Real-Time WebSocket Client

```swift
import Foundation
import ZDB

let remote = ZdbRemoteClient(
    clientId: "ios-app-1",
    reconnectPolicy: ZdbReconnectPolicy(enabled: true)
)
defer { remote.close() }

// Connect to the WebSocket endpoint (`/v1/ws` is also accepted)
try await remote.connect(url: "ws://127.0.0.1:7654/ws", token: ProcessInfo.processInfo.environment["HEMEFOX_TOKEN"])

// Live AsyncSequence deltas with automatic reconnect & cursor resumption
for try await event in remote.watch(path: "/tasks", kind: .directCollection) {
    print(event.op, event.recordPath, event.revision)
}
```

---

## Offline storage

Reconnect saves the revision and ordinal together. An empty authenticated pull can mean that changes are outside the reader’s scope. When the server requests a snapshot, the SDK refreshes the authorized view before resuming. See [change pulls](../../docs/STORAGE.md#resuming-a-change-pull).

`OfflineStore` is enabled automatically by `ZdbClient` and defaults to `BoundaryRegistry.autoRegistry()`.

- Even-depth paths are document records (`/tasks/t1`, `/orgs/acme/tasks/t1`) partitioned by root segment (`"tasks"`, `"orgs"`).
- Odd-depth paths `>= 3` segments address document field subpaths (`/orgs/acme/tasks/t1/title` -> document `/orgs/acme/tasks/t1`, subpath `"title"`).
- Opt-in custom rules (e.g., per-org sharding or FNV-1a bucketing) can be added via `boundaries.addRule(...)`.

Key offline guarantees:

- **Pending writes**: writes while offline (`client.setOnline(false)`) persist to `zdb_offline_state.json` and immediately overlay local reads (`ResultSource.cache`, `pendingWrites == true`).
- **Identity isolation**: switching authenticated users, tenants, or endpoints automatically locks unauthenticated reopens, wipes cached data, and quarantines prior outbox entries (`store.quarantinedOutbox()`).
- **Mid-revision crash-resume & conflict resolution**: `client.reconnect(...)` checkpoints `(revision, ordinal)` per page and invokes your `onConflict` resolver (`.retryWith(...)` / `.discard`) or durably retains unresolved conflicts in `client.pendingConflicts()`.

```swift
let store = try OfflineStore(
    storageDir: FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        .appendingPathComponent("zdb_offline")
)

let client = try ZdbClient(
    transport: remote,
    store: store,
    endpoint: "ws://127.0.0.1:7654/ws",
    onConflict: { ctx in
        if ctx.code == .receiptExpired {
            return .retryWith(ctx.localValue)
        }
        return .discard
    }
)

let report = try await client.reconnect(partitions: ["tasks"])
```

---

## Testing

Run both commands from the repository root. The test script checks that Swift Testing ran a nonempty suite.

```bash
scripts/build.sh bindings
scripts/test_swift.sh
```

The suite covers binary encoding, `Codable`, embedded reads and writes, subscriptions, offline identities and reconnects.

## License

Apache-2.0 — see [LICENSE](../../LICENSE).
