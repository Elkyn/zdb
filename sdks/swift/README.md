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
    .package(path: "../hemefox/sdks/swift"),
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

### Open a local database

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

### Embedded authentication

For signed identities, set `allowAnonymous` to `false` and configure `jwtHs256Secret`, `jwtIssuer` and `jwtAudience` when opening the database. Keep the signing key on a trusted host. Use the remote client on untrusted devices.

`ZdbEmbeddedEngine.authenticate` validates the token before returning the subject. The engine checks the token on every subsequent operation. After a failed authentication, reads and writes stay blocked until authentication succeeds. Local code can pass `authContext` directly to a single operation. Without a signing key, the engine accepts JSON identities from the calling process. Reserve that mode for trusted callers.

### Connect over WebSocket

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

`OfflineStore` uses automatic boundaries by default. The path `/tasks/t1` identifies a record in partition `tasks`. The path `/tasks/t1/title` identifies one of its fields. Configure `boundaries.addRule` for custom partitions before caching data.

With a storage directory, the SDK persists cached records, pending writes and checkpoints in `zdb_offline_state.json`. Pending changes are visible immediately in local reads. When the user, tenant or endpoint changes, the client isolates the previous outbox and clears the corresponding cached data. A store bound to an identity stays locked on reopen until the caller supplies that identity.

### Recover a disconnected client

Call `reconnect` after restoring connectivity. The client flushes queued writes and resumes each partition from its last saved revision and ordinal. Check `report.incomplete` before treating the local view as current. Call `reconnect` again after a transient failure or when the page limit leaves work pending.

An empty authenticated [change pull](../../docs/STORAGE.md#resuming-a-change-pull) requires a fresh snapshot. The client loads the watched query pages first. It then reads each live cached path or watched path missing from those full records. Projections and counts cannot satisfy a document read. With P query pages and N uncovered paths, expect P + N reads. The remote client runs up to eight exact reads concurrently. A custom transport can opt in by implementing `ConcurrentQueryTransport`. This also applies to an idle reconnect.

The client requests record generations on change pulls. If a cached record has generation zero, read the record from the server before using a generation precondition. The server can supply the generation even when the change is the first one this device has seen.

On a database restore the SDK saves the new epoch, the affected partition IDs and the live paths it must recover in a single file replacement. Old payloads and cursors are discarded. If a pull fails, reopen the same store and call `reconnect()`. No partition list is needed. The SDK removes each recovery entry when it saves a complete journal replay or a complete snapshot.

Records and the checkpoint are saved together. In the same database epoch, the checkpoint advances only if the earliest completed snapshot is newer. A masked empty page has revision zero and leaves the old revision and ordinal intact. A failed fetch keeps the previous view for retry. An explicit permission denial clears the partition and returns an error.

Check `report.cursorExpired` for a journal position older than the retention window. This also triggers a refresh. If no newer position is visible the next connection may need another refresh. `report.epochReset` indicates a change of database epoch.

Inspect `pendingConflicts()` before retrying a rejected write. A receipt can expire after the original write committed. Repeating an increment with a new mutation ID can apply it twice.

## Testing

Run both commands from the repository root. The test script checks that Swift Testing ran a nonempty suite.

```bash
scripts/build.sh bindings
scripts/test_swift.sh
```

The suite covers binary encoding, `Codable`, embedded reads and writes, subscriptions, offline identities and reconnects.

## License

Apache-2.0 — see [LICENSE](../../LICENSE).
