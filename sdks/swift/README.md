# ZDB Swift SDK

Native Swift SDK for [ZDB](https://github.com/ludoviclafole/zdb) — supporting both **embedded C-ABI storage** (`libzdb`) and **real-time binary WebSocket** connections (`ZdbRemoteClient`), with a durable **offline-first store**, optimistic overlays, lossless `Codable` mapping, and `AsyncSequence` live subscriptions.

> **Live Documentation**: [ludoviclafole.github.io/zdb](https://ludoviclafole.github.io/zdb/) · [Quickstart](https://ludoviclafole.github.io/zdb/docs.html#quickstart) · [Semantic Contract](https://ludoviclafole.github.io/zdb/specs/semantic-contract.html)

---

## Requirements & Monorepo Prerequisite

- **Platforms**: macOS 14+ / iOS 16+
- **Toolchain**: Swift 5.9+ (Xcode 15+ or macOS Command Line Tools)
- **Native Core (`v0.1.x`)**: Zig `0.17.1` to build `libzdb.a`

> **Note (`v0.1.x` local source checkout)**: `Package.swift` links the static archive at `../../zig-out/lib/libzdb.a` and headers at `../../ffi/include` using SwiftPM `.unsafeFlags`. Because SwiftPM restricts `.unsafeFlags` in remote versioned package dependencies, consume this package from a local monorepo checkout (via `.package(path: "../zdb/sdks/swift")`) after running `zig build c-abi`. Prebuilt `libzdb.xcframework` binary targets are planned for `v0.2`.

### 1. Build the Native C-ABI Library

From the ZDB repository root:

```bash
zig build c-abi
```

This produces `zig-out/lib/libzdb.a` and exposes headers in `ffi/include/zdb.h`.

### 2. Add as a Local SwiftPM Dependency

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
    dataDir: "/tmp/zdb_swift_data",
    offlineDir: URL(fileURLWithPath: "/tmp/zdb_swift_offline")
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
try await remote.connect(url: "ws://127.0.0.1:7654/ws", token: ProcessInfo.processInfo.environment["ZDB_TOKEN"])

// Live AsyncSequence deltas with automatic reconnect & cursor resumption
for try await event in remote.watch(path: "/tasks", kind: .directCollection) {
    print(event.op, event.recordPath, event.revision)
}
```

---

## Offline Store & Auto-Boundaries

`OfflineStore` is enabled automatically by `ZdbClient` and defaults to `BoundaryRegistry.autoRegistry()`, matching Zig `BoundaryRegistry.initAuto` and TypeScript `BoundaryRegistryTs.createAuto()`:

- Even-depth paths are document records (`/tasks/t1`, `/orgs/acme/tasks/t1`) partitioned by root segment (`"tasks"`, `"orgs"`).
- Odd-depth paths `>= 3` segments address document field subpaths (`/orgs/acme/tasks/t1/title` -> document `/orgs/acme/tasks/t1`, subpath `"title"`).
- Opt-in custom rules (e.g., per-org sharding or FNV-1a bucketing) can be added via `boundaries.addRule(...)`.

Key offline guarantees:

- **Durable outbox & 0 ms optimistic overlay**: writes while offline (`client.setOnline(false)`) persist to `zdb_offline_state.json` and immediately overlay local reads (`ResultSource.cache`, `pendingWrites == true`).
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

First ensure `zig-out/lib/libzdb.a` is built from the repository root, then run `swift test`:

```bash
# From repository root
zig build c-abi

# Run the Swift SDK test suite
cd sdks/swift
swift test
```

The test suite covers C-ABI value comparison & FNV-1a bucket parity, binary wire codec parity and hostile-input guards, `Codable` round-trips, auto-boundary resolution, embedded CRUD/indexes/RLS/transactions, offline outbox/overlay/identity-isolation/reconnect crash-resume, and WebSocket `ZdbRemoteClient` flows.

---

## License

Apache-2.0 — see [LICENSE](../../LICENSE).
