# ZDB Kotlin SDK

Kotlin/JVM SDK (`dev.zdb:zdb-kotlin`) for [ZDB](https://github.com/ludoviclafole/zdb) — supporting both **embedded JNI/C-ABI storage** (`libzdb`) and **real-time binary WebSocket** connections (`ZdbRemoteClient`), with a durable **offline-first store**, optimistic overlays, `kotlinx.serialization` typed collections, and Kotlin `Flow` live subscriptions.

> **Live Documentation**: [ludoviclafole.github.io/zdb](https://ludoviclafole.github.io/zdb/) · [Quickstart](https://ludoviclafole.github.io/zdb/docs.html#quickstart) · [Semantic Contract](https://ludoviclafole.github.io/zdb/specs/semantic-contract.html)

---

## Requirements & Setup

- **JDK**: Java 17+ (`jvmToolchain(17)`)
- **Build**: Gradle 8+ (Kotlin `2.0.21`)
- **Native Core & JNI**: Zig `0.17.1` + `clang` (for embedded `ZdbEmbeddedEngine`)

### 1. Build the Native C-ABI Library

From the ZDB repository root:

```bash
zig build c-abi
```

This builds `zig-out/lib/libzdb.a` (and shared library) along with `ffi/include/zdb.h`.

### 2. Compile the JNI Bridge

From `sdks/kotlin/`:

```bash
gradle compileZdbJni
```

This compiles `src/main/c/zdb_jni.c` against `zig-out/lib/libzdb.a` into `build/native-lib/libzdb_jni.{dylib,so}` and automatically passes `-Djava.library.path` to `gradle test`.

### 3. Publish Locally (Optional)

`build.gradle.kts` includes `maven-publish` configured for `dev.zdb:zdb-kotlin:0.1.0`:

```bash
gradle publishToMavenLocal
```

---

## Quickstart

### Embedded Local Engine (JNI -> `libzdb`)

```kotlin
import dev.zdb.*
import java.io.File

ZdbClient.openEmbedded(
    dataDir = "/tmp/zdb_kotlin_data",
    offlineDir = File("/tmp/zdb_kotlin_offline")
).use { db ->
    // Write a document (auto-boundary maps /tasks/t1 -> partition "tasks")
    db.at("/tasks/t1").set(
        ZdbValue.ObjectVal(
            mapOf(
                "title" to ZdbValue.Str("Ship Kotlin SDK"),
                "likes" to ZdbValue.Int64(10L)
            )
        )
    )

    // Atomic subpath increment & patch
    db.at("/tasks/t1/likes").increment(1L)
    db.at("/tasks/t1").patch(mapOf("done" to ZdbValue.Bool(false)))

    val record = db.at("/tasks/t1").get()
    println("source=${record.source} data=${record.data}")
}
```

### Remote Real-Time WebSocket Client & Typed Collections

```kotlin
import dev.zdb.*
import kotlinx.coroutines.flow.collect
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.Serializable

@Serializable
data class TaskItem(val title: String, val done: Boolean)

fun main() = runBlocking {
    ZdbRemoteClient(
        defaultClientId = "jvm-app-1",
        reconnectPolicy = ReconnectPolicy(enabled = true)
    ).use { remote ->
        remote.connect(
            url = "ws://127.0.0.1:7654/ws", // "/v1/ws" is also accepted
            token = System.getenv("ZDB_TOKEN")
        )

        // Typed kotlinx.serialization collection
        val tasks = remote.collection("/tasks", TaskItem.serializer())
        tasks.set("t1", TaskItem(title = "Hello ZDB", done = false))
        val item: TaskItem? = tasks.get("t1")
        println(item)

        // Real-time Kotlin Flow subscription with auto-reconnect & cursor resume
        remote.watchFlow("/tasks", SubscriptionKind.DIRECT_COLLECTION).collect { event ->
            println("${event.op} ${event.recordPath} @ rev=${event.revision}")
        }
    }
}
```

---

## Offline Store & Auto-Boundaries

`OfflineStore` defaults to `BoundaryRegistry.autoRegistry()`, matching Zig `BoundaryRegistry.initAuto`, TypeScript `BoundaryRegistryTs.createAuto()`, and Swift `BoundaryRegistry.autoRegistry()`:

- Even-depth paths are document records (`/tasks/t1`, `/orgs/acme/tasks/t1`) partitioned by root segment (`"tasks"`, `"orgs"`).
- Odd-depth paths `>= 3` segments address document field subpaths (`/orgs/acme/tasks/t1/title` -> document `/orgs/acme/tasks/t1`, subpath `"title"`).
- Custom partition/bucketing rules can be registered opt-in with `boundaries.addRule(...)`.

Key offline capabilities:

- **Durable binary snapshot & outbox** (`zdb_offline_state.bin`) with 0 ms local optimistic overlay reads.
- **Identity isolation**: unauthenticated reopens stay locked; account/tenant/endpoint changes wipe cached records and quarantine prior outbox entries (`store.quarantinedOutbox()`).
- **Mid-revision `(revision, ordinal)` crash-resume & conflict resolver**: `client.reconnect(...)` tracks unsigned 32-bit ordinals safely as `Long`, invokes `onConflict` (`ctx.retryWith(...)` / `ctx.discard()`), and durably retains unresolved conflicts in `client.pendingConflicts()`.
- **Unified wire codec**: `WireCodec` exposes the complete ZDB v1 binary framing, value, query, mutation, subscription, sync-pull, and admin-index codec surface (`ZdbWireCodec` delegates to `WireCodec` for backwards compatibility).

```kotlin
val store = OfflineStore(storageDir = File("./zdb_offline"))
val client = ZdbClient(
    transport = transport,
    store = store,
    endpoint = "ws://127.0.0.1:7654/ws",
    onConflict = { ctx ->
        if (ctx.status == ZdbStatus.RECEIPT_EXPIRED) {
            ctx.retryWith(ctx.localValue)
        } else {
            ctx.discard()
        }
    }
)
val report = client.reconnect(partitions = listOf("tasks"))
```

---

## Testing

### Full Gradle Test Suite (JNI + Kotlin Unit & Integration Tests)

```bash
# 1. From repository root: build libzdb
zig build c-abi

# 2. From sdks/kotlin: compile JNI bridge & run JUnit 5 suite
cd sdks/kotlin
gradle test
```

### Standalone C JNI Smoke Test (No Gradle/JDK Headers Required)

You can also validate `src/main/c/zdb_jni.c` directly against `zig-out/lib/libzdb.a` using the bundled JNI stub harness:

```bash
clang -O2 -Wall -Wextra -Werror \
  -I../../ffi/include -Isrc/test/c/jni_stub \
  src/main/c/zdb_jni.c src/test/c/zdb_jni_test.c \
  ../../zig-out/lib/libzdb.a -o /tmp/zdb_jni_test && /tmp/zdb_jni_test
```

---

## License

Apache-2.0 — see [LICENSE](../../LICENSE).
