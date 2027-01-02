# Hemefox Kotlin SDK

Use `ZdbClient` for local or remote access from the JVM. The `dev.zdb` package includes typed collections, a persistent offline store and `Flow` subscriptions. Embedded clients load a JNI library built against the native engine.

## Build the JNI library

Use JDK 17, Gradle 8, Blood 0.0.28, Clang and Node.js. Run these commands from the repository root.

```bash
scripts/build.sh bindings
cd sdks/kotlin
gradle compileZdbJni
```

Gradle links `../../build/lib/libzdb.a` into `build/native-lib/libzdb_jni.dylib` on macOS or `build/native-lib/libzdb_jni.so` on Linux. It sets `java.library.path` for tests. To use the SDK in another local project, run `gradle publishToMavenLocal` and depend on `dev.zdb:zdb-kotlin:0.1.0`. Set `java.library.path` to the directory containing the JNI library.

## Quickstart

### Embedded Local Engine (JNI -> `libzdb`)

```kotlin
import dev.zdb.*
import java.io.File

ZdbClient.openEmbedded(
    dataDir = "./hemefox_kotlin_data",
    offlineDir = File("./hemefox_kotlin_offline")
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
            token = System.getenv("HEMEFOX_TOKEN")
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

## Offline storage

Reconnect saves the revision and ordinal together. An empty authenticated pull can mean that changes are outside the reader’s scope. When the server requests a snapshot, the SDK refreshes the authorized view before resuming. See [change pulls](../../docs/STORAGE.md#resuming-a-change-pull).

`OfflineStore` defaults to `BoundaryRegistry.autoRegistry()`.

- Even-depth paths are document records (`/tasks/t1`, `/orgs/acme/tasks/t1`) partitioned by root segment (`"tasks"`, `"orgs"`).
- Odd-depth paths `>= 3` segments address document field subpaths (`/orgs/acme/tasks/t1/title` -> document `/orgs/acme/tasks/t1`, subpath `"title"`).
- Custom partition/bucketing rules can be registered opt-in with `boundaries.addRule(...)`.

Key offline capabilities:

- **Durable binary snapshot & outbox** (`zdb_offline_state.bin`) with local reads that include pending changes.
- **Identity isolation**: unauthenticated reopens stay locked; account/tenant/endpoint changes wipe cached records and quarantine prior outbox entries (`store.quarantinedOutbox()`).
- **Mid-revision `(revision, ordinal)` crash-resume & conflict resolver**: `client.reconnect(...)` tracks unsigned 32-bit ordinals safely as `Long`, invokes `onConflict` (`ctx.retryWith(...)` / `ctx.discard()`), and durably retains unresolved conflicts in `client.pendingConflicts()`.
- **Unified wire codec**: `WireCodec` exposes the Hemefox v1 binary framing, value, query, mutation, subscription, sync-pull, and admin-index codec surface (`ZdbWireCodec` delegates to `WireCodec` for backwards compatibility).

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

After building the native library, run the Kotlin suite and the C smoke test from `sdks/kotlin`.

```bash
gradle test
mkdir -p build
clang -O2 -Wall -Wextra -Werror \
  -I../../ffi/include -Isrc/test/c/jni_stub \
  src/main/c/zdb_jni.c src/test/c/zdb_jni_test.c \
  ../../build/lib/libzdb.a -lm -lpthread -ldl -o build/jni-test
build/jni-test
```

## License

Apache-2.0 — see [LICENSE](../../LICENSE).
