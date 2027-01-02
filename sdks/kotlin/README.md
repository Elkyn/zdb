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

### Open a local database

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

### Embedded authentication

For signed identities, set `allowAnonymous` to `false` and configure `jwtHs256Secret`, `jwtIssuer` and `jwtAudience` when opening the database. Keep the signing key on a trusted host. Use the remote client on untrusted devices.

`ZdbEmbeddedEngine.authenticate` validates the token before returning the subject. The engine checks the token on every subsequent operation. After a failed authentication, reads and writes stay blocked until authentication succeeds. Local code can pass `authContext` directly to a single operation. Without a signing key, the engine accepts JSON identities from the calling process. Reserve that mode for trusted callers.

### Connect over WebSocket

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

`OfflineStore` uses automatic boundaries by default. The path `/tasks/t1` identifies a record in partition `tasks`. The path `/tasks/t1/title` identifies one of its fields. Configure `boundaries.addRule` for custom partitions before caching data.

With a storage directory, the SDK persists cached records, pending writes and checkpoints in `zdb_offline_state.bin`. Pending changes are visible immediately in local reads. When the user, tenant or endpoint changes, the client isolates the previous outbox and clears the corresponding cached data. A store bound to an identity stays locked on reopen until the caller supplies that identity.

### Recover a disconnected client

For an embedded journal read, pass `-1L` as the revision to start at the beginning. The engine ignores the ordinal with this revision. Other revisions and expected epochs must be nonnegative. The ordinal is an unsigned 32-bit value, with `null` or `0xFFFFFFFFL` denoting a completed revision.

Call `reconnect` after restoring connectivity. The client flushes queued writes and resumes each partition from its last saved revision and ordinal. Check `report.incomplete` before treating the local view as current. Call `reconnect` again after a transient failure or when the page limit leaves work pending.

An empty authenticated [change pull](../../docs/STORAGE.md#resuming-a-change-pull) requires a fresh snapshot. The client loads the watched query pages first. It then reads each live cached path or watched path missing from those full records. Projections and counts cannot satisfy a document read. With P query pages and N uncovered paths, expect P + N reads. The remote client runs up to eight exact reads concurrently. A custom transport can opt in by implementing `ConcurrentQueryTransport`. This also applies to an idle reconnect.

The client requests record generations on change pulls. If a cached record has generation zero, read the record from the server before using a generation precondition. The server can supply the generation even when the change is the first one this device has seen.

On a database restore the SDK saves the new epoch, the affected partition IDs and the live paths it must recover in a single file replacement. Old payloads and cursors are discarded. If a pull fails, reopen the same store and call `reconnect()`. No partition list is needed. The SDK removes each recovery entry when it saves a complete journal replay or a complete snapshot. The Kotlin reader accepts offline store formats 1 through 4 and writes format 4.

Records and the checkpoint are saved together. In the same database epoch, the checkpoint advances only if the earliest completed snapshot is newer. A masked empty page has revision zero and leaves the old revision and ordinal intact. A failed fetch keeps the previous view for retry. An explicit permission denial clears the partition and returns an error.

Check `report.cursorExpired` for a journal position older than the retention window. This also triggers a refresh. If no newer position is visible the next connection may need another refresh. `report.epochReset` indicates a change of database epoch.

Inspect `pendingConflicts()` before retrying a rejected write. A receipt can expire after the original write committed. Repeating an increment with a new mutation ID can apply it twice.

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
