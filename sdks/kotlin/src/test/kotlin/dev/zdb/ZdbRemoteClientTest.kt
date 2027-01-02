package dev.zdb

import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.take
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.Serializable
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.net.URI
import java.nio.charset.StandardCharsets
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

@Serializable
data class AuthorModel(val name: String, val verified: Boolean)

@Serializable
data class PostModel(
    val title: String,
    val likes: Long,
    val rating: Double,
    val tags: List<String>,
    val author: AuthorModel,
    val subtitle: String? = null
)

private class MockSocketConnection(
    private val listener: ZdbWebSocketListener,
    private val onSend: (ByteArray, MockSocketConnection) -> Unit
) : ZdbWebSocketConnection {
    @Volatile
    private var closed = false

    fun pushServerFrame(bytes: ByteArray) {
        if (!closed) {
            listener.onBinaryMessage(bytes)
        }
    }

    fun simulateDisconnect() {
        if (!closed) {
            closed = true
            listener.onClosed(1006, "simulated drop")
        }
    }

    override fun sendBinary(data: ByteArray): CompletableFuture<Void> {
        if (closed) {
            return CompletableFuture.failedFuture(ZdbException(ZdbStatus.INTERNAL_ERROR, "socket closed"))
        }
        onSend(data, this)
        return CompletableFuture.completedFuture(null)
    }

    override fun close(statusCode: Int, reason: String): CompletableFuture<Void> {
        closed = true
        return CompletableFuture.completedFuture(null)
    }
}

private class MockServerTransport : ZdbWebSocketTransport {
    private val lock = Any()
    private val revision = AtomicLong(1L)
    private val nextSubId = AtomicLong(100L)
    private val failNextConnects = AtomicInteger(0)
    private val connections = CopyOnWriteArrayList<MockSocketConnection>()
    private val records = LinkedHashMap<String, RecordEnvelope>()
    private val indexes = ArrayList<IndexDef>()

    val authTokens = CopyOnWriteArrayList<String>()
    val unsubscribedIds = CopyOnWriteArrayList<Long>()
    val lastSyncPullReq = AtomicReference<SyncPullRequest?>(null)
    val lastQueryReq = AtomicReference<QueryRequest?>(null)

    fun setFailNextConnects(count: Int) {
        failNextConnects.set(count)
    }

    fun latestConnection(): MockSocketConnection? = connections.lastOrNull()

    fun pushDelta(subscriptionId: Long, events: List<ChangeEvent>) {
        val conn = latestConnection() ?: return
        val frame = ZdbWireCodec.encodeSubscribeDelta(
            delta = SubscribeDelta(subscriptionId, 1L, 2L, events)
        )
        conn.pushServerFrame(frame)
    }

    override fun connect(url: URI, listener: ZdbWebSocketListener): CompletableFuture<ZdbWebSocketConnection> {
        if (failNextConnects.getAndUpdate { if (it > 0) it - 1 else 0 } > 0) {
            return CompletableFuture.failedFuture(ZdbException(ZdbStatus.INTERNAL_ERROR, "transient dial failure"))
        }
        val conn = MockSocketConnection(listener) { data, c -> handleClientFrame(data, c) }
        connections.add(conn)
        return CompletableFuture.completedFuture(conn)
    }

    private fun handleClientFrame(frameBytes: ByteArray, conn: MockSocketConnection) {
        val decoded = ZdbWireCodec.decodeFrame(frameBytes)
        val reqId = decoded.header.requestId
        val payload = decoded.payload

        when (decoded.header.msgType) {
            MsgType.AUTH_REQ -> {
                val token = ZdbWireCodec.decodeAuthReq(payload)
                authTokens.add(token)
                if (token == "invalid") {
                    conn.pushServerFrame(ZdbWireCodec.encodeErrorResp(reqId, ZdbStatus.PERMISSION_DENIED, "bad token"))
                } else {
                    conn.pushServerFrame(ZdbWireCodec.encodeAuthResp(reqId, AuthResp(true, "user-$token", 2L)))
                }
            }
            MsgType.PING -> {
                conn.pushServerFrame(ZdbWireCodec.encodePong(reqId, payload))
            }
            MsgType.MUTATE_REQ -> {
                val env = ZdbWireCodec.decodeMutateReq(payload)
                val rev = revision.incrementAndGet()
                synchronized(lock) {
                    when (env.op) {
                        MutationOp.SET -> {
                            records[env.path] = RecordEnvelope("acme", env.path, rev, 1L, false, env.payload)
                        }
                        MutationOp.PATCH -> {
                            val existing = ((records[env.path]?.payload as? ZdbValue.ObjectVal)?.fields ?: emptyMap()).toMutableMap()
                            val patchObj = env.payload as? ZdbValue.ObjectVal
                            if (patchObj != null) {
                                for ((k, v) in patchObj.fields) {
                                    if (v is ZdbValue.Absent) existing.remove(k) else existing[k] = v
                                }
                            }
                            records[env.path] = RecordEnvelope("acme", env.path, rev, 1L, false, ZdbValue.ObjectVal(existing))
                        }
                        MutationOp.DELETE -> {
                            records.remove(env.path)
                        }
                        else -> {}
                    }
                }
                conn.pushServerFrame(ZdbWireCodec.encodeMutationReceipt(reqId, MutationReceipt(rev, 1L, ZdbStatus.OK, env.payload)))
            }
            MsgType.QUERY_REQ -> {
                val q = ZdbWireCodec.decodeQueryReq(payload)
                lastQueryReq.set(q)
                val resp = synchronized(lock) {
                    val rev = revision.get()
                    if (q.exactGet) {
                        val items = records[q.path]?.let { listOf(it) } ?: emptyList()
                        QueryResponse(rev, 1L, items.size.toLong(), items, null, emptyList())
                    } else {
                        val items = records.values.filter { it.path.startsWith("${q.path}/") }.sortedBy { it.path }
                        val limited = q.limit?.let { items.take(it) } ?: items
                        val distances = if (q.vector != null) {
                            limited.indices.map { it.toFloat() * 0.125f }
                        } else {
                            emptyList()
                        }
                        QueryResponse(rev, 1L, limited.size.toLong(), limited, null, emptyList(), distances)
                    }
                }
                conn.pushServerFrame(ZdbWireCodec.encodeQueryResp(reqId, resp))
            }
            MsgType.ADMIN_INDEX_REQ -> {
                val (action, def) = ZdbWireCodec.decodeAdminIndexReq(payload)
                val defs = synchronized(lock) {
                    if (action == AdminIndexAction.ADD.code) {
                        indexes.removeIf { it.id == def.id }
                        indexes.add(def)
                    } else if (action == AdminIndexAction.DROP.code) {
                        indexes.removeIf { it.id == def.id }
                    }
                    indexes.toList()
                }
                conn.pushServerFrame(ZdbWireCodec.encodeAdminIndexResp(reqId, defs))
            }
            MsgType.SYNC_PULL_REQ -> {
                val req = ZdbWireCodec.decodeSyncPullReq(payload)
                lastSyncPullReq.set(req)
                val rev = revision.get()
                val nextOrd = (req.afterOrdinal ?: 0L) + 1L
                val ev = ChangeEvent(
                    partitionId = req.partitionId,
                    revision = rev,
                    ordinal = nextOrd.toInt(),
                    txId = 50L,
                    mutationId = "sync-m1",
                    recordPath = "/orgs/${req.partitionId}/posts/p1",
                    op = ChangeOp.UPDATE,
                    changedFields = listOf("title"),
                    beforeIndexedFields = ZdbValue.Absent,
                    afterOrDelta = ZdbValue.ObjectVal(mapOf("title" to ZdbValue.Str("Synced")))
                )
                val resp = SyncPullResp(1L, rev, 0L, 2L, listOf(ev), hasMore = true, lastOrdinal = nextOrd)
                conn.pushServerFrame(ZdbWireCodec.encodeSyncPullResp(reqId, resp))
            }
            MsgType.SUBSCRIBE_REQ -> {
                val req = ZdbWireCodec.decodeSubscribeReq(payload)
                val subId = nextSubId.getAndIncrement()
                val rev = revision.get()
                val cur = Cursor(1L, "acme", rev, 0L, 2L)
                val initialDeltas = if (req.cursor != null) {
                    listOf(
                        ChangeEvent(
                            partitionId = "acme",
                            revision = rev + 1L,
                            ordinal = 0,
                            txId = 77L,
                            mutationId = "resumed-1",
                            recordPath = "${req.path}/resumed",
                            op = ChangeOp.INSERT,
                            changedFields = listOf("title"),
                            beforeIndexedFields = ZdbValue.Absent,
                            afterOrDelta = ZdbValue.ObjectVal(mapOf("title" to ZdbValue.Str("AfterReconnect")))
                        )
                    )
                } else {
                    emptyList()
                }
                conn.pushServerFrame(ZdbWireCodec.encodeSubscribeAck(reqId, SubscribeAck(subId, cur, emptyList(), initialDeltas)))
            }
            MsgType.UNSUBSCRIBE_REQ -> {
                val sid = ZdbWireCodec.decodeUnsubscribeReq(payload)
                unsubscribedIds.add(sid)
                conn.pushServerFrame(ZdbWireCodec.encodePong(reqId, ByteArray(0)))
            }
            else -> {
                conn.pushServerFrame(ZdbWireCodec.encodeErrorResp(reqId, ZdbStatus.INVALID_ARGUMENT, "unsupported"))
            }
        }
    }
}

class ZdbRemoteClientTest {
    @Test
    fun remoteClientCrudQueryIndexSyncPullPingAndTypedCollection() = runBlocking {
        val server = MockServerTransport()
        val client = ZdbRemoteClient(
            wsTransport = server,
            defaultClientId = "kt-test",
            reconnectPolicy = ReconnectPolicy(enabled = false)
        )
        client.use {
            assertEquals(ConnectionState.DISCONNECTED, client.connectionState.value)
            client.connect("ws://127.0.0.1:7654/v1/ws", token = "tok-alice")
            assertEquals(ConnectionState.CONNECTED, client.connectionState.value)
            assertEquals(listOf("tok-alice"), server.authTokens)

            // Ping / Pong
            val pong = client.ping("ping-1".toByteArray(StandardCharsets.UTF_8))
            assertArrayEquals("ping-1".toByteArray(StandardCharsets.UTF_8), pong)

            // Raw Set / Get / Update / Delete
            val rSet = client.set(
                "/orgs/acme/posts/p1",
                ZdbValue.ObjectVal(mapOf("title" to ZdbValue.Str("Hello"), "likes" to ZdbValue.Int64(10L), "temp" to ZdbValue.Str("bye")))
            )
            assertEquals(ZdbStatus.OK, rSet.status)

            client.update("/orgs/acme/posts/p1", mapOf("likes" to ZdbValue.Int64(25L), "temp" to ZdbValue.Absent))
            val obj = client.get("/orgs/acme/posts/p1") as ZdbValue.ObjectVal
            assertEquals(ZdbValue.Int64(25L), obj.fields["likes"])
            assertNull(obj.fields["temp"])

            // Query
            val qResp = client.query("/orgs/acme/posts", limit = 10)
            assertEquals(1, qResp.items.size)

            // EnsureIndex
            val defs = client.ensureIndex(
                IndexDef(1, "posts_likes", "/orgs/\$orgId/posts/\$postId", fields = listOf(IndexFieldDef("likes", SortDirection.DESC)))
            )
            assertEquals(1, defs.size)
            assertEquals("posts_likes", defs[0].name)

            // SyncPull with trailing afterOrdinal / hasMore / lastOrdinal
            val pull = client.syncPull("acme", afterRevision = 1L, expectedEpoch = 1L, afterOrdinal = 3L)
            assertEquals(3L, server.lastSyncPullReq.get()?.afterOrdinal)
            assertTrue(pull.hasMore)
            assertEquals(4L, pull.lastOrdinal)

            val blocking: ZdbTransport = client
            blocking.pullChanges("acme", 1L, expectedEpoch = 72L, afterOrdinal = 6L)
            assertEquals(72L, server.lastSyncPullReq.get()?.expectedEpoch)
            assertEquals(6L, server.lastSyncPullReq.get()?.afterOrdinal)

            // Typed collection + kotlinx.serialization round-trip
            val posts = client.collection("/orgs/acme/typed_posts", PostModel.serializer())
            val model = PostModel(
                title = "Typed Post",
                likes = 99L,
                rating = 4.9,
                tags = listOf("kotlin", "zdb"),
                author = AuthorModel("Alice", true),
                subtitle = null
            )
            posts.set("tp1", model)
            assertEquals(model, posts.get("tp1"))
            assertEquals(listOf(model), posts.list())
            posts.delete("tp1")
            assertNull(posts.get("tp1"))

            client.delete("/orgs/acme/posts/p1")
            assertEquals(ZdbValue.Absent, client.get("/orgs/acme/posts/p1"))
        }
        assertEquals(ConnectionState.CLOSED, client.connectionState.value)
    }

    @Test
    fun watchFlowAndWatchQueryFlowDeliverEventsAndUnsubscribe() = runBlocking {
        val server = MockServerTransport()
        val client = ZdbRemoteClient(
            wsTransport = server,
            defaultClientId = "kt-watch",
            reconnectPolicy = ReconnectPolicy(enabled = false)
        )
        client.use {
            client.connect("ws://127.0.0.1:7654/v1/ws", token = "tok-watch")

            val ev1 = ChangeEvent(
                "acme", 10L, 0, 1L, "w-1", "/orgs/acme/posts/p1", ChangeOp.INSERT, listOf("title"),
                ZdbValue.Absent, ZdbValue.ObjectVal(mapOf("title" to ZdbValue.Str("First"), "likes" to ZdbValue.Int64(5L)))
            )
            val ev2 = ChangeEvent(
                "acme", 11L, 0, 2L, "w-2", "/orgs/acme/posts/p1", ChangeOp.UPDATE, listOf("likes"),
                ZdbValue.Absent, ZdbValue.ObjectVal(mapOf("title" to ZdbValue.Str("First"), "likes" to ZdbValue.Int64(50L)))
            )

            val collected = ArrayList<ChangeEvent>()
            val job = launch {
                client.watchFlow("/orgs/acme/posts/p1", SubscriptionKind.EXACT_PATH)
                    .take(2)
                    .toList(collected)
            }
            delay(40L)
            server.pushDelta(100L, listOf(ev1, ev2))
            job.join()

            assertEquals(listOf(ev1, ev2), collected)
            delay(40L)
            assertTrue(server.unsubscribedIds.contains(100L))

            // watchQueryFlow with filter (likes >= 20)
            val filtered = ArrayList<ChangeEvent>()
            val qJob = launch {
                client.watchQueryFlow(
                    "/orgs/acme/posts",
                    filters = listOf(QueryFilter("likes", FilterOp.GE, ZdbValue.Int64(20L)))
                ).take(1).toList(filtered)
            }
            delay(40L)
            server.pushDelta(101L, listOf(ev1, ev2))
            qJob.join()

            assertEquals(listOf(ev2), filtered)
        }
    }

    @Test
    fun autoReconnectBackoffAndStateFlowRecovery() = runBlocking {
        val server = MockServerTransport()
        val client = ZdbRemoteClient(
            wsTransport = server,
            defaultClientId = "kt-reconn",
            reconnectPolicy = ReconnectPolicy(enabled = true, initialDelayMs = 15L, maxDelayMs = 60L, backoffMultiplier = 2.0, maxAttempts = 5)
        )
        client.use {
            client.connect("ws://127.0.0.1:7654/v1/ws", token = "tok-reconn")

            val resumed = ArrayList<ChangeEvent>()
            val watchJob = launch {
                client.watchFlow("/orgs/acme/posts", SubscriptionKind.DIRECT_COLLECTION)
                    .take(1)
                    .toList(resumed)
            }
            delay(40L)

            server.setFailNextConnects(1)
            server.latestConnection()?.simulateDisconnect()

            watchJob.join()
            assertEquals(1, resumed.size)
            assertEquals("resumed-1", resumed[0].mutationId)
            assertEquals(ConnectionState.CONNECTED, client.connectionState.value)
            assertEquals(2, server.authTokens.size)
        }
    }

    @Test
    fun serializerValueConverterRoundTrip() {
        val model = PostModel(
            title = "RoundTrip",
            likes = 1234567890123L,
            rating = 4.25,
            tags = listOf("a", "b"),
            author = AuthorModel("Bob", false),
            subtitle = "Sub"
        )
        val zdbVal = ZdbValueConverter.encodeToZdbValue(model, PostModel.serializer())
        val obj = zdbVal as ZdbValue.ObjectVal
        assertEquals(ZdbValue.Int64(1234567890123L), obj.fields["likes"])
        assertEquals(ZdbValue.Float64(4.25), obj.fields["rating"])

        val wireBytes = ZdbWireCodec.encodeValue(zdbVal)
        val decoded = ZdbValueConverter.decodeFromZdbValue(ZdbWireCodec.decodeValue(wireBytes), PostModel.serializer())
        assertEquals(model, decoded)
    }

    @Test
    fun remoteClientNearVectorWireRoundTripAndDistances() = runBlocking {
        val server = MockServerTransport()
        val client = ZdbRemoteClient(
            wsTransport = server,
            defaultClientId = "kt-remote-vec",
            reconnectPolicy = ReconnectPolicy(enabled = false)
        )
        client.use {
            client.connect("ws://127.0.0.1:7654/v1/ws", token = "valid")
            client.set("/orgs/acme/docs/d1", ZdbValue.ObjectVal(mapOf("title" to ZdbValue.Str("Doc 1"))))
            client.set("/orgs/acme/docs/d2", ZdbValue.ObjectVal(mapOf("title" to ZdbValue.Str("Doc 2"))))

            val resp = client.nearVector(
                path = "/orgs/acme/docs",
                field = "embedding",
                values = floatArrayOf(0.5f, 0.25f, -0.5f),
                metric = VectorMetric.L2,
                efSearch = 64,
                maxDistance = 1.5f,
                limit = 5
            )
            assertEquals(2, resp.items.size)
            assertEquals(listOf(0.0f, 0.125f), resp.distances)
            assertEquals(
                VectorQuery("embedding", floatArrayOf(0.5f, 0.25f, -0.5f), VectorMetric.L2, 64, 1.5f),
                server.lastQueryReq.get()?.vector
            )
        }
    }
}
