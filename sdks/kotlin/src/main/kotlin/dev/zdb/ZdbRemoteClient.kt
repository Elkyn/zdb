package dev.zdb

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.awaitClose
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.callbackFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.serialization.KSerializer
import kotlinx.serialization.json.Json
import kotlinx.serialization.serializer
import java.io.ByteArrayOutputStream
import java.io.Closeable
import java.net.URI
import java.net.http.HttpClient
import java.net.http.WebSocket
import java.nio.ByteBuffer
import java.util.UUID
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CompletionStage
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import kotlin.math.min
import kotlin.math.pow

enum class ConnectionState {
    DISCONNECTED,
    CONNECTING,
    CONNECTED,
    RECONNECTING,
    CLOSED
}

data class ReconnectPolicy(
    val enabled: Boolean = true,
    val initialDelayMs: Long = 100L,
    val maxDelayMs: Long = 30_000L,
    val backoffMultiplier: Double = 2.0,
    val maxAttempts: Int? = null
) {
    fun delayMsForAttempt(attempt: Int): Long {
        val exp = (attempt - 1).coerceAtLeast(0)
        val scaled = initialDelayMs.toDouble() * backoffMultiplier.pow(exp.toDouble())
        return min(maxDelayMs.toDouble(), scaled.coerceAtLeast(0.0)).toLong()
    }
}

interface ZdbWebSocketListener {
    fun onBinaryMessage(data: ByteArray)
    fun onClosed(statusCode: Int, reason: String)
    fun onError(error: Throwable)
}

interface ZdbWebSocketConnection {
    fun sendBinary(data: ByteArray): CompletableFuture<Void>
    fun close(statusCode: Int = 1000, reason: String = ""): CompletableFuture<Void>
}

interface ZdbWebSocketTransport {
    fun connect(url: URI, listener: ZdbWebSocketListener): CompletableFuture<ZdbWebSocketConnection>
}

/**
 * Zero-dependency JDK 11+ WebSocket transport backed by `java.net.http.HttpClient`.
 */
class JdkWebSocketTransport(
    private val httpClient: HttpClient = HttpClient.newHttpClient()
) : ZdbWebSocketTransport {
    override fun connect(url: URI, listener: ZdbWebSocketListener): CompletableFuture<ZdbWebSocketConnection> {
        val wsListener = object : WebSocket.Listener {
            private val frameBuffer = ByteArrayOutputStream()
            private val maxMessageBytes = WireConstants.HEADER_SIZE + WireConstants.MAX_FRAME_BYTES

            override fun onOpen(webSocket: WebSocket) {
                webSocket.request(1)
            }

            override fun onBinary(webSocket: WebSocket, data: ByteBuffer, last: Boolean): CompletionStage<*>? {
                val len = data.remaining()
                var complete: ByteArray? = null
                var oversized = false
                var totalBytes = 0L
                synchronized(frameBuffer) {
                    totalBytes = frameBuffer.size().toLong() + len.toLong()
                    if (totalBytes > maxMessageBytes.toLong()) {
                        frameBuffer.reset()
                        oversized = true
                    } else if (last && frameBuffer.size() == 0) {
                        val bytes = ByteArray(len)
                        data.get(bytes)
                        complete = bytes
                    } else {
                        val bytes = ByteArray(len)
                        data.get(bytes)
                        frameBuffer.write(bytes)
                        if (last) {
                            complete = frameBuffer.toByteArray()
                            frameBuffer.reset()
                        }
                    }
                }
                if (oversized) {
                    webSocket.abort()
                    listener.onError(
                        ZdbException(
                            ZdbStatus.INVALID_ARGUMENT,
                            "WebSocket binary message exceeds MAX_FRAME_BYTES ($totalBytes > $maxMessageBytes)"
                        )
                    )
                    return null
                }
                complete?.let { listener.onBinaryMessage(it) }
                webSocket.request(1)
                return null
            }

            override fun onClose(webSocket: WebSocket, statusCode: Int, reason: String?): CompletionStage<*>? {
                listener.onClosed(statusCode, reason ?: "")
                return null
            }

            override fun onError(webSocket: WebSocket, error: Throwable) {
                listener.onError(error)
            }
        }

        return httpClient.newWebSocketBuilder()
            .buildAsync(url, wsListener)
            .thenApply { ws ->
                object : ZdbWebSocketConnection {
                    override fun sendBinary(data: ByteArray): CompletableFuture<Void> =
                        ws.sendBinary(ByteBuffer.wrap(data), true).thenAccept { }

                    override fun close(statusCode: Int, reason: String): CompletableFuture<Void> =
                        ws.sendClose(statusCode, reason).thenAccept { }
                }
            }
    }
}

private data class WireResponse(val msgType: MsgType, val payload: ByteArray)

private class ActiveFlowSubscription(
    val localId: String,
    val path: String,
    val kind: SubscriptionKind,
    val filters: List<QueryFilter>,
    val querySpec: SubscribeQuerySpec? = null,
    @Volatile var serverSubscriptionId: Long? = null,
    @Volatile var cursor: Cursor? = null,
    val emitEvent: (ChangeEvent) -> Unit,
    val failStream: (Throwable) -> Unit
)

/**
 * Remote WebSocket ZDB client using ZDB v1 binary framing with auto-reconnect,
 * `StateFlow<ConnectionState>`, `Flow<ChangeEvent>` real-time subscriptions,
 * and `ZdbTransport` / `ZdbDocumentOperations` conformance.
 */
class ZdbRemoteClient(
    private val wsTransport: ZdbWebSocketTransport = JdkWebSocketTransport(),
    override val defaultClientId: String = "kotlin-remote-${UUID.randomUUID().toString().take(8)}",
    val reconnectPolicy: ReconnectPolicy = ReconnectPolicy(),
    val requestTimeoutMs: Long = 15_000L
) : ConcurrentQueryTransport, ZdbDocumentOperations, Closeable {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val closed = AtomicBoolean(false)
    private val reqSeq = AtomicLong(1L)
    private val mutSeq = AtomicLong(1L)

    private val currentUrl = AtomicReference<URI?>(null)
    private val currentToken = AtomicReference<String?>(null)
    private val activeConn = AtomicReference<ZdbWebSocketConnection?>(null)
    private val reconnectJob = AtomicReference<Job?>(null)

    private val _connectionState = MutableStateFlow(ConnectionState.DISCONNECTED)
    val connectionState: StateFlow<ConnectionState> = _connectionState.asStateFlow()

    private val pending = ConcurrentHashMap<Long, CompletableFuture<WireResponse>>()
    // The JDK WebSocket allows a single pending binary send. Replies
    // remain independent and can complete in any request-id order.
    private val sendMutex = Mutex()
    private val subsByLocalId = ConcurrentHashMap<String, ActiveFlowSubscription>()
    private val subsByServerId = ConcurrentHashMap<Long, ActiveFlowSubscription>()

    override fun nextMutationId(): String = "$defaultClientId-${mutSeq.getAndIncrement()}"

    private fun nextRequestId(): Long {
        while (true) {
            val cur = reqSeq.get()
            val next = if (cur >= 0xFFFFFFFFL) 1L else cur + 1L
            if (reqSeq.compareAndSet(cur, next)) return cur
        }
    }

    // --- Lifecycle: Connect / Close / Auto-Reconnect ---

    suspend fun connect(url: String, token: String? = null) {
        connect(URI.create(url), token)
    }

    suspend fun connect(url: URI, token: String? = null) {
        closed.set(false)
        currentUrl.set(url)
        if (token != null) {
            currentToken.set(token)
        }
        reconnectJob.getAndSet(null)?.cancel()

        _connectionState.value = ConnectionState.CONNECTING
        try {
            openSocket(url)
            val tok = currentToken.get()
            if (tok != null) {
                authenticateAsync(tok)
            }
            _connectionState.value = ConnectionState.CONNECTED
        } catch (t: Throwable) {
            tearDownConnection(t)
            if (!closed.get()) {
                _connectionState.value = ConnectionState.DISCONNECTED
            }
            throw t
        }
    }

    private suspend fun openSocket(url: URI) {
        val connHolder = AtomicReference<ZdbWebSocketConnection?>(null)
        val listener = object : ZdbWebSocketListener {
            override fun onBinaryMessage(data: ByteArray) {
                handleIncomingFrame(data)
            }

            override fun onClosed(statusCode: Int, reason: String) {
                handleDisconnect(connHolder.get(), ZdbException(ZdbStatus.INTERNAL_ERROR, "WebSocket closed ($statusCode): $reason"))
            }

            override fun onError(error: Throwable) {
                handleDisconnect(connHolder.get(), error)
            }
        }
        val conn = wsTransport.connect(url, listener).awaitFuture()
        connHolder.set(conn)
        val prev = activeConn.getAndSet(conn)
        prev?.close(1000, "replaced")
    }

    private fun tearDownConnection(error: Throwable) {
        val conn = activeConn.getAndSet(null)
        conn?.close(1001, "teardown")
        failAllPending(error)
    }

    private fun failAllPending(error: Throwable) {
        val keys = pending.keys.toList()
        for (k in keys) {
            pending.remove(k)?.completeExceptionally(error)
        }
    }

    private fun handleDisconnect(conn: ZdbWebSocketConnection?, error: Throwable) {
        if (closed.get()) return
        if (conn != null && !activeConn.compareAndSet(conn, null)) {
            return
        }
        failAllPending(error)
        scheduleReconnectIfEnabled()
    }

    private fun scheduleReconnectIfEnabled() {
        val url = currentUrl.get()
        if (closed.get() || !reconnectPolicy.enabled || url == null) {
            if (!closed.get()) {
                _connectionState.value = ConnectionState.DISCONNECTED
            }
            return
        }

        val existing = reconnectJob.get()
        if (existing != null && existing.isActive) return

        val job = scope.launch {
            var attempt = 0
            while (!closed.get()) {
                attempt += 1
                val maxAttempts = reconnectPolicy.maxAttempts
                if (maxAttempts != null && attempt > maxAttempts) {
                    reconnectJob.set(null)
                    if (!closed.get()) {
                        _connectionState.value = ConnectionState.DISCONNECTED
                    }
                    return@launch
                }

                _connectionState.value = ConnectionState.RECONNECTING
                val delayMs = reconnectPolicy.delayMsForAttempt(attempt)
                if (delayMs > 0L) {
                    delay(delayMs)
                }
                if (closed.get()) return@launch

                try {
                    openSocket(url)
                    val tok = currentToken.get()
                    if (tok != null) {
                        authenticateAsync(tok)
                    }
                    reconnectJob.set(null)
                    _connectionState.value = ConnectionState.CONNECTED
                    resubscribeActiveFlows()
                    return@launch
                } catch (t: Throwable) {
                    tearDownConnection(t)
                }
            }
        }
        if (!reconnectJob.compareAndSet(existing, job)) {
            job.cancel()
        }
    }

    private suspend fun resubscribeActiveFlows() {
        subsByServerId.clear()
        for (sub in subsByLocalId.values.toList()) {
            try {
                val ack = subscribe(sub.path, sub.kind, sub.cursor, sub.querySpec)
                if (subsByLocalId.containsKey(sub.localId)) {
                    sub.serverSubscriptionId = ack.subscriptionId
                    sub.cursor = ack.cursor
                    subsByServerId[ack.subscriptionId] = sub
                    emitMatchingEvents(ack.deltas, sub)
                }
            } catch (ex: ZdbException) {
                if (ex.status == ZdbStatus.CURSOR_EXPIRED || ex.status == ZdbStatus.FORCE_RESYNC) {
                    runCatching {
                        val ack = subscribe(sub.path, sub.kind, null, sub.querySpec)
                        if (subsByLocalId.containsKey(sub.localId)) {
                            sub.serverSubscriptionId = ack.subscriptionId
                            sub.cursor = ack.cursor
                            subsByServerId[ack.subscriptionId] = sub
                            emitMatchingEvents(ack.deltas, sub)
                        }
                    }
                }
            } catch (_: Throwable) {
                // Will be retried on next reconnect if socket dropped again
            }
        }
    }

    override fun close() {
        if (!closed.compareAndSet(false, true)) return
        reconnectJob.getAndSet(null)?.cancel()
        val conn = activeConn.getAndSet(null)
        conn?.close(1000, "client closed")
        val err = ZdbException(ZdbStatus.INTERNAL_ERROR, "ZdbRemoteClient closed")
        failAllPending(err)
        val activeSubs = subsByLocalId.values.toList()
        subsByServerId.clear()
        subsByLocalId.clear()
        for (sub in activeSubs) {
            sub.failStream(err)
        }
        _connectionState.value = ConnectionState.CLOSED
        scope.cancel()
    }

    // --- Frame Multiplexing ---

    private fun handleIncomingFrame(bytes: ByteArray) {
        val decoded = try {
            WireCodec.decodeFrame(bytes)
        } catch (t: Throwable) {
            failAllPending(t)
            return
        }
        val hdr = decoded.header
        val payload = decoded.payload

        if (hdr.msgType == MsgType.SUBSCRIBE_DELTA) {
            val delta = runCatching { WireCodec.decodeSubscribeDelta(payload) }.getOrNull() ?: return
            val sub = subsByServerId[delta.subscriptionId] ?: return
            val last = delta.deltas.lastOrNull()
            if (last != null) {
                val cur = sub.cursor
                if (cur != null) {
                    sub.cursor = cur.copy(
                        databaseEpoch = delta.databaseEpoch,
                        revision = maxOf(cur.revision, last.revision),
                        securityVersion = delta.securityVersion
                    )
                }
            }
            emitMatchingEvents(delta.deltas, sub)
            return
        }

        if (hdr.msgType == MsgType.SUBSCRIBE_RESYNC) {
            val pendingFuture = pending.remove(hdr.requestId)
            val resync = runCatching { WireCodec.decodeSubscribeResync(payload) }.getOrNull()
            if (pendingFuture != null) {
                val ex = if (resync != null) {
                    ZdbException(resync.code, resync.message)
                } else {
                    ZdbException(ZdbStatus.FORCE_RESYNC, "Subscription resync required")
                }
                pendingFuture.completeExceptionally(ex)
                return
            }
            if (resync != null) {
                val sub = subsByServerId.remove(resync.subscriptionId)
                if (sub != null) {
                    sub.serverSubscriptionId = null
                    sub.cursor = null
                    scope.launch {
                        try {
                            val ack = subscribe(sub.path, sub.kind, null, sub.querySpec)
                            if (subsByLocalId.containsKey(sub.localId)) {
                                sub.serverSubscriptionId = ack.subscriptionId
                                sub.cursor = ack.cursor
                                subsByServerId[ack.subscriptionId] = sub
                                emitMatchingEvents(ack.deltas, sub)
                            }
                        } catch (_: Throwable) {
                            subsByLocalId.remove(sub.localId)
                            sub.failStream(ZdbException(resync.code, resync.message))
                        }
                    }
                }
            }
            return
        }

        val fut = pending.remove(hdr.requestId) ?: return
        if (hdr.msgType == MsgType.ERROR_RESP) {
            val ex = runCatching { WireCodec.decodeErrorResp(payload) }
                .getOrElse { ZdbException(ZdbStatus.INTERNAL_ERROR, "Malformed ERROR_RESP frame") }
            fut.completeExceptionally(ex)
        } else {
            fut.complete(WireResponse(hdr.msgType, payload))
        }
    }

    private suspend fun sendRequest(requestId: Long, frame: ByteArray, expectedType: MsgType): ByteArray {
        val conn = activeConn.get()
            ?: throw ZdbException(ZdbStatus.INTERNAL_ERROR, "ZdbRemoteClient is not connected")

        val fut = CompletableFuture<WireResponse>()
        if (requestTimeoutMs > 0L) {
            fut.orTimeout(requestTimeoutMs, TimeUnit.MILLISECONDS)
        }
        pending[requestId] = fut
        try {
            sendMutex.withLock {
                if (activeConn.get() !== conn) {
                    throw ZdbException(ZdbStatus.INTERNAL_ERROR, "Connection changed before send")
                }
                if (!fut.isDone) conn.sendBinary(frame).awaitFuture()
            }
            val resp = fut.awaitFuture()
            if (resp.msgType != expectedType) {
                throw ZdbException(
                    ZdbStatus.INTERNAL_ERROR,
                    "Unexpected response msgType ${resp.msgType}, expected $expectedType"
                )
            }
            return resp.payload
        } catch (t: Throwable) {
            pending.remove(requestId)
            throw t
        }
    }

    // --- High-Level Suspend APIs ---

    suspend fun authenticateAsync(token: String): AuthResp {
        currentToken.set(token)
        val reqId = nextRequestId()
        val frame = WireCodec.encodeAuthReq(reqId, token)
        val payload = sendRequest(reqId, frame, MsgType.AUTH_RESP)
        return WireCodec.decodeAuthResp(payload)
    }

    suspend fun get(path: String, includeRefs: List<String> = emptyList()): ZdbValue {
        val resp = query(QueryRequest(path = path, includeRefs = includeRefs, exactGet = true))
        return resp.items.firstOrNull()?.payload ?: ZdbValue.Absent
    }

    suspend fun <T> get(
        path: String,
        serializer: KSerializer<T>,
        json: Json = ZdbValueConverter.defaultJson
    ): T? {
        val raw = get(path)
        if (raw is ZdbValue.Absent || raw is ZdbValue.Null) return null
        return ZdbValueConverter.decodeFromZdbValue(raw, serializer, json)
    }

    suspend fun set(
        path: String,
        value: ZdbValue,
        options: MutationOptions = MutationOptions()
    ): MutationReceipt = mutateAsync(
        MutationEnvelope(
            clientId = options.clientId ?: defaultClientId,
            mutationId = options.mutationId ?: nextMutationId(),
            baseRevision = options.baseRevision ?: 0L,
            recordGeneration = options.recordGeneration,
            op = MutationOp.SET,
            path = path,
            payload = value
        )
    )

    suspend fun <T> set(
        path: String,
        value: T,
        serializer: KSerializer<T>,
        options: MutationOptions = MutationOptions(),
        json: Json = ZdbValueConverter.defaultJson
    ): MutationReceipt = set(path, ZdbValueConverter.encodeToZdbValue(value, serializer, json), options)

    suspend fun update(
        path: String,
        patch: Map<String, ZdbValue>,
        options: MutationOptions = MutationOptions()
    ): MutationReceipt = mutateAsync(
        MutationEnvelope(
            clientId = options.clientId ?: defaultClientId,
            mutationId = options.mutationId ?: nextMutationId(),
            baseRevision = options.baseRevision ?: 0L,
            recordGeneration = options.recordGeneration,
            op = MutationOp.PATCH,
            path = path,
            payload = ZdbValue.ObjectVal(patch)
        )
    )

    suspend fun delete(
        path: String,
        options: MutationOptions = MutationOptions()
    ): MutationReceipt = mutateAsync(
        MutationEnvelope(
            clientId = options.clientId ?: defaultClientId,
            mutationId = options.mutationId ?: nextMutationId(),
            baseRevision = options.baseRevision ?: 0L,
            recordGeneration = options.recordGeneration,
            op = MutationOp.DELETE,
            path = path,
            payload = ZdbValue.Absent
        )
    )

    override suspend fun query(req: QueryRequest): QueryResponse {
        val reqId = nextRequestId()
        val frame = WireCodec.encodeQueryReq(reqId, req)
        val payload = sendRequest(reqId, frame, MsgType.QUERY_RESP)
        return WireCodec.decodeQueryResp(payload)
    }

    suspend fun query(
        path: String,
        filters: List<QueryFilter> = emptyList(),
        orGroups: List<List<QueryFilter>> = emptyList(),
        fulltext: FulltextQuery? = null,
        vector: VectorQuery? = null,
        hybrid: HybridRrfSpec? = null,
        aggregate: AggregateSpec? = null,
        geo: GeoQuery? = null,
        collectionGroup: CollectionGroupSpec? = null,
        orderBy: List<QueryOrderBy> = emptyList(),
        limit: Int? = null,
        pageCursor: PageCursor? = null,
        projection: List<String> = emptyList(),
        includeRefs: List<String> = emptyList()
    ): QueryResponse = query(
        QueryRequest(
            path = if (collectionGroup != null) (collectionGroup.scopePrefix ?: "/") else path,
            filters = filters,
            orGroups = orGroups,
            fulltext = fulltext,
            vector = vector,
            hybrid = hybrid,
            aggregate = aggregate,
            geo = geo,
            collectionGroup = collectionGroup,
            orderBy = orderBy,
            limit = limit,
            pageCursor = pageCursor,
            projection = projection,
            includeRefs = includeRefs,
            exactGet = false
        )
    )

    suspend fun hybridSearch(
        path: String,
        fulltext: FulltextQuery,
        vector: VectorQuery? = null,
        hybrid: HybridRrfSpec = HybridRrfSpec(),
        filters: List<QueryFilter> = emptyList(),
        limit: Int? = null,
        projection: List<String> = emptyList(),
        includeRefs: List<String> = emptyList()
    ): QueryResponse {
        hybrid.validate()
        vector?.validate()
        return query(
            QueryRequest(
                path = path,
                filters = filters,
                fulltext = fulltext,
                vector = vector,
                hybrid = hybrid,
                limit = limit,
                projection = projection,
                includeRefs = includeRefs,
                exactGet = false
            )
        )
    }

    suspend fun aggregate(
        path: String,
        spec: AggregateSpec,
        filters: List<QueryFilter> = emptyList(),
        orGroups: List<List<QueryFilter>> = emptyList()
    ): QueryResponse {
        spec.validate()
        return query(
            QueryRequest(
                path = path,
                filters = filters,
                orGroups = orGroups,
                aggregate = spec,
                exactGet = false
            )
        )
    }

    suspend fun nearGeo(
        path: String,
        field: String,
        lat: Double,
        lng: Double,
        radiusMeters: Double,
        filters: List<QueryFilter> = emptyList(),
        orderBy: List<QueryOrderBy> = emptyList(),
        limit: Int? = null,
        projection: List<String> = emptyList()
    ): QueryResponse {
        val gq = GeoQuery.near(field, lat, lng, radiusMeters)
        gq.validate()
        return query(
            QueryRequest(
                path = path,
                filters = filters,
                geo = gq,
                orderBy = orderBy,
                limit = limit,
                projection = projection,
                exactGet = false
            )
        )
    }

    suspend fun withinBox(
        path: String,
        field: String,
        minLat: Double,
        minLng: Double,
        maxLat: Double,
        maxLng: Double,
        filters: List<QueryFilter> = emptyList(),
        orderBy: List<QueryOrderBy> = emptyList(),
        limit: Int? = null,
        projection: List<String> = emptyList()
    ): QueryResponse {
        val gq = GeoQuery.withinBox(field, minLat, minLng, maxLat, maxLng)
        gq.validate()
        return query(
            QueryRequest(
                path = path,
                filters = filters,
                geo = gq,
                orderBy = orderBy,
                limit = limit,
                projection = projection,
                exactGet = false
            )
        )
    }

    suspend fun collectionGroup(
        collectionId: String,
        scopePrefix: String? = null,
        minDepth: Int? = null,
        maxDepth: Int? = null,
        filters: List<QueryFilter> = emptyList(),
        orderBy: List<QueryOrderBy> = emptyList(),
        limit: Int? = null,
        geo: GeoQuery? = null,
        aggregate: AggregateSpec? = null
    ): QueryResponse {
        val cg = CollectionGroupSpec(collectionId, scopePrefix, minDepth, maxDepth)
        cg.validate()
        return query(
            QueryRequest(
                path = scopePrefix ?: "/",
                filters = filters,
                aggregate = aggregate,
                geo = geo,
                collectionGroup = cg,
                orderBy = orderBy,
                limit = limit,
                exactGet = false
            )
        )
    }

    suspend fun nearVector(
        path: String,
        field: String,
        values: FloatArray,
        metric: VectorMetric = VectorMetric.COSINE,
        efSearch: Int = 0,
        maxDistance: Float? = null,
        filters: List<QueryFilter> = emptyList(),
        limit: Int? = null,
        projection: List<String> = emptyList(),
        includeRefs: List<String> = emptyList()
    ): QueryResponse {
        val vq = VectorQuery(field, values.copyOf(), metric, efSearch, maxDistance)
        vq.validate()
        return query(
            QueryRequest(
                path = path,
                filters = filters,
                vector = vq,
                limit = limit,
                projection = projection,
                includeRefs = includeRefs,
                exactGet = false
            )
        )
    }

    suspend fun nearVector(
        path: String,
        field: String,
        values: List<Float>,
        metric: VectorMetric = VectorMetric.COSINE,
        efSearch: Int = 0,
        maxDistance: Float? = null,
        filters: List<QueryFilter> = emptyList(),
        limit: Int? = null,
        projection: List<String> = emptyList(),
        includeRefs: List<String> = emptyList()
    ): QueryResponse = nearVector(
        path = path,
        field = field,
        values = values.toFloatArray(),
        metric = metric,
        efSearch = efSearch,
        maxDistance = maxDistance,
        filters = filters,
        limit = limit,
        projection = projection,
        includeRefs = includeRefs
    )

    suspend fun explain(req: QueryRequest): ExplainReport {
        val reqId = nextRequestId()
        val frame = WireCodec.encodeExplainReq(reqId, req)
        val payload = sendRequest(reqId, frame, MsgType.EXPLAIN_RESP)
        return WireCodec.decodeExplainResp(payload)
    }

    suspend fun mutateAsync(env: MutationEnvelope): MutationReceipt {
        val reqId = nextRequestId()
        val frame = WireCodec.encodeMutateReq(reqId, env)
        val payload = sendRequest(reqId, frame, MsgType.MUTATE_RESP)
        return WireCodec.decodeMutationReceipt(payload)
    }

    suspend fun transaction(tx: TxRequest): MutationReceipt {
        val reqId = nextRequestId()
        val frame = WireCodec.encodeTxReq(reqId, tx)
        val payload = sendRequest(reqId, frame, MsgType.TX_RESP)
        return WireCodec.decodeMutationReceipt(payload)
    }

    suspend fun ensureIndex(def: IndexDef): List<IndexDef> {
        val reqId = nextRequestId()
        val frame = WireCodec.encodeAdminIndexReq(reqId, AdminIndexAction.ADD, def)
        val payload = sendRequest(reqId, frame, MsgType.ADMIN_INDEX_RESP)
        return WireCodec.decodeAdminIndexResp(payload)
    }

    suspend fun listIndexes(): List<IndexDef> {
        val reqId = nextRequestId()
        val dummy = IndexDef(id = 0, name = "", collectionPattern = "", fields = emptyList())
        val frame = WireCodec.encodeAdminIndexReq(reqId, AdminIndexAction.LIST, dummy)
        val payload = sendRequest(reqId, frame, MsgType.ADMIN_INDEX_RESP)
        return WireCodec.decodeAdminIndexResp(payload)
    }

    suspend fun dropIndex(id: Int): List<IndexDef> {
        val reqId = nextRequestId()
        val dummy = IndexDef(id = id, name = "", collectionPattern = "", fields = emptyList())
        val frame = WireCodec.encodeAdminIndexReq(reqId, AdminIndexAction.DROP, dummy)
        val payload = sendRequest(reqId, frame, MsgType.ADMIN_INDEX_RESP)
        return WireCodec.decodeAdminIndexResp(payload)
    }

    suspend fun syncPull(
        partitionId: String,
        afterRevision: Long,
        expectedEpoch: Long? = null,
        afterOrdinal: Long? = null
    ): SyncPullResp {
        val reqId = nextRequestId()
        val frame = WireCodec.encodeSyncPullReq(reqId, partitionId, afterRevision, expectedEpoch, afterOrdinal, generations = true)
        val payload = sendRequest(reqId, frame, MsgType.SYNC_PULL_RESP)
        return WireCodec.decodeSyncPullResp(payload)
    }

    suspend fun ping(payload: ByteArray = ByteArray(0)): ByteArray {
        val reqId = nextRequestId()
        val frame = WireCodec.encodePing(reqId, payload)
        val resp = sendRequest(reqId, frame, MsgType.PONG)
        return WireCodec.decodePong(resp)
    }

    suspend fun subscribe(
        path: String,
        kind: SubscriptionKind = SubscriptionKind.DIRECT_COLLECTION,
        cursor: Cursor? = null,
        querySpec: SubscribeQuerySpec? = null
    ): SubscribeAck {
        val reqId = nextRequestId()
        val frame = WireCodec.encodeSubscribeReq(reqId, path, kind, cursor, querySpec)
        val payload = sendRequest(reqId, frame, MsgType.SUBSCRIBE_ACK)
        return WireCodec.decodeSubscribeAck(payload)
    }

    suspend fun unsubscribe(subscriptionId: Long) {
        val reqId = nextRequestId()
        val frame = WireCodec.encodeUnsubscribeReq(reqId, subscriptionId)
        sendRequest(reqId, frame, MsgType.PONG)
    }

    // --- Real-Time Kotlin Flow Subscriptions ---

    fun watchFlow(
        path: String,
        kind: SubscriptionKind = SubscriptionKind.EXACT_PATH,
        cursor: Cursor? = null
    ): Flow<ChangeEvent> = makeWatchFlow(path, kind, emptyList(), null, cursor)

    fun watchQueryFlow(
        path: String,
        filters: List<QueryFilter> = emptyList(),
        orGroups: List<List<QueryFilter>> = emptyList(),
        fulltext: FulltextQuery? = null,
        orderBy: List<QueryOrderBy> = emptyList(),
        limit: Int? = null,
        countOnly: Boolean = false,
        cursor: Cursor? = null
    ): Flow<ChangeEvent> {
        val spec = SubscribeQuerySpec(
            filters = filters,
            orGroups = orGroups,
            orderBy = orderBy,
            limit = limit,
            fulltext = fulltext,
            countOnly = countOnly
        )
        return makeWatchFlow(
            path = path,
            kind = SubscriptionKind.DIRECT_COLLECTION,
            filters = filters,
            querySpec = if (spec.isEmpty) null else spec,
            cursor = cursor
        )
    }

    private fun makeWatchFlow(
        path: String,
        kind: SubscriptionKind,
        filters: List<QueryFilter>,
        querySpec: SubscribeQuerySpec?,
        cursor: Cursor?
    ): Flow<ChangeEvent> = callbackFlow {
        val localId = UUID.randomUUID().toString()
        val sub = ActiveFlowSubscription(
            localId = localId,
            path = path,
            kind = kind,
            filters = filters,
            querySpec = querySpec,
            cursor = cursor,
            emitEvent = { ev -> trySend(ev) },
            failStream = { err -> close(err) }
        )
        subsByLocalId[localId] = sub

        val subscribeJob = launch {
            try {
                val ack = subscribe(path, kind, cursor, querySpec)
                if (subsByLocalId.containsKey(localId)) {
                    sub.serverSubscriptionId = ack.subscriptionId
                    sub.cursor = ack.cursor
                    subsByServerId[ack.subscriptionId] = sub
                    emitMatchingEvents(ack.deltas, sub)
                } else {
                    runCatching { unsubscribe(ack.subscriptionId) }
                }
            } catch (t: Throwable) {
                subsByLocalId.remove(localId)
                close(t)
            }
        }

        awaitClose {
            subscribeJob.cancel()
            val removed = subsByLocalId.remove(localId)
            val sid = removed?.serverSubscriptionId
            if (sid != null) {
                subsByServerId.remove(sid)
                if (!closed.get()) {
                    scope.launch {
                        runCatching { unsubscribe(sid) }
                    }
                }
            }
        }
    }

    private fun emitMatchingEvents(events: List<ChangeEvent>, sub: ActiveFlowSubscription) {
        for (ev in events) {
            if (sub.filters.isEmpty() || matchesFilters(ev, sub.filters)) {
                sub.emitEvent(ev)
            }
        }
    }

    private fun extractField(valItem: ZdbValue, fieldPath: String): ZdbValue {
        var cur = valItem
        for (seg in fieldPath.split('.')) {
            val obj = cur as? ZdbValue.ObjectVal ?: return ZdbValue.Absent
            cur = obj.fields[seg] ?: return ZdbValue.Absent
        }
        return cur
    }

    private fun utf8StartsWith(str: String, prefix: String): Boolean {
        val sb = str.toByteArray(java.nio.charset.StandardCharsets.UTF_8)
        val pb = prefix.toByteArray(java.nio.charset.StandardCharsets.UTF_8)
        if (pb.size > sb.size) return false
        for (i in pb.indices) {
            if (sb[i] != pb[i]) return false
        }
        return true
    }

    private fun matchesFilters(event: ChangeEvent, filters: List<QueryFilter>): Boolean {
        if (event.op == ChangeOp.DELETE || event.op == ChangeOp.VIEW_EXIT || event.op == ChangeOp.VIEW_INVALIDATE) return true
        if (event.afterOrDelta !is ZdbValue.ObjectVal) return false
        for (f in filters) {
            val fieldVal = if (f.field == "__path__") {
                ZdbValue.Str(event.recordPath)
            } else {
                extractField(event.afterOrDelta, f.field)
            }
            if (f.op == FilterOp.EXISTS) {
                val expected = (f.value as? ZdbValue.Bool)?.value ?: return false
                if ((fieldVal !is ZdbValue.Absent) != expected) return false
                continue
            }
            if (fieldVal is ZdbValue.Absent) return false
            when (f.op) {
                FilterOp.EQ -> if (ZdbValue.compare(fieldVal, f.value) != 0) return false
                FilterOp.NE -> if (ZdbValue.compare(fieldVal, f.value) == 0) return false
                FilterOp.LT -> if (ZdbValue.compare(fieldVal, f.value) >= 0) return false
                FilterOp.LE -> if (ZdbValue.compare(fieldVal, f.value) > 0) return false
                FilterOp.GT -> if (ZdbValue.compare(fieldVal, f.value) <= 0) return false
                FilterOp.GE -> if (ZdbValue.compare(fieldVal, f.value) < 0) return false
                FilterOp.IN -> {
                    val candidates = (f.value as? ZdbValue.ArrayVal)?.items ?: return false
                    if (candidates.none { ZdbValue.compare(fieldVal, it) == 0 }) return false
                }
                FilterOp.ARRAY_CONTAINS -> {
                    val items = (fieldVal as? ZdbValue.ArrayVal)?.items ?: return false
                    if (items.none { ZdbValue.compare(it, f.value) == 0 }) return false
                }
                FilterOp.STARTS_WITH -> {
                    val s = (fieldVal as? ZdbValue.Str)?.value ?: return false
                    val prefix = (f.value as? ZdbValue.Str)?.value ?: return false
                    if (!utf8StartsWith(s, prefix)) return false
                }
                FilterOp.ARRAY_CONTAINS_ANY -> {
                    val items = (fieldVal as? ZdbValue.ArrayVal)?.items ?: return false
                    val candidates = (f.value as? ZdbValue.ArrayVal)?.items ?: return false
                    if (candidates.isEmpty()) return false
                    val matched = items.any { elem -> candidates.any { cand -> ZdbValue.compare(elem, cand) == 0 } }
                    if (!matched) return false
                }
                FilterOp.NOT_IN -> {
                    val candidates = (f.value as? ZdbValue.ArrayVal)?.items ?: return false
                    if (candidates.any { ZdbValue.compare(fieldVal, it) == 0 }) return false
                }
                FilterOp.EXISTS -> {}
            }
        }
        return true
    }

    // --- Typed Collection ---

    fun <T> collection(
        path: String,
        serializer: KSerializer<T>,
        json: Json = ZdbValueConverter.defaultJson
    ): ZdbTypedCollection<T> = ZdbTypedCollection(path, serializer, this, json)

    inline fun <reified T> collection(
        path: String,
        json: Json = ZdbValueConverter.defaultJson
    ): ZdbTypedCollection<T> = collection(path, json.serializersModule.serializer<T>(), json)

    // --- ZdbDocumentOperations Conformance ---

    override suspend fun getRawValue(path: String): ZdbValue = get(path)

    override suspend fun setRawValue(path: String, value: ZdbValue, options: MutationOptions): MutationReceipt =
        set(path, value, options)

    override suspend fun updateRawFields(
        path: String,
        patch: Map<String, ZdbValue>,
        options: MutationOptions
    ): MutationReceipt = update(path, patch, options)

    override suspend fun deleteRawValue(path: String, options: MutationOptions): MutationReceipt =
        delete(path, options)

    override suspend fun listRawRecords(request: QueryRequest): List<RecordEnvelope> =
        query(request).items

    // --- ZdbTransport Blocking Conformance (for ZdbClient offline-first wrapper) ---

    override fun authenticate(token: String): AuthResp = runBlocking { authenticateAsync(token) }
    override fun executeQuery(req: QueryRequest): QueryResponse = runBlocking { query(req) }
    override fun executeExplain(req: QueryRequest): ExplainReport = runBlocking { explain(req) }
    override fun executeMutate(env: MutationEnvelope): MutationReceipt = runBlocking { mutateAsync(env) }
    override fun executeTx(tx: TxRequest): MutationReceipt = runBlocking { transaction(tx) }
    override fun pullChanges(partitionId: String, afterRevision: Long): SyncPullResp =
        runBlocking { syncPull(partitionId, afterRevision) }
    override fun pullChanges(partitionId: String, afterRevision: Long, afterOrdinal: Long?): SyncPullResp =
        runBlocking { syncPull(partitionId, afterRevision, afterOrdinal = afterOrdinal) }
    override fun pullChanges(
        partitionId: String, afterRevision: Long, expectedEpoch: Long?, afterOrdinal: Long?
    ): SyncPullResp = runBlocking { syncPull(partitionId, afterRevision, expectedEpoch, afterOrdinal) }
}

private suspend fun <T> CompletableFuture<T>.awaitFuture(): T = suspendCancellableCoroutine { cont ->
    whenComplete { result, error ->
        if (error != null) {
            val cause = if (error is java.util.concurrent.CompletionException && error.cause != null) {
                error.cause!!
            } else {
                error
            }
            cont.resumeWithException(cause)
        } else {
            cont.resume(result)
        }
    }
    cont.invokeOnCancellation {
        cancel(false)
    }
}
