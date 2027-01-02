package dev.zdb

import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.runBlocking
import java.io.Closeable
import java.io.File
import java.util.UUID
import java.util.concurrent.CancellationException
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.locks.ReentrantReadWriteLock
import kotlin.concurrent.read
import kotlin.concurrent.write

enum class ResultSource {
    CACHE,
    SERVER
}

data class ResultEnvelope<T>(
    val data: T,
    val source: ResultSource,
    val complete: Boolean,
    val pendingWrites: Boolean,
    val revision: Long,
    val databaseEpoch: Long = 0L,
    val nextPageCursor: PageCursor? = null,
    val includedRefs: List<RefResult> = emptyList(),
    /**
     * Vector distances aligned 1:1 with [data]. In hybrid queries, lexical-only hits carry
     * `Float.NaN`; use [normalizedDistances] or [finiteDistanceAt] for nullable access.
     */
    val distances: List<Float> = emptyList(),
    val scores: List<Float> = emptyList(),
    val bm25Scores: List<Float> = emptyList(),
    val aggregateResult: AggregateResult? = null,
    /** Great-circle geo distances in meters aligned 1:1 with [data] for geo NEAR queries. */
    val geoDistances: List<Float> = emptyList()
) {
    /** Vector distances normalized to `null` for non-finite (`NaN`) slots such as lexical-only hybrid hits. */
    val normalizedDistances: List<Float?>
        get() = distances.map { if (it.isFinite()) it else null }

    /** Geo distances normalized to `null` for non-finite slots. */
    val normalizedGeoDistances: List<Float?>
        get() = geoDistances.map { if (it.isFinite()) it else null }

    /** Returns the finite vector distance at [index], or `null` if absent or non-finite. */
    fun finiteDistanceAt(index: Int): Float? = distances.getOrNull(index)?.takeIf { it.isFinite() }

    /** Returns the finite geo distance (meters) at [index], or `null` if absent or non-finite. */
    fun finiteGeoDistanceAt(index: Int): Float? = geoDistances.getOrNull(index)?.takeIf { it.isFinite() }
}

data class EmbeddedOpenOptions(
    val allowAnonymous: Boolean? = null,
    val syncWal: Boolean? = null,
    val maxPayloadBytes: Int? = null,
    val jwtHs256Secret: String? = null,
    val jwtIssuer: String? = null,
    val jwtAudience: String? = null
) {
    fun toJsonOrNull(): String? {
        val parts = ArrayList<String>()
        if (allowAnonymous != null) parts.add("\"allow_anonymous\":$allowAnonymous")
        if (syncWal != null) parts.add("\"sync_wal\":$syncWal")
        if (maxPayloadBytes != null) parts.add("\"max_payload_bytes\":$maxPayloadBytes")
        if (jwtHs256Secret != null) parts.add("\"jwt_hs256_secret\":\"${escapeJson(jwtHs256Secret)}\"")
        if (jwtIssuer != null) parts.add("\"jwt_issuer\":\"${escapeJson(jwtIssuer)}\"")
        if (jwtAudience != null) parts.add("\"jwt_audience\":\"${escapeJson(jwtAudience)}\"")
        return if (parts.isEmpty()) null else "{${parts.joinToString(",")}}"
    }
}

data class MutationOptions(
    val clientId: String? = null,
    val mutationId: String? = null,
    val baseRevision: Long? = null,
    val recordGeneration: Long? = null
)

interface ZdbTransport : Closeable {
    val defaultClientId: String
    fun nextMutationId(): String
    fun authenticate(token: String): AuthResp
    fun executeQuery(req: QueryRequest): QueryResponse
    fun executeExplain(req: QueryRequest): ExplainReport
    fun executeMutate(env: MutationEnvelope): MutationReceipt
    fun executeTx(tx: TxRequest): MutationReceipt
    fun pullChanges(partitionId: String, afterRevision: Long): SyncPullResp
    fun pullChanges(partitionId: String, afterRevision: Long, afterOrdinal: Long?): SyncPullResp =
        pullChanges(partitionId, afterRevision)
    fun pullChanges(
        partitionId: String,
        afterRevision: Long,
        expectedEpoch: Long?,
        afterOrdinal: Long?
    ): SyncPullResp = pullChanges(partitionId, afterRevision, afterOrdinal)
}

/** Transports that can multiplex independent reads on one session. */
interface ConcurrentQueryTransport : ZdbTransport {
    suspend fun query(req: QueryRequest): QueryResponse
}

class ZdbEmbeddedEngine private constructor(
    private var handle: Long,
    override val defaultClientId: String
) : ZdbTransport {
    // Share calls while the native engine enforces its own read/write
    // ordering. A close or identity change drains all in-flight calls.
    private val lock = ReentrantReadWriteLock(true)
    private var identity: ByteArray? = null
    private var authFailed = false
    private val reqSeq = AtomicLong(1L)
    private val mutSeq = AtomicLong(1L)

    companion object {
        fun abiVersion(): Int = ZdbNative.nativeAbiVersion()

        fun open(
            dataDir: String,
            options: EmbeddedOpenOptions = EmbeddedOpenOptions(),
            clientId: String = "kotlin-local"
        ): ZdbEmbeddedEngine {
            val h = ZdbNative.nativeOpen(dataDir, options.toJsonOrNull())
            return ZdbEmbeddedEngine(h, clientId)
        }

        fun valueCompare(a: ZdbValue, b: ZdbValue): Int =
            ZdbNative.nativeValueCompare(WireCodec.encodeValue(a), WireCodec.encodeValue(b))

        fun bucketFnv1a(id: String, n: Int): Int =
            ZdbNative.nativeBucketFnv1a(id.strictUtf8(), n)
    }

    private fun requireHandle(): Long {
        val h = handle
        if (h == 0L) throw ZdbException(ZdbStatus.INTERNAL_ERROR, "ZdbEmbeddedEngine handle is closed")
        return h
    }

    override fun close() {
        lock.write {
            identity?.fill(0)
            identity = null
            if (handle != 0L) {
                ZdbNative.nativeClose(handle)
                handle = 0L
            }
        }
    }

    override fun nextMutationId(): String = "$defaultClientId-${mutSeq.getAndIncrement()}"

    override fun authenticate(token: String): AuthResp = lock.write {
        val h = requireHandle()
        identity?.fill(0)
        identity = null
        authFailed = true
        val bytes = token.strictUtf8()
        val reply = ZdbNative.nativeValidateAuth(h, bytes)
        val auth = WireCodec.parseResponseFrame(reply, MsgType.AUTH_RESP, WireCodec::decodeAuthResp)
        if (!auth.authenticated) throw ZdbException(ZdbStatus.PERMISSION_DENIED, "Authentication failed")
        identity = bytes
        authFailed = false
        auth
    }

    private fun operationIdentity(explicit: String?): ByteArray? {
        if (authFailed || explicit?.isEmpty() == true) {
            throw ZdbException(ZdbStatus.PERMISSION_DENIED, "A valid identity is required")
        }
        return explicit?.strictUtf8() ?: identity
    }

    fun getDirect(path: String, authContext: String? = null): ZdbValue = lock.read {
        val h = requireHandle()
        val authBytes = operationIdentity(authContext)
        val out = ZdbNative.nativeGet(h, path, authBytes)
        if (out.isEmpty()) ZdbValue.Absent else WireCodec.decodeValue(out)
    }

    fun registerIndex(def: IndexDef) = lock.read {
        val h = requireHandle()
        val fieldsJson = def.fields.joinToString(",") { f ->
            val dir = if (f.direction == SortDirection.DESC) "desc" else "asc"
            """{"name":"${escapeJson(f.name)}","direction":"$dir"}"""
        }
        val extra = StringBuilder()
        if (def.kind == IndexKind.VECTOR) {
            extra.append(""","dimensions":${def.vectorDimensions},"metric":"${def.vectorMetric.jsonName}","m":${def.vectorM},"ef_construction":${def.vectorEfConstruction}""")
        }
        if (def.kind == IndexKind.GEO) {
            extra.append(""","geo_min_level":${def.geoMinLevel},"geo_max_level":${def.geoMaxLevel}""")
        }
        if (def.collectionGroup) {
            extra.append(""","collection_group":true""")
        }
        val json = """{"id":${def.id},"name":"${escapeJson(def.name)}","collection_pattern":"${escapeJson(def.collectionPattern)}","kind":"${def.kind.jsonName}","state":"${def.state.jsonName}","max_array_index_elements":${def.maxArrayIndexElements},"fields":[$fieldsJson]$extra}"""
        val status = ZdbStatus.fromCode(ZdbNative.nativeRegisterIndex(h, json.strictUtf8()))
        if (status != ZdbStatus.OK) {
            throw ZdbException(status, "zdb_register_index failed for ${def.name}")
        }
    }

    fun registerPolicy(pattern: String, policy: PolicyDef) = lock.read {
        val h = requireHandle()
        val parts = ArrayList<String>()
        if (policy.canGet != null) parts.add(""""can_get":"${escapeJson(policy.canGet)}"""")
        if (policy.canList != null) parts.add(""""can_list":"${escapeJson(policy.canList)}"""")
        if (policy.canCreate != null) parts.add(""""can_create":"${escapeJson(policy.canCreate)}"""")
        if (policy.canUpdate != null) parts.add(""""can_update":"${escapeJson(policy.canUpdate)}"""")
        if (policy.canDelete != null) parts.add(""""can_delete":"${escapeJson(policy.canDelete)}"""")
        if (policy.memberships.isNotEmpty()) {
            val ms = policy.memberships.joinToString(",") { m ->
                """{"org_id":"${escapeJson(m.orgId)}","uid":"${escapeJson(m.uid)}","role":"${escapeJson(m.role)}"}"""
            }
            parts.add(""""memberships":[$ms]""")
        }
        val rulesJson = "{${parts.joinToString(",")}}"
        val status = ZdbStatus.fromCode(ZdbNative.nativeRegisterPolicy(h, pattern, rulesJson))
        if (status != ZdbStatus.OK) {
            throw ZdbException(status, "zdb_register_policy failed for $pattern")
        }
    }

    fun statsJson(): String = lock.read {
        ZdbNative.nativeStatsJson(requireHandle())
    }

    override fun executeQuery(req: QueryRequest): QueryResponse = executeQuery(req, null)

    fun executeQuery(req: QueryRequest, authContext: String?): QueryResponse = lock.read {
        val h = requireHandle()
        val frame = WireCodec.encodeQueryReq(reqSeq.getAndIncrement(), req)
        val resp = ZdbNative.nativeQueryAuth(h, frame, operationIdentity(authContext))
        WireCodec.parseResponseFrame(resp, MsgType.QUERY_RESP, WireCodec::decodeQueryResp)
    }

    override fun executeExplain(req: QueryRequest): ExplainReport = executeExplain(req, null)

    fun executeExplain(req: QueryRequest, authContext: String?): ExplainReport = lock.read {
        val h = requireHandle()
        val frame = WireCodec.encodeExplainReq(reqSeq.getAndIncrement(), req)
        val resp = ZdbNative.nativeExplainAuth(h, frame, operationIdentity(authContext))
        WireCodec.parseResponseFrame(resp, MsgType.EXPLAIN_RESP, WireCodec::decodeExplainResp)
    }

    override fun executeMutate(env: MutationEnvelope): MutationReceipt = executeMutate(env, null)

    fun executeMutate(env: MutationEnvelope, authContext: String?): MutationReceipt = lock.read {
        val h = requireHandle()
        val frame = WireCodec.encodeMutateReq(reqSeq.getAndIncrement(), env)
        val resp = ZdbNative.nativeMutateAuth(h, frame, operationIdentity(authContext))
        WireCodec.parseResponseFrame(resp, MsgType.MUTATE_RESP, WireCodec::decodeMutationReceipt)
    }

    override fun executeTx(tx: TxRequest): MutationReceipt = executeTx(tx, null)

    fun executeTx(tx: TxRequest, authContext: String?): MutationReceipt = lock.read {
        val h = requireHandle()
        val frame = WireCodec.encodeTxReq(reqSeq.getAndIncrement(), tx)
        val resp = ZdbNative.nativeMutateAuth(h, frame, operationIdentity(authContext))
        WireCodec.parseResponseFrame(resp, MsgType.TX_RESP, WireCodec::decodeMutationReceipt)
    }

    override fun pullChanges(partitionId: String, afterRevision: Long): SyncPullResp =
        pullChanges(partitionId, afterRevision, null, null)

    override fun pullChanges(partitionId: String, afterRevision: Long, afterOrdinal: Long?): SyncPullResp =
        pullChanges(partitionId, afterRevision, null, afterOrdinal)

    override fun pullChanges(
        partitionId: String, afterRevision: Long, expectedEpoch: Long?, afterOrdinal: Long?
    ): SyncPullResp = pullChanges(partitionId, afterRevision, expectedEpoch, afterOrdinal, null)

    fun pullChanges(
        partitionId: String, afterRevision: Long, expectedEpoch: Long?, afterOrdinal: Long?, authContext: String?
    ): SyncPullResp = lock.read {
        val h = requireHandle()
        val ordinal = normalizeUnsignedOrdinal(afterOrdinal) ?: 0xFFFFFFFFL
        val resp = ZdbNative.nativePullChangesChecked(
            h, partitionId, afterRevision, ordinal, expectedEpoch != null, expectedEpoch ?: 0L,
            operationIdentity(authContext)
        )
        WireCodec.parseResponseFrame(resp, MsgType.SYNC_PULL_RESP, WireCodec::decodeSyncPullResp)
    }
}

sealed class ZdbConflictResolution {
    data class RetryWith(
        val payload: ZdbValue,
        val op: MutationOp? = null,
        val recordGeneration: Long? = null,
        val overrideRecordGeneration: Boolean = false,
        val casExpectedRevision: Long? = null,
        val casExpectedGeneration: Long? = null
    ) : ZdbConflictResolution()

    data object Discard : ZdbConflictResolution()
}

data class ZdbConflictContext(
    val mutation: PendingMutation,
    val status: ZdbStatus,
    val message: String,
    val localValue: ZdbValue,
    val serverValue: ZdbValue,
    val serverRecord: RecordEnvelope? = null
) {
    fun retryWith(
        payload: ZdbValue,
        op: MutationOp? = null,
        recordGeneration: Long? = null,
        overrideRecordGeneration: Boolean = false,
        casExpectedRevision: Long? = null,
        casExpectedGeneration: Long? = null
    ): ZdbConflictResolution = ZdbConflictResolution.RetryWith(
        payload = payload,
        op = op,
        recordGeneration = recordGeneration,
        overrideRecordGeneration = overrideRecordGeneration,
        casExpectedRevision = casExpectedRevision,
        casExpectedGeneration = casExpectedGeneration
    )

    fun discard(): ZdbConflictResolution = ZdbConflictResolution.Discard
}

typealias ZdbConflictResolver = (ZdbConflictContext) -> ZdbConflictResolution?

data class ReconnectReport(
    val flushedCount: Int,
    val acknowledged: List<MutationReceipt>,
    val rejected: List<RejectedMutation>,
    val epochReset: Boolean,
    val pulledEvents: Int,
    val identityReset: Boolean = false,
    val incomplete: Boolean = false,
    val cursorExpired: Boolean = false
)

private data class WatcherEntry(
    val id: String,
    val path: String,
    val isCollection: Boolean,
    val query: QueryRequest?,
    val callback: (ResultEnvelope<List<RecordEnvelope>>) -> Unit
)

class ZdbClient(
    val transport: ZdbTransport,
    val store: OfflineStore = OfflineStore(),
    online: Boolean = true,
    val endpoint: String = "",
    val database: String = "",
    private val baseIdentity: OfflineIdentityBinding? = null,
    onConflict: ZdbConflictResolver? = null,
    val maxSyncPullPages: Int = 1000
) : Closeable {
    private val lock = Any()
    private val authLock = Any()
    @Volatile
    private var _isOnline: Boolean = online
    private val watchers = LinkedHashMap<String, WatcherEntry>()
    private var tokenRefresher: (() -> String?)? = null
    private var conflictResolver: ZdbConflictResolver? = onConflict

    companion object {
        fun openEmbedded(
            dataDir: String,
            offlineDir: File? = null,
            options: EmbeddedOpenOptions = EmbeddedOpenOptions(),
            clientId: String = "kotlin-local",
            expectedIdentity: OfflineIdentityBinding? = null
        ): ZdbClient {
            val engine = ZdbEmbeddedEngine.open(dataDir, options, clientId)
            val store = OfflineStore(offlineDir, expectedIdentity = expectedIdentity)
            return ZdbClient(engine, store, online = true, baseIdentity = expectedIdentity)
        }

        internal fun isServerOnlyRankedOrAggregate(req: QueryRequest): Boolean =
            req.hybrid != null || req.vector != null || req.aggregate != null || req.fulltext != null

        internal fun validateWatchSupported(req: QueryRequest) {
            if (req.hybrid != null) {
                throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "watch() is not supported on hybrid queries")
            }
            if (req.vector != null) {
                throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "watch() is not supported on vector queries")
            }
            if (req.aggregate != null) {
                throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "watch() is not supported on aggregate queries")
            }
            if (req.collectionGroup != null) {
                throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "watch() is not supported on collectionGroup queries")
            }
            if (req.geo != null) {
                throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "watch() is not supported on geo queries")
            }
        }
    }

    private fun performAuthentication(token: String): Pair<AuthResp, Boolean> = synchronized(authLock) {
        // Atomically advance authGeneration AND lock OfflineStore BEFORE calling transport.authenticate()
        // so concurrent reconnect()/outbox flushes/mutations/reads immediately fail closed while auth is in flight.
        val transitionGen = store.beginAuthTransition()
        val resp = try {
            transport.authenticate(token)
        } catch (t: Throwable) {
            store.failAuthTransition(transitionGen)
            throw t
        }
        val didReset = try {
            store.reconcileAuthenticatedIdentity(
                authResp = resp,
                endpoint = endpoint,
                database = database,
                baseIdentity = baseIdentity,
                token = token,
                expectedTransitionGeneration = transitionGen
            )
        } catch (t: Throwable) {
            store.failAuthTransition(transitionGen)
            throw t
        }
        resp to didReset
    }

    fun authenticate(token: String): AuthResp {
        val (resp, didReset) = performAuthentication(token)
        if (didReset) {
            notifyWatchers(null)
        }
        return resp
    }

    var isOnline: Boolean
        get() = _isOnline
        set(value) {
            _isOnline = value
        }

    fun setTokenRefresher(refresher: (() -> String?)?) {
        synchronized(lock) { tokenRefresher = refresher }
    }

    fun setConflictResolver(resolver: ZdbConflictResolver?) {
        synchronized(lock) { conflictResolver = resolver }
    }

    fun pendingConflicts(): List<PendingConflict> = store.pendingConflicts()

    fun at(path: String): ZdbBuilder = ZdbBuilder(this, path)

    /**
     * Returns a dedicated read-only [ZdbCollectionGroupBuilder] spanning all sub-collections
     * named [collectionId] without exposing document write methods (`set`/`patch`/`delete`) or `watch()`.
     */
    fun collectionGroup(
        collectionId: String,
        scopePrefix: String? = null,
        minDepth: Int? = null,
        maxDepth: Int? = null
    ): ZdbCollectionGroupBuilder {
        val spec = CollectionGroupSpec(collectionId, scopePrefix, minDepth, maxDepth)
        spec.validate()
        return ZdbCollectionGroupBuilder(this, spec)
    }

    override fun close() {
        transport.close()
    }

    private fun validateOnlinePageCursor(req: QueryRequest) {
        val pc = req.pageCursor
        if (pc != null && pc.queryHash == 0L) {
            throw ZdbException(
                ZdbStatus.INVALID_ARGUMENT,
                "offline-generated pageCursor cannot be resumed on server; restart pagination"
            )
        }
    }

    internal fun executeExactGet(req: QueryRequest): ResultEnvelope<ZdbValue> {
        val session = store.requireUnlockedSession("reading cached records")
        if (!_isOnline) {
            return store.readWithOverlay(req.path, req.includeRefs)
        }
        validateOnlinePageCursor(req)
        val resp = transport.executeQuery(req)
        store.assertSessionCurrent(session, "reading cached records")
        store.checkAndResetOnEpochChange(resp.databaseEpoch, expectedGeneration = session.authGeneration)
        if (resp.items.isNotEmpty()) {
            if (req.projection.isEmpty()) {
                store.putRecords(resp.items, resp.databaseEpoch, expectedGeneration = session.authGeneration)
            }
        } else {
            store.markAbsentFromServer(
                req.path,
                resp.snapshotRevision,
                resp.databaseEpoch,
                expectedGeneration = session.authGeneration
            )
        }
        store.assertSessionCurrent(session, "reading cached records")
        val hasPending = store.hasPendingWrites(req.path)
        if (hasPending) {
            val overlaid = store.readWithOverlay(req.path, req.includeRefs)
            return ResultEnvelope(
                data = overlaid.data,
                source = ResultSource.SERVER,
                complete = false,
                pendingWrites = true,
                revision = maxOf(resp.snapshotRevision, overlaid.revision),
                databaseEpoch = resp.databaseEpoch,
                includedRefs = if (req.includeRefs.isEmpty()) resp.includedRefs else overlaid.includedRefs
            )
        }
        return ResultEnvelope(
            data = resp.items.firstOrNull()?.payload ?: ZdbValue.Absent,
            source = ResultSource.SERVER,
            complete = true,
            pendingWrites = false,
            revision = resp.snapshotRevision,
            databaseEpoch = resp.databaseEpoch,
            includedRefs = resp.includedRefs
        )
    }

    internal fun executeList(req: QueryRequest): ResultEnvelope<List<RecordEnvelope>> {
        val session = store.requireUnlockedSession("listing cached records")
        if (!_isOnline) {
            return store.queryWithOverlay(req)
        }
        validateOnlinePageCursor(req)
        val resp = transport.executeQuery(req)
        store.assertSessionCurrent(session, "listing cached records")
        store.checkAndResetOnEpochChange(resp.databaseEpoch, expectedGeneration = session.authGeneration)
        if (resp.items.isNotEmpty() && req.projection.isEmpty()) {
            store.putRecords(resp.items, resp.databaseEpoch, expectedGeneration = session.authGeneration)
        }
        if (resp.nextPageCursor == null) {
            store.markQueryCoverageComplete(
                req = req,
                snapshotRevision = resp.snapshotRevision,
                partitionIdHint = resp.items.firstOrNull()?.partitionId,
                expectedGeneration = session.authGeneration
            )
        }
        store.assertSessionCurrent(session, "listing cached records")
        val scopePath = req.collectionGroup?.scopePrefix ?: if (req.collectionGroup != null) "/" else req.path
        val hasPending = store.hasPendingWrites(scopePath)
        val (finalItems, finalGeoDistances) = if (!hasPending || isServerOnlyRankedOrAggregate(req)) {
            // Never run local pending-write overlay replacement on ranked/server-only modes
            // (hybrid, vector, aggregate, fulltext) so server scores/distances/ranking never desync.
            resp.items to resp.geoDistances
        } else {
            val (overlaidItems, overlaidGeo) = store.overlayServerListWithGeo(resp.items, req)
            overlaidItems to (if (req.geo != null) overlaidGeo else resp.geoDistances)
        }
        return ResultEnvelope(
            data = finalItems,
            source = ResultSource.SERVER,
            complete = !hasPending,
            pendingWrites = hasPending,
            revision = resp.snapshotRevision,
            databaseEpoch = resp.databaseEpoch,
            nextPageCursor = resp.nextPageCursor,
            includedRefs = resp.includedRefs,
            distances = resp.distances,
            scores = resp.scores,
            bm25Scores = resp.bm25Scores,
            aggregateResult = resp.aggregateResult,
            geoDistances = finalGeoDistances
        )
    }

    internal fun executeAggregate(req: QueryRequest): ResultEnvelope<AggregateResult> {
        val session = store.requireUnlockedSession("aggregating records")
        if (!_isOnline) {
            throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "Server-side aggregations require an online connection")
        }
        validateOnlinePageCursor(req)
        val resp = transport.executeQuery(req)
        store.assertSessionCurrent(session, "aggregating records")
        store.checkAndResetOnEpochChange(resp.databaseEpoch, expectedGeneration = session.authGeneration)
        store.assertSessionCurrent(session, "aggregating records")
        val ar = resp.aggregateResult ?: AggregateResult(
            aliases = req.aggregate?.aggs?.map { it.alias } ?: emptyList(),
            groupBy = req.aggregate?.groupBy ?: emptyList(),
            groups = emptyList()
        )
        return ResultEnvelope(
            data = ar,
            source = ResultSource.SERVER,
            complete = true,
            pendingWrites = false,
            revision = resp.snapshotRevision,
            databaseEpoch = resp.databaseEpoch,
            aggregateResult = ar
        )
    }

    internal fun executeCount(req: QueryRequest): ResultEnvelope<Long> {
        val session = store.requireUnlockedSession("counting cached records")
        if (!_isOnline) {
            return store.countWithOverlay(req)
        }
        validateOnlinePageCursor(req)
        val resp = transport.executeQuery(req)
        store.assertSessionCurrent(session, "counting cached records")
        store.checkAndResetOnEpochChange(resp.databaseEpoch, expectedGeneration = session.authGeneration)
        store.assertSessionCurrent(session, "counting cached records")
        val scopePath = req.collectionGroup?.scopePrefix ?: if (req.collectionGroup != null) "/" else req.path
        val hasPending = store.hasPendingWrites(scopePath)
        if (!hasPending || isServerOnlyRankedOrAggregate(req)) {
            return ResultEnvelope(
                data = resp.count,
                source = ResultSource.SERVER,
                complete = !hasPending,
                pendingWrites = hasPending,
                revision = resp.snapshotRevision,
                databaseEpoch = resp.databaseEpoch
            )
        }
        val overlaidCount = store.countOverlayIfComplete(resp.count, req, resp.snapshotRevision)
        if (overlaidCount != null) {
            return ResultEnvelope(
                data = overlaidCount,
                source = ResultSource.CACHE,
                complete = true,
                pendingWrites = true,
                revision = resp.snapshotRevision,
                databaseEpoch = resp.databaseEpoch
            )
        }
        return ResultEnvelope(
            data = resp.count,
            source = ResultSource.SERVER,
            complete = false,
            pendingWrites = true,
            revision = resp.snapshotRevision,
            databaseEpoch = resp.databaseEpoch
        )
    }

    internal fun executeMutate(env: MutationEnvelope): MutationReceipt {
        val session = store.requireUnlockedSession("mutating records")
        val meta = store.metadata()
        val maxRev = meta.partitionRevisions.values.maxOrNull() ?: 0L
        val enriched = env.copy(baseRevision = if (env.baseRevision != 0L) env.baseRevision else maxRev)

        if (!_isOnline) {
            val pending = PendingMutation(
                clientId = enriched.clientId,
                mutationId = enriched.mutationId,
                baseRevision = enriched.baseRevision,
                recordGeneration = enriched.recordGeneration,
                op = enriched.op,
                path = enriched.path,
                payload = enriched.payload,
                casExpectedRevision = enriched.casExpectedRevision,
                casExpectedGeneration = enriched.casExpectedGeneration
            )
            store.enqueueMutation(pending, expectedGeneration = session.authGeneration)
            if (store.isSessionCurrent(session)) {
                notifyWatchers(enriched.path)
            }
            return MutationReceipt(
                revision = enriched.baseRevision,
                generation = enriched.recordGeneration ?: 1L,
                status = ZdbStatus.OK,
                result = enriched.payload
            )
        }

        if (store.pendingCount() > 0) {
            try {
                flushPendingOutbox(session)
            } catch (_: Throwable) {
                store.assertSessionCurrent(session, "mutating records")
                val pending = PendingMutation(
                    clientId = enriched.clientId,
                    mutationId = enriched.mutationId,
                    baseRevision = enriched.baseRevision,
                    recordGeneration = enriched.recordGeneration,
                    op = enriched.op,
                    path = enriched.path,
                    payload = enriched.payload,
                    casExpectedRevision = enriched.casExpectedRevision,
                    casExpectedGeneration = enriched.casExpectedGeneration
                )
                store.enqueueMutation(pending, expectedGeneration = session.authGeneration)
                if (store.isSessionCurrent(session)) {
                    notifyWatchers(enriched.path)
                }
                return MutationReceipt(
                    revision = enriched.baseRevision,
                    generation = enriched.recordGeneration ?: 1L,
                    status = ZdbStatus.OK,
                    result = enriched.payload
                )
            }
        }

        store.assertSessionCurrent(session, "mutating records")
        val receipt = transport.executeMutate(enriched)
        store.assertSessionCurrent(session, "mutating records")
        runCatching {
            val resp = transport.executeQuery(QueryRequest(path = enriched.path, exactGet = true))
            if (store.isSessionCurrent(session)) {
                store.checkAndResetOnEpochChange(resp.databaseEpoch, expectedGeneration = session.authGeneration)
                if (resp.items.isNotEmpty()) {
                    store.putRecords(resp.items, resp.databaseEpoch, expectedGeneration = session.authGeneration)
                } else {
                    store.markAbsentFromServer(
                        enriched.path,
                        maxOf(receipt.revision, resp.snapshotRevision),
                        resp.databaseEpoch,
                        expectedGeneration = session.authGeneration
                    )
                }
            }
        }
        if (store.isSessionCurrent(session)) {
            notifyWatchers(enriched.path)
        }
        return receipt
    }

    private data class FlushOutcome(
        val flushedCount: Int,
        val acknowledged: List<MutationReceipt>,
        val rejected: List<RejectedMutation>,
        val touchedPartitions: Set<String>
    )

    private fun flushPendingOutbox(session: OfflineSessionToken): FlushOutcome {
        store.assertSessionCurrent(session, "flushing outbox")
        val pending = store.pendingOutbox()
        var flushed = 0
        val acknowledged = ArrayList<MutationReceipt>()
        val rejected = ArrayList<RejectedMutation>()
        val touchedPartitions = LinkedHashSet<String>()

        for (mut in pending) {
            // Re-verify authGeneration & identity BEFORE EACH queued mutation send.
            store.assertSessionCurrent(session, "flushing outbox")
            store.resolvePartitionId(mut.path)?.let { touchedPartitions.add(it) }
            try {
                val receipt = transport.executeMutate(mut.toEnvelope())
                store.assertSessionCurrent(session, "flushing outbox")
                if (receipt.status != ZdbStatus.OK) {
                    throw ZdbException(receipt.status, "Mutation rejected with status ${receipt.status}")
                }
                store.removeOutboxMutation(mut.clientId, mut.mutationId, expectedGeneration = session.authGeneration)
                flushed++
                acknowledged.add(receipt)
                refreshLocalCacheAfterAck(mut.path, receipt, session)
            } catch (ex: ZdbException) {
                store.assertSessionCurrent(session, "flushing outbox")
                val resolver = synchronized(lock) { conflictResolver }
                if (isConflictStatus(ex.status) && resolver != null) {
                    when (val outcome = resolveOutboxConflict(mut, ex, resolver, session)) {
                        is ConflictOutcome.Resolved -> {
                            store.removeOutboxMutation(
                                mut.clientId,
                                mut.mutationId,
                                expectedGeneration = session.authGeneration
                            )
                            flushed++
                            acknowledged.add(outcome.receipt)
                            refreshLocalCacheAfterAck(mut.path, outcome.receipt, session)
                        }
                        is ConflictOutcome.Discarded -> {
                            store.removeOutboxMutation(
                                mut.clientId,
                                mut.mutationId,
                                expectedGeneration = session.authGeneration
                            )
                            rejected.add(RejectedMutation(mut, outcome.error))
                        }
                        is ConflictOutcome.Unresolved -> {
                            store.recordConflict(
                                PendingConflict(mut, outcome.error.status, outcome.error.message ?: ""),
                                expectedGeneration = session.authGeneration
                            )
                            rejected.add(RejectedMutation(mut, outcome.error))
                        }
                    }
                } else if (isPermanentRejection(ex.status)) {
                    // Durably retain unresolved conflicts/rejections instead of silently deleting them
                    store.recordConflict(
                        PendingConflict(mut, ex.status, ex.message ?: ""),
                        expectedGeneration = session.authGeneration
                    )
                    rejected.add(RejectedMutation(mut, ex))
                } else {
                    throw ex
                }
            }
        }
        return FlushOutcome(flushed, acknowledged, rejected, touchedPartitions)
    }

    private sealed class ConflictOutcome {
        data class Resolved(val receipt: MutationReceipt) : ConflictOutcome()
        data class Discarded(val error: ZdbException) : ConflictOutcome()
        data class Unresolved(val error: ZdbException) : ConflictOutcome()
    }

    private fun refreshLocalCacheAfterAck(path: String, receipt: MutationReceipt, session: OfflineSessionToken) {
        runCatching {
            val resp = transport.executeQuery(QueryRequest(path = path, exactGet = true))
            if (store.isSessionCurrent(session)) {
                store.checkAndResetOnEpochChange(resp.databaseEpoch, expectedGeneration = session.authGeneration)
                if (resp.items.isNotEmpty()) {
                    store.putRecords(resp.items, resp.databaseEpoch, expectedGeneration = session.authGeneration)
                } else {
                    store.markAbsentFromServer(
                        path,
                        maxOf(receipt.revision, resp.snapshotRevision),
                        resp.databaseEpoch,
                        expectedGeneration = session.authGeneration
                    )
                }
            }
        }
    }

    private fun resolveOutboxConflict(
        originalMutation: PendingMutation,
        initialError: ZdbException,
        resolver: ZdbConflictResolver,
        session: OfflineSessionToken
    ): ConflictOutcome {
        val boundaryPath = store.boundaries.resolve(originalMutation.path)?.boundaryPath ?: originalMutation.path
        val maxConflictRetries = 3
        var curMut = originalMutation
        var curErr = initialError

        for (attempt in 0 until maxConflictRetries) {
            store.assertSessionCurrent(session, "resolving conflict")

            var serverRecord: RecordEnvelope? = null
            var serverValue: ZdbValue = ZdbValue.Absent
            val fetchedResp = runCatching {
                transport.executeQuery(QueryRequest(path = boundaryPath, exactGet = true))
            }.getOrNull()
            if (fetchedResp != null) {
                store.assertSessionCurrent(session, "resolving conflict")
                runCatching {
                    store.checkAndResetOnEpochChange(
                        fetchedResp.databaseEpoch,
                        expectedGeneration = session.authGeneration
                    )
                    if (fetchedResp.items.isNotEmpty()) {
                        store.putRecords(
                            fetchedResp.items,
                            fetchedResp.databaseEpoch,
                            expectedGeneration = session.authGeneration
                        )
                    } else {
                        store.markAbsentFromServer(
                            boundaryPath,
                            fetchedResp.snapshotRevision,
                            fetchedResp.databaseEpoch,
                            expectedGeneration = session.authGeneration
                        )
                    }
                }
                val first = fetchedResp.items.firstOrNull()
                if (first != null && !first.deleted) {
                    serverRecord = first
                    serverValue = first.payload
                }
            } else {
                val cached = store.cachedRecord(boundaryPath)
                if (cached != null) {
                    serverRecord = cached
                    serverValue = cached.payload
                }
            }

            val localOverlay = store.readWithOverlay(boundaryPath)
            val localValue = if (localOverlay.data is ZdbValue.Absent) curMut.payload else localOverlay.data

            val ctx = ZdbConflictContext(
                mutation = curMut,
                status = curErr.status,
                message = curErr.message ?: "",
                localValue = localValue,
                serverValue = serverValue,
                serverRecord = serverRecord
            )
            val decision = resolver(ctx)
            store.assertSessionCurrent(session, "resolving conflict")

            when (decision) {
                null -> return ConflictOutcome.Unresolved(curErr)
                is ZdbConflictResolution.Discard -> return ConflictOutcome.Discarded(curErr)
                is ZdbConflictResolution.RetryWith -> {
                    val nextOp = decision.op ?: curMut.op
                    val nextMutationId = transport.nextMutationId()
                    val nextGen = when {
                        decision.overrideRecordGeneration -> decision.recordGeneration
                        decision.recordGeneration != null -> decision.recordGeneration
                        curMut.recordGeneration != null -> serverRecord?.generation
                        else -> null
                    }
                    val nextCasRev = decision.casExpectedRevision
                        ?: if (nextOp == MutationOp.COMPARE_AND_SET) {
                            serverRecord?.revision ?: curMut.casExpectedRevision
                        } else {
                            curMut.casExpectedRevision
                        }
                    val nextCasGen = decision.casExpectedGeneration
                        ?: if (nextOp == MutationOp.COMPARE_AND_SET) {
                            serverRecord?.generation ?: curMut.casExpectedGeneration
                        } else {
                            curMut.casExpectedGeneration
                        }

                    val retryEnv = MutationEnvelope(
                        clientId = curMut.clientId,
                        mutationId = nextMutationId,
                        baseRevision = serverRecord?.revision ?: curMut.baseRevision,
                        recordGeneration = nextGen,
                        op = nextOp,
                        path = curMut.path,
                        payload = decision.payload,
                        casExpectedRevision = nextCasRev,
                        casExpectedGeneration = nextCasGen
                    )

                    try {
                        val receipt = transport.executeMutate(retryEnv)
                        store.assertSessionCurrent(session, "resolving conflict")
                        if (receipt.status == ZdbStatus.OK) {
                            return ConflictOutcome.Resolved(receipt)
                        }
                        val nextErr = ZdbException(receipt.status, "Conflict retry rejected with status ${receipt.status}")
                        if (isConflictStatus(receipt.status)) {
                            curMut = curMut.copy(
                                mutationId = nextMutationId,
                                baseRevision = retryEnv.baseRevision,
                                recordGeneration = nextGen,
                                op = nextOp,
                                payload = decision.payload,
                                casExpectedRevision = nextCasRev,
                                casExpectedGeneration = nextCasGen
                            )
                            curErr = nextErr
                            continue
                        }
                        return ConflictOutcome.Unresolved(nextErr)
                    } catch (retryEx: ZdbException) {
                        store.assertSessionCurrent(session, "resolving conflict")
                        if (isConflictStatus(retryEx.status)) {
                            curMut = curMut.copy(
                                mutationId = nextMutationId,
                                baseRevision = retryEnv.baseRevision,
                                recordGeneration = nextGen,
                                op = nextOp,
                                payload = decision.payload,
                                casExpectedRevision = nextCasRev,
                                casExpectedGeneration = nextCasGen
                            )
                            curErr = retryEx
                            continue
                        }
                        if (isPermanentRejection(retryEx.status)) {
                            return ConflictOutcome.Unresolved(retryEx)
                        }
                        throw retryEx
                    }
                }
            }
        }
        return ConflictOutcome.Unresolved(curErr)
    }

    internal fun addWatch(
        path: String,
        isCollection: Boolean,
        query: QueryRequest?,
        callback: (ResultEnvelope<List<RecordEnvelope>>) -> Unit
    ): () -> Unit {
        if (query != null) {
            validateWatchSupported(query)
            if (_isOnline) {
                validateOnlinePageCursor(query)
            }
        }
        val id = UUID.randomUUID().toString()
        val entry = WatcherEntry(id, path, isCollection, query, callback)
        synchronized(lock) { watchers[id] = entry }

        if (!store.isIdentityLocked) {
            val session = store.captureSession()
            if (isCollection && query != null) {
                val res = executeList(query)
                if (store.isSessionCurrent(session)) {
                    callback(res)
                }
            } else {
                val env = executeExactGet(QueryRequest(path = path, exactGet = true))
                if (store.isSessionCurrent(session)) {
                    val items = if (env.data is ZdbValue.Absent) {
                        emptyList()
                    } else {
                        listOf(RecordEnvelope("", path, env.revision, 1L, false, env.data))
                    }
                    callback(
                        ResultEnvelope(
                            data = items,
                            source = env.source,
                            complete = env.complete,
                            pendingWrites = env.pendingWrites,
                            revision = env.revision,
                            databaseEpoch = env.databaseEpoch
                        )
                    )
                }
            }
        }

        return {
            synchronized(lock) { watchers.remove(id) }
        }
    }

    private fun notifyWatchers(affectedPath: String?) {
        val current = synchronized(lock) { watchers.values.toList() }
        for (w in current) {
            if (affectedPath != null) {
                val related = w.path == affectedPath ||
                    affectedPath.startsWith("${w.path}/") ||
                    w.path.startsWith("$affectedPath/") ||
                    w.path == "/"
                if (!related) continue
            }
            if (w.isCollection && w.query != null) {
                runCatching { store.queryWithOverlay(w.query) }.getOrNull()?.let { w.callback(it) }
            } else {
                val env = store.readWithOverlay(w.path)
                val items = if (env.data is ZdbValue.Absent) {
                    emptyList()
                } else {
                    listOf(RecordEnvelope("", w.path, env.revision, 1L, false, env.data))
                }
                w.callback(
                    ResultEnvelope(
                        data = items,
                        source = env.source,
                        complete = env.complete,
                        pendingWrites = env.pendingWrites,
                        revision = env.revision,
                        databaseEpoch = env.databaseEpoch
                    )
                )
            }
        }
    }

    internal fun executeExplain(req: QueryRequest): ExplainReport {
        store.requireUnlockedSession("explaining query")
        validateOnlinePageCursor(req)
        return transport.executeExplain(req)
    }

    internal fun executeTx(tx: TxRequest): MutationReceipt {
        val session = store.requireUnlockedSession("executing transaction")
        val receipt = transport.executeTx(tx)
        store.assertSessionCurrent(session, "executing transaction")
        return receipt
    }

    fun reconnect(
        partitions: List<String> = emptyList(),
        onTokenRefresh: (() -> String?)? = null
    ): ReconnectReport {
        if (store.isAuthTransitionInProgress) {
            throw ZdbException(
                ZdbStatus.PERMISSION_DENIED,
                "Offline store authentication transition is in progress; cannot reconnect while authenticate() is in flight"
            )
        }
        var identityReset = false
        val refresher = onTokenRefresh ?: synchronized(lock) { tokenRefresher }
        val token = refresher?.invoke()
        if (token != null) {
            val (_, didReset) = performAuthentication(token)
            identityReset = didReset
        }

        // Never replay outbox if identity is still locked or an auth transition is in progress!
        val session = store.requireUnlockedSession("reconnecting and replaying outbox")

        _isOnline = true

        val flushRes = flushPendingOutbox(session)
        store.assertSessionCurrent(session, "reconnecting")

        var epochReset = false
        var cursorExpired = false
        var incomplete = false
        var pulledEvents = 0
        val meta = store.metadata()
        val targetPartitions = LinkedHashSet<String>()
        targetPartitions.addAll(partitions)
        targetPartitions.addAll(meta.partitionRevisions.keys)
        targetPartitions.addAll(meta.partitionCheckpoints.keys)
        targetPartitions.addAll(flushRes.touchedPartitions)
        targetPartitions.addAll(store.recoveryPartitions())
        for (watcher in synchronized(lock) { watchers.values.toList() }) {
            val query = watcher.query
            val id = if (query != null) store.boundaries.resolveCollectionPartition(query.path)
                else store.boundaries.resolve(watcher.path)?.partitionId
            if (id != null) targetPartitions.add(id)
        }

        val pageCap = maxOf(1, maxSyncPullPages)
        val sortedPartitions = targetPartitions.sorted()
        var partitionIdx = 0
        var epochRestartCount = 0
        val maxEpochRestarts = 2

        while (partitionIdx < sortedPartitions.size) {
            val pid = sortedPartitions[partitionIdx]
            store.assertSessionCurrent(session, "reconnecting")
            var curCp = store.partitionCheckpoint(pid)
            var pages = 0
            var restartAllForEpoch = false
            try {
                while (pages < pageCap) {
                    pages += 1
                    store.assertSessionCurrent(session, "reconnecting")
                    val localEpoch = store.metadata().databaseEpoch
                    val expectedEpoch: Long? = if (localEpoch > 0L) localEpoch else null
                    val pull = transport.pullChanges(pid, curCp.revision, expectedEpoch, curCp.normalizedOrdinal)
                    store.assertSessionCurrent(session, "reconnecting")
                    // If server epoch differs from our known localEpoch (> 0), DISCARD this
                    // obsolete-cursor response, clear local cache & checkpoints, update databaseEpoch,
                    // and restart syncPull cleanly from (0L, null) under the new epoch.
                    if (localEpoch > 0L && pull.databaseEpoch != 0L && pull.databaseEpoch != localEpoch) {
                        store.resetForReconnect(pull.databaseEpoch, targetPartitions, session.authGeneration)
                        epochReset = true
                        pulledEvents = 0
                        if (epochRestartCount < maxEpochRestarts) {
                            epochRestartCount += 1
                            restartAllForEpoch = true
                        } else {
                            incomplete = true
                        }
                        break
                    }
                    if (localEpoch == 0L && pull.databaseEpoch != 0L) {
                        store.checkAndResetOnEpochChange(
                            pull.databaseEpoch,
                            expectedGeneration = session.authGeneration
                        )
                    }
                    if (pull.snapshotRequired) {
                        if (!resyncPartitionSnapshot(pid, session)) incomplete = true
                        break
                    }
                    store.applySyncPull(pull, pid, expectedGeneration = session.authGeneration)
                    pulledEvents += pull.events.size
                    if (!pull.hasMore) {
                        break
                    }
                    if (pages >= pageCap) {
                        incomplete = true
                        break
                    }
                    val nextCp = store.partitionCheckpoint(pid)
                    // No-progress guard against misbehaving server returning hasMore=true without advancing
                    if (nextCp == curCp) {
                        incomplete = true
                        break
                    }
                    curCp = nextCp
                }
            } catch (ex: ZdbException) {
                if (ex.status == ZdbStatus.FORCE_RESYNC) {
                    store.assertSessionCurrent(session, "reconnecting")
                    store.resetForReconnect(0L, targetPartitions, session.authGeneration)
                    epochReset = true
                    pulledEvents = 0
                    if (epochRestartCount < maxEpochRestarts) {
                        epochRestartCount += 1
                        restartAllForEpoch = true
                    } else {
                        incomplete = true
                    }
                } else if (ex.status == ZdbStatus.CURSOR_EXPIRED) {
                    store.assertSessionCurrent(session, "reconnecting")
                    cursorExpired = true
                    if (!resyncPartitionSnapshot(pid, session)) incomplete = true
                } else {
                    throw ex
                }
            }
            if (restartAllForEpoch) {
                partitionIdx = 0
            } else {
                partitionIdx += 1
            }
        }

        store.assertSessionCurrent(session, "reconnecting")
        notifyWatchers(null)
        return ReconnectReport(
            flushedCount = flushRes.flushedCount,
            acknowledged = flushRes.acknowledged,
            rejected = flushRes.rejected,
            epochReset = epochReset,
            pulledEvents = pulledEvents,
            identityReset = identityReset,
            incomplete = incomplete,
            cursorExpired = cursorExpired
        )
    }

    private fun refreshRequests(seed: OfflineStore.PartitionRefresh): List<QueryRequest> {
        val paths = seed.records.filterValues { !it.deleted }.keys.toSortedSet()
        seed.retryPaths?.let { paths.addAll(it) }
        val queries = mutableListOf<QueryRequest>()
        val watchersSnapshot = synchronized(lock) { watchers.values.toList() }
        for (watcher in watchersSnapshot) {
            val q = watcher.query
            if (q != null) {
                if (q.pageCursor?.queryHash != 0L && store.boundaries.resolveCollectionPartition(q.path) == seed.id) {
                    // A refresh starts at the first page and repopulates whole records.
                    queries.add(q.copy(pageCursor = null, projection = emptyList(), includeRefs = emptyList()))
                }
            } else {
                val boundary = store.boundaries.resolve(watcher.path)
                if (boundary?.partitionId == seed.id) paths.add(boundary.boundaryPath)
            }
        }
        if (paths.isEmpty() && queries.isEmpty()) {
            val path = store.boundaries.implicitCollection(seed.id)
            if (path != null && store.boundaries.resolveCollectionPartition(path) == seed.id) {
                queries.add(QueryRequest(path = path))
            }
        }
        return queries + paths.map { QueryRequest(path = it, exactGet = true) }
    }

    private fun readRefreshWindow(
        channel: ConcurrentQueryTransport,
        requests: List<QueryRequest>,
        session: OfflineSessionToken
    ): Map<String, Result<QueryResponse>> = runBlocking {
        requests.map { request ->
            async {
                val response = try {
                    store.assertSessionCurrent(session, "resyncing partition")
                    Result.success(channel.query(request))
                } catch (e: Exception) {
                    if (e is CancellationException || e is InterruptedException) throw e
                    Result.failure(e)
                }
                request.path to response
            }
        }.awaitAll().toMap()
    }

    private fun resyncPartitionSnapshot(partitionId: String, session: OfflineSessionToken): Boolean {
        val seed = store.beginPartitionRefresh(partitionId, session.authGeneration)
        var epoch = seed.epoch
        var floor: Long? = null
        val records = linkedMapOf<String, RecordEnvelope>()
        val coverage = mutableListOf<Pair<QueryRequest, Long>>()
        val requests = refreshRequests(seed)
        var pending = emptyMap<String, Result<QueryResponse>>()
        for ((index, root) in requests.withIndex()) {
            // Only complete rows enter records. A projection, count or
            // missing match cannot replace a cached document read.
            if (root.exactGet && root.path in records) continue
            val collected = hashSetOf<String>()
            val continuations = hashSetOf<String>()
            var request = root
            var pages = 0
            var snapshot: Long? = null
            while (true) {
                if (Thread.currentThread().isInterrupted) throw InterruptedException()
                store.assertSessionCurrent(session, "resyncing partition")
                val page = try {
                    if (root.exactGet && transport is ConcurrentQueryTransport) {
                        if (root.path !in pending) {
                            val batch = requests.subList(index, requests.size).asSequence()
                                .takeWhile { it.exactGet }.filter { it.path !in records }.take(8).toList()
                            pending = readRefreshWindow(transport, batch, session)
                            store.assertSessionCurrent(session, "resyncing partition")
                            // A denial must take precedence over a transient
                            // failure in another slot of the same window.
                            for (reply in pending.values) {
                                val error = reply.exceptionOrNull()
                                if (error is ZdbException && error.status == ZdbStatus.PERMISSION_DENIED) throw error
                            }
                        }
                        val response = pending.getValue(root.path)
                        val error = response.exceptionOrNull()
                        if (error is java.io.IOException || error is java.util.concurrent.TimeoutException ||
                            (error is ZdbException && error.status == ZdbStatus.INTERNAL_ERROR)
                        ) {
                            store.assertSessionCurrent(session, "retrying exact read")
                            transport.executeQuery(root)
                        } else response.getOrThrow()
                    } else transport.executeQuery(request)
                } catch (err: Exception) {
                    store.assertSessionCurrent(session, "resyncing partition")
                    if (err is CancellationException || err is InterruptedException) throw err
                    if (err is ZdbException && err.status == ZdbStatus.PERMISSION_DENIED) {
                        store.resetPartitionCache(partitionId, expectedGeneration = session.authGeneration)
                        throw err
                    }
                    return false
                }
                if (Thread.currentThread().isInterrupted) throw InterruptedException()
                store.assertSessionCurrent(session, "resyncing partition")
                if ((epoch != 0L && page.databaseEpoch != epoch) ||
                    (snapshot != null && snapshot != page.snapshotRevision) ||
                    (root.exactGet && page.items.size > 1) ||
                    page.items.any {
                        it.partitionId != partitionId || (root.exactGet && it.path != root.path) ||
                            (!root.exactGet && !collected.add(it.path))
                    }
                ) return false
                epoch = page.databaseEpoch
                snapshot = page.snapshotRevision
                // A masked empty page prevents this refresh from advancing the checkpoint.
                floor = minOf(floor ?: page.snapshotRevision, page.snapshotRevision)
                if (root.projection.isEmpty() && !root.countOnly) {
                    for (row in page.items) {
                        if (row.revision >= (records[row.path]?.revision ?: 0L)) records[row.path] = row
                    }
                }
                val next = page.nextPageCursor
                if (next == null) {
                    coverage.add(root to page.snapshotRevision)
                    break
                }
                pages += 1
                val previous = request.pageCursor
                if (root.exactGet || pages >= maxOf(1, maxSyncPullPages) || !continuations.add(next.lastPath) ||
                    next.queryHash == 0L || next.databaseEpoch != epoch || next.snapshotRevision != page.snapshotRevision ||
                    (previous != null && (previous.queryHash != next.queryHash || previous.securityVersion != next.securityVersion))
                ) return false
                request = root.copy(pageCursor = next)
            }
        }
        if (Thread.currentThread().isInterrupted) throw InterruptedException()
        return store.commitPartitionRefresh(
            seed, records, epoch, floor ?: return false, coverage, session.authGeneration
        )
    }

    private fun isConflictStatus(status: ZdbStatus): Boolean = when (status) {
        ZdbStatus.RECEIPT_EXPIRED,
        ZdbStatus.CAS_CONFLICT,
        ZdbStatus.GENERATION_MISMATCH,
        ZdbStatus.TX_CONFLICT -> true
        else -> false
    }

    private fun isPermanentRejection(status: ZdbStatus): Boolean = when (status) {
        ZdbStatus.GENERATION_MISMATCH,
        ZdbStatus.RECORD_DELETED,
        ZdbStatus.CAS_CONFLICT,
        ZdbStatus.TX_CONFLICT,
        ZdbStatus.CROSS_PARTITION_TX_NOT_SUPPORTED,
        ZdbStatus.TYPE_MISMATCH,
        ZdbStatus.NUMERIC_OVERFLOW,
        ZdbStatus.RECEIPT_EXPIRED,
        ZdbStatus.BATCH_LIMIT_EXCEEDED,
        ZdbStatus.PERMISSION_DENIED,
        ZdbStatus.RECORD_TOO_LARGE,
        ZdbStatus.SCHEMA_VALIDATION_FAILED,
        ZdbStatus.ARRAY_INDEX_LIMIT_EXCEEDED,
        ZdbStatus.INVALID_PATH,
        ZdbStatus.INVALID_ARGUMENT -> true
        else -> false
    }
}

class ZdbBuilder internal constructor(
    private val client: ZdbClient,
    private val path: String
) {
    private val filters = ArrayList<QueryFilter>()
    private val orGroupsList = ArrayList<List<QueryFilter>>()
    private var fulltextVal: FulltextQuery? = null
    private val orderByList = ArrayList<QueryOrderBy>()
    private var limitVal: Int? = null
    private var shallowVal = false
    private var depthVal: Int? = null
    private val projectionList = ArrayList<String>()
    private var countOnlyVal = false
    private val includeRefsList = ArrayList<String>()
    private var pageCursorVal: PageCursor? = null
    private var vectorVal: VectorQuery? = null
    private var hybridVal: HybridRrfSpec? = null
    private val aggExprs = ArrayList<AggExpr>()
    private val groupByFields = ArrayList<String>()
    private val groupOrderByList = ArrayList<QueryOrderBy>()
    private var groupLimitVal: Int? = null
    private var geoVal: GeoQuery? = null
    private var collectionGroupVal: CollectionGroupSpec? = null
    private var hasQueryModifiers = false

    fun where(field: String, op: FilterOp, value: ZdbValue): ZdbBuilder = apply {
        hasQueryModifiers = true
        filters.add(QueryFilter(field, op, value))
    }

    fun where(field: String, op: String, value: ZdbValue): ZdbBuilder =
        where(field, FilterOp.parse(op), value)

    fun or(groups: List<List<QueryFilter>>): ZdbBuilder = apply {
        hasQueryModifiers = true
        orGroupsList.addAll(groups)
    }

    fun fulltext(query: String, field: String = ""): ZdbBuilder = apply {
        hasQueryModifiers = true
        fulltextVal = FulltextQuery(field = field, query = query)
    }

    fun orderBy(field: String, direction: SortDirection = SortDirection.ASC): ZdbBuilder = apply {
        hasQueryModifiers = true
        orderByList.add(QueryOrderBy(field, direction))
    }

    fun orderBy(field: String, direction: String): ZdbBuilder =
        orderBy(field, SortDirection.parse(direction))

    fun limit(n: Int): ZdbBuilder = apply {
        hasQueryModifiers = true
        limitVal = n
    }

    fun shallow(enabled: Boolean = true): ZdbBuilder = apply {
        hasQueryModifiers = true
        shallowVal = enabled
    }

    fun depth(n: Int): ZdbBuilder = apply {
        hasQueryModifiers = true
        depthVal = n
    }

    fun select(vararg fields: String): ZdbBuilder = apply {
        hasQueryModifiers = true
        projectionList.addAll(fields)
    }

    fun countOnly(enabled: Boolean = true): ZdbBuilder = apply {
        hasQueryModifiers = true
        countOnlyVal = enabled
    }

    fun include(vararg refFields: String): ZdbBuilder = apply {
        includeRefsList.addAll(refFields)
    }

    fun cursor(pc: PageCursor): ZdbBuilder = apply {
        hasQueryModifiers = true
        pageCursorVal = pc
    }

    fun nearVector(
        field: String,
        values: FloatArray,
        metric: VectorMetric = VectorMetric.COSINE,
        efSearch: Int = 0,
        maxDistance: Float? = null
    ): ZdbBuilder = apply {
        val vq = VectorQuery(
            field = field,
            values = values.copyOf(),
            metric = metric,
            efSearch = efSearch,
            maxDistance = maxDistance
        )
        vq.validate()
        hasQueryModifiers = true
        vectorVal = vq
    }

    fun nearVector(
        field: String,
        values: List<Float>,
        metric: VectorMetric = VectorMetric.COSINE,
        efSearch: Int = 0,
        maxDistance: Float? = null
    ): ZdbBuilder = nearVector(field, values.toFloatArray(), metric, efSearch, maxDistance)

    fun hybrid(spec: HybridRrfSpec = HybridRrfSpec()): ZdbBuilder = apply {
        spec.validate()
        hasQueryModifiers = true
        hybridVal = spec
    }

    fun bm25(
        rrfK: Int = 60,
        k1: Float = 1.2f,
        b: Float = 0.75f,
        bm25K: Int = 0,
        candidateMultiplier: Int = 4,
        ftMatchMode: FulltextMatchMode = FulltextMatchMode.ALL_TERMS
    ): ZdbBuilder = hybrid(
        HybridRrfSpec(
            bm25Only = true,
            rrfK = rrfK,
            bm25Weight = 1.0f,
            vectorWeight = 0.0f,
            bm25K1 = k1,
            bm25B = b,
            bm25K = bm25K,
            vectorK = 0,
            candidateMultiplier = candidateMultiplier,
            ftMatchMode = ftMatchMode
        )
    )

    fun aggregate(aggs: List<AggExpr>): ZdbBuilder = apply {
        val candidate = AggregateSpec(
            groupBy = groupByFields.toList(),
            aggs = aggExprs + aggs,
            groupLimit = groupLimitVal,
            groupOrderBy = groupOrderByList.toList()
        )
        candidate.validate()
        hasQueryModifiers = true
        aggExprs.addAll(aggs)
    }

    fun aggregate(vararg aggs: AggExpr): ZdbBuilder = aggregate(aggs.toList())

    fun groupBy(fields: List<String>): ZdbBuilder = apply {
        hasQueryModifiers = true
        groupByFields.addAll(fields)
    }

    fun groupBy(vararg fields: String): ZdbBuilder = groupBy(fields.toList())

    fun groupOrderBy(field: String, direction: SortDirection = SortDirection.ASC): ZdbBuilder = apply {
        hasQueryModifiers = true
        groupOrderByList.add(QueryOrderBy(field, direction))
    }

    fun groupOrderBy(field: String, direction: String): ZdbBuilder =
        groupOrderBy(field, SortDirection.parse(direction))

    fun groupLimit(n: Int): ZdbBuilder = apply {
        hasQueryModifiers = true
        groupLimitVal = n
    }

    fun nearGeo(field: String, lat: Double, lng: Double, radiusMeters: Double): ZdbBuilder = apply {
        val gq = GeoQuery.near(field, lat, lng, radiusMeters)
        gq.validate()
        hasQueryModifiers = true
        geoVal = gq
    }

    fun withinBox(
        field: String,
        minLat: Double,
        minLng: Double,
        maxLat: Double,
        maxLng: Double
    ): ZdbBuilder = apply {
        val gq = GeoQuery.withinBox(field, minLat, minLng, maxLat, maxLng)
        gq.validate()
        hasQueryModifiers = true
        geoVal = gq
    }

    fun collectionGroup(
        collectionId: String,
        scopePrefix: String? = null,
        minDepth: Int? = null,
        maxDepth: Int? = null
    ): ZdbBuilder = apply {
        val cg = CollectionGroupSpec(collectionId, scopePrefix, minDepth, maxDepth)
        cg.validate()
        hasQueryModifiers = true
        collectionGroupVal = cg
    }

    fun buildRequest(exactGet: Boolean): QueryRequest {
        val aggSpec = if (aggExprs.isEmpty()) {
            null
        } else {
            AggregateSpec(
                groupBy = groupByFields.toList(),
                aggs = aggExprs.toList(),
                groupLimit = groupLimitVal,
                groupOrderBy = groupOrderByList.toList()
            )
        }
        val effectivePath = if (collectionGroupVal != null) (collectionGroupVal!!.scopePrefix ?: "/") else path
        return QueryRequest(
            path = effectivePath,
            shallow = shallowVal,
            depth = depthVal,
            filters = filters.toList(),
            orGroups = orGroupsList.toList(),
            fulltext = fulltextVal,
            vector = vectorVal,
            hybrid = hybridVal,
            aggregate = aggSpec,
            geo = geoVal,
            collectionGroup = collectionGroupVal,
            orderBy = orderByList.toList(),
            limit = limitVal,
            pageCursor = pageCursorVal,
            projection = projectionList.toList(),
            countOnly = countOnlyVal,
            includeRefs = includeRefsList.toList(),
            exactGet = exactGet
        )
    }

    fun get(): ResultEnvelope<ZdbValue> = client.executeExactGet(buildRequest(exactGet = true))

    fun list(): ResultEnvelope<List<RecordEnvelope>> = client.executeList(buildRequest(exactGet = false))

    fun executeAggregate(): ResultEnvelope<AggregateResult> = client.executeAggregate(buildRequest(exactGet = false))

    fun count(): ResultEnvelope<Long> {
        countOnlyVal = true
        hasQueryModifiers = true
        return client.executeCount(buildRequest(exactGet = false))
    }

    fun explain(): ExplainReport = client.executeExplain(buildRequest(exactGet = false))

    fun watch(callback: (ResultEnvelope<List<RecordEnvelope>>) -> Unit): () -> Unit {
        if (hybridVal != null) {
            throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "watch() is not supported on hybrid queries")
        }
        if (vectorVal != null) {
            throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "watch() is not supported on vector queries")
        }
        if (aggExprs.isNotEmpty() || groupByFields.isNotEmpty() || groupOrderByList.isNotEmpty() || groupLimitVal != null) {
            throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "watch() is not supported on aggregate queries")
        }
        if (collectionGroupVal != null) {
            throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "watch() is not supported on collectionGroup queries")
        }
        if (geoVal != null) {
            throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "watch() is not supported on geo queries")
        }
        val query = if (hasQueryModifiers) buildRequest(exactGet = false) else null
        return client.addWatch(path, hasQueryModifiers, query, callback)
    }

    private fun assertNotCollectionGroup(opName: String) {
        if (collectionGroupVal != null) {
            throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "$opName() is not supported on collectionGroup queries")
        }
    }

    fun set(value: ZdbValue, options: MutationOptions = MutationOptions()): MutationReceipt {
        assertNotCollectionGroup("set")
        return client.executeMutate(
            MutationEnvelope(
                clientId = options.clientId ?: client.transport.defaultClientId,
                mutationId = options.mutationId ?: client.transport.nextMutationId(),
                baseRevision = options.baseRevision ?: 0L,
                recordGeneration = options.recordGeneration,
                op = MutationOp.SET,
                path = path,
                payload = value
            )
        )
    }

    fun patch(fields: Map<String, ZdbValue>, options: MutationOptions = MutationOptions()): MutationReceipt {
        assertNotCollectionGroup("patch")
        return client.executeMutate(
            MutationEnvelope(
                clientId = options.clientId ?: client.transport.defaultClientId,
                mutationId = options.mutationId ?: client.transport.nextMutationId(),
                baseRevision = options.baseRevision ?: 0L,
                recordGeneration = options.recordGeneration,
                op = MutationOp.PATCH,
                path = path,
                payload = ZdbValue.ObjectVal(fields)
            )
        )
    }

    fun increment(delta: Long, options: MutationOptions = MutationOptions()): MutationReceipt {
        assertNotCollectionGroup("increment")
        return client.executeMutate(
            MutationEnvelope(
                clientId = options.clientId ?: client.transport.defaultClientId,
                mutationId = options.mutationId ?: client.transport.nextMutationId(),
                baseRevision = options.baseRevision ?: 0L,
                recordGeneration = options.recordGeneration,
                op = MutationOp.INCREMENT,
                path = path,
                payload = ZdbValue.Int64(delta)
            )
        )
    }

    fun increment(delta: Double, options: MutationOptions = MutationOptions()): MutationReceipt {
        assertNotCollectionGroup("increment")
        return client.executeMutate(
            MutationEnvelope(
                clientId = options.clientId ?: client.transport.defaultClientId,
                mutationId = options.mutationId ?: client.transport.nextMutationId(),
                baseRevision = options.baseRevision ?: 0L,
                recordGeneration = options.recordGeneration,
                op = MutationOp.INCREMENT,
                path = path,
                payload = ZdbValue.Float64(delta)
            )
        )
    }

    fun compareAndSet(
        expectedRevision: Long,
        expectedGeneration: Long,
        value: ZdbValue,
        options: MutationOptions = MutationOptions()
    ): MutationReceipt {
        assertNotCollectionGroup("compareAndSet")
        return client.executeMutate(
            MutationEnvelope(
                clientId = options.clientId ?: client.transport.defaultClientId,
                mutationId = options.mutationId ?: client.transport.nextMutationId(),
                baseRevision = options.baseRevision ?: 0L,
                recordGeneration = options.recordGeneration,
                op = MutationOp.COMPARE_AND_SET,
                path = path,
                payload = value,
                casExpectedRevision = expectedRevision,
                casExpectedGeneration = expectedGeneration
            )
        )
    }

    fun delete(options: MutationOptions = MutationOptions()): MutationReceipt {
        assertNotCollectionGroup("delete")
        return client.executeMutate(
            MutationEnvelope(
                clientId = options.clientId ?: client.transport.defaultClientId,
                mutationId = options.mutationId ?: client.transport.nextMutationId(),
                baseRevision = options.baseRevision ?: 0L,
                recordGeneration = options.recordGeneration,
                op = MutationOp.DELETE,
                path = path,
                payload = ZdbValue.Absent
            )
        )
    }

    fun transaction(
        partitionId: String,
        ops: List<TxSubOp>,
        readSet: List<ReadSetEntry> = emptyList(),
        rangeReads: List<RangeReadEntry> = emptyList(),
        options: MutationOptions = MutationOptions()
    ): MutationReceipt {
        assertNotCollectionGroup("transaction")
        return client.executeTx(
            TxRequest(
                clientId = options.clientId ?: client.transport.defaultClientId,
                mutationId = options.mutationId ?: client.transport.nextMutationId(),
                baseRevision = options.baseRevision ?: 0L,
                partitionId = partitionId,
                readSet = readSet,
                rangeReads = rangeReads,
                ops = ops
            )
        )
    }
}

/**
 * Dedicated read-only query builder returned by [ZdbClient.collectionGroup].
 * Supports query/filter/geo/aggregate/orderBy/limit/cursor/pageCursor/get/list/count/explain
 * without exposing document write methods (`set`, `patch`, `increment`, `compareAndSet`, `delete`, `transaction`)
 * or realtime `watch()`.
 */
class ZdbCollectionGroupBuilder internal constructor(
    client: ZdbClient,
    spec: CollectionGroupSpec
) {
    val collectionId: String = spec.collectionId
    val scopePrefix: String? = spec.scopePrefix
    val minDepth: Int? = spec.minDepth
    val maxDepth: Int? = spec.maxDepth
    private val builder: ZdbBuilder = ZdbBuilder(client, spec.scopePrefix ?: "/")
        .collectionGroup(spec.collectionId, spec.scopePrefix, spec.minDepth, spec.maxDepth)

    fun where(field: String, op: FilterOp, value: ZdbValue): ZdbCollectionGroupBuilder = apply {
        builder.where(field, op, value)
    }

    fun where(field: String, op: String, value: ZdbValue): ZdbCollectionGroupBuilder = apply {
        builder.where(field, op, value)
    }

    fun or(groups: List<List<QueryFilter>>): ZdbCollectionGroupBuilder = apply {
        builder.or(groups)
    }

    fun aggregate(aggs: List<AggExpr>): ZdbCollectionGroupBuilder = apply {
        builder.aggregate(aggs)
    }

    fun aggregate(vararg aggs: AggExpr): ZdbCollectionGroupBuilder = apply {
        builder.aggregate(*aggs)
    }

    fun groupBy(fields: List<String>): ZdbCollectionGroupBuilder = apply {
        builder.groupBy(fields)
    }

    fun groupBy(vararg fields: String): ZdbCollectionGroupBuilder = apply {
        builder.groupBy(*fields)
    }

    fun groupOrderBy(field: String, direction: SortDirection = SortDirection.ASC): ZdbCollectionGroupBuilder = apply {
        builder.groupOrderBy(field, direction)
    }

    fun groupOrderBy(field: String, direction: String): ZdbCollectionGroupBuilder = apply {
        builder.groupOrderBy(field, direction)
    }

    fun groupLimit(n: Int): ZdbCollectionGroupBuilder = apply {
        builder.groupLimit(n)
    }

    fun nearGeo(field: String, lat: Double, lng: Double, radiusMeters: Double): ZdbCollectionGroupBuilder = apply {
        builder.nearGeo(field, lat, lng, radiusMeters)
    }

    fun withinBox(
        field: String,
        minLat: Double,
        minLng: Double,
        maxLat: Double,
        maxLng: Double
    ): ZdbCollectionGroupBuilder = apply {
        builder.withinBox(field, minLat, minLng, maxLat, maxLng)
    }

    fun orderBy(field: String, direction: SortDirection = SortDirection.ASC): ZdbCollectionGroupBuilder = apply {
        builder.orderBy(field, direction)
    }

    fun orderBy(field: String, direction: String): ZdbCollectionGroupBuilder = apply {
        builder.orderBy(field, direction)
    }

    fun limit(n: Int): ZdbCollectionGroupBuilder = apply {
        builder.limit(n)
    }

    fun select(vararg fields: String): ZdbCollectionGroupBuilder = apply {
        builder.select(*fields)
    }

    fun countOnly(enabled: Boolean = true): ZdbCollectionGroupBuilder = apply {
        builder.countOnly(enabled)
    }

    fun include(vararg refFields: String): ZdbCollectionGroupBuilder = apply {
        builder.include(*refFields)
    }

    fun cursor(pc: PageCursor): ZdbCollectionGroupBuilder = apply {
        builder.cursor(pc)
    }

    fun pageCursor(pc: PageCursor): ZdbCollectionGroupBuilder = apply {
        builder.cursor(pc)
    }

    fun buildRequest(exactGet: Boolean = false): QueryRequest = builder.buildRequest(exactGet = exactGet)

    fun get(): ResultEnvelope<List<RecordEnvelope>> = builder.list()

    fun list(): ResultEnvelope<List<RecordEnvelope>> = builder.list()

    fun executeAggregate(): ResultEnvelope<AggregateResult> = builder.executeAggregate()

    fun count(): ResultEnvelope<Long> = builder.count()

    fun explain(): ExplainReport = builder.explain()
}

private fun escapeJson(s: String): String {
    val sb = StringBuilder(s.length)
    for (ch in s) {
        when (ch) {
            '\\' -> sb.append("\\\\")
            '"' -> sb.append("\\\"")
            '\n' -> sb.append("\\n")
            '\r' -> sb.append("\\r")
            '\t' -> sb.append("\\t")
            else -> sb.append(ch)
        }
    }
    return sb.toString()
}
