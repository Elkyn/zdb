package dev.zdb

import java.io.Closeable
import java.io.File
import java.nio.charset.StandardCharsets
import java.util.UUID
import java.util.concurrent.atomic.AtomicLong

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
    val includedRefs: List<RefResult> = emptyList()
)

data class EmbeddedOpenOptions(
    val allowAnonymous: Boolean? = null,
    val messageBuckets: Int? = null,
    val syncWal: Boolean? = null,
    val maxPayloadBytes: Int? = null,
    val jwtHs256Secret: String? = null,
    val jwtIssuer: String? = null,
    val jwtAudience: String? = null
) {
    fun toJsonOrNull(): String? {
        val parts = ArrayList<String>()
        if (allowAnonymous != null) parts.add("\"allow_anonymous\":$allowAnonymous")
        if (messageBuckets != null) parts.add("\"message_buckets\":$messageBuckets")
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
}

class ZdbEmbeddedEngine private constructor(
    private var handle: Long,
    override val defaultClientId: String
) : ZdbTransport {
    private val lock = Any()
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
            ZdbNative.nativeBucketFnv1a(id.toByteArray(StandardCharsets.UTF_8), n)
    }

    private fun requireHandle(): Long {
        val h = handle
        if (h == 0L) throw ZdbException(ZdbStatus.INTERNAL_ERROR, "ZdbEmbeddedEngine handle is closed")
        return h
    }

    override fun close() {
        synchronized(lock) {
            if (handle != 0L) {
                ZdbNative.nativeClose(handle)
                handle = 0L
            }
        }
    }

    override fun nextMutationId(): String = "$defaultClientId-${mutSeq.getAndIncrement()}"

    override fun authenticate(token: String): AuthResp =
        AuthResp(authenticated = true, subject = defaultClientId, securityVersion = 1L)

    fun getDirect(path: String, authContext: String? = null): ZdbValue = synchronized(lock) {
        val h = requireHandle()
        val authBytes = authContext?.toByteArray(StandardCharsets.UTF_8)
        val out = ZdbNative.nativeGet(h, path, authBytes)
        if (out.isEmpty()) ZdbValue.Absent else WireCodec.decodeValue(out)
    }

    fun registerIndex(def: IndexDef) = synchronized(lock) {
        val h = requireHandle()
        val fieldsJson = def.fields.joinToString(",") { f ->
            val dir = if (f.direction == SortDirection.DESC) "desc" else "asc"
            """{"name":"${escapeJson(f.name)}","direction":"$dir"}"""
        }
        val json = """{"id":${def.id},"name":"${escapeJson(def.name)}","collection_pattern":"${escapeJson(def.collectionPattern)}","kind":"${def.kind.jsonName}","state":"${def.state.jsonName}","max_array_index_elements":${def.maxArrayIndexElements},"fields":[$fieldsJson]}"""
        val status = ZdbStatus.fromCode(ZdbNative.nativeRegisterIndex(h, json.toByteArray(StandardCharsets.UTF_8)))
        if (status != ZdbStatus.OK) {
            throw ZdbException(status, "zdb_register_index failed for ${def.name}")
        }
    }

    fun registerPolicy(pattern: String, policy: PolicyDef) = synchronized(lock) {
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

    fun statsJson(): String = synchronized(lock) {
        ZdbNative.nativeStatsJson(requireHandle())
    }

    override fun executeQuery(req: QueryRequest): QueryResponse = synchronized(lock) {
        val h = requireHandle()
        val frame = WireCodec.encodeQueryReq(reqSeq.getAndIncrement(), req)
        val resp = ZdbNative.nativeQuery(h, frame)
        WireCodec.parseResponseFrame(resp, MsgType.QUERY_RESP, WireCodec::decodeQueryResp)
    }

    override fun executeExplain(req: QueryRequest): ExplainReport = synchronized(lock) {
        val h = requireHandle()
        val frame = WireCodec.encodeExplainReq(reqSeq.getAndIncrement(), req)
        val resp = ZdbNative.nativeExplain(h, frame)
        WireCodec.parseResponseFrame(resp, MsgType.EXPLAIN_RESP, WireCodec::decodeExplainResp)
    }

    override fun executeMutate(env: MutationEnvelope): MutationReceipt = synchronized(lock) {
        val h = requireHandle()
        val frame = WireCodec.encodeMutateReq(reqSeq.getAndIncrement(), env)
        val resp = ZdbNative.nativeMutate(h, frame)
        WireCodec.parseResponseFrame(resp, MsgType.MUTATE_RESP, WireCodec::decodeMutationReceipt)
    }

    override fun executeTx(tx: TxRequest): MutationReceipt = synchronized(lock) {
        val h = requireHandle()
        val frame = WireCodec.encodeTxReq(reqSeq.getAndIncrement(), tx)
        val resp = ZdbNative.nativeMutate(h, frame)
        WireCodec.parseResponseFrame(resp, MsgType.TX_RESP, WireCodec::decodeMutationReceipt)
    }

    override fun pullChanges(partitionId: String, afterRevision: Long): SyncPullResp = synchronized(lock) {
        val h = requireHandle()
        val resp = ZdbNative.nativePullChanges(h, partitionId, afterRevision)
        WireCodec.parseResponseFrame(resp, MsgType.SYNC_PULL_RESP, WireCodec::decodeSyncPullResp)
    }
}

data class ReconnectReport(
    val flushedCount: Int,
    val acknowledged: List<MutationReceipt>,
    val rejected: List<RejectedMutation>,
    val epochReset: Boolean,
    val pulledEvents: Int,
    val identityReset: Boolean = false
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
    private val baseIdentity: OfflineIdentityBinding? = null
) : Closeable {
    private val lock = Any()
    @Volatile
    private var _isOnline: Boolean = online
    private val watchers = LinkedHashMap<String, WatcherEntry>()
    private var tokenRefresher: (() -> String?)? = null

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
    }

    fun authenticate(token: String): AuthResp {
        // Advance authGeneration BEFORE calling transport.authenticate() so any in-flight
        // previous-account queries or outbox flushes are immediately invalidated.
        val transitionGen = store.advanceAuthGeneration()
        val resp = transport.authenticate(token)
        val didReset = store.reconcileAuthenticatedIdentity(
            authResp = resp,
            endpoint = endpoint,
            database = database,
            baseIdentity = baseIdentity,
            token = token,
            expectedTransitionGeneration = transitionGen
        )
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

    fun at(path: String): ZdbBuilder = ZdbBuilder(this, path)

    override fun close() {
        transport.close()
    }

    internal fun executeExactGet(req: QueryRequest): ResultEnvelope<ZdbValue> {
        val session = store.requireUnlockedSession("reading cached records")
        if (!_isOnline) {
            return store.readWithOverlay(req.path, req.includeRefs)
        }
        val resp = transport.executeQuery(req)
        store.assertSessionCurrent(session, "reading cached records")
        store.checkAndResetOnEpochChange(resp.databaseEpoch, expectedGeneration = session.authGeneration)
        if (resp.items.isNotEmpty()) {
            store.putRecords(resp.items, resp.databaseEpoch, expectedGeneration = session.authGeneration)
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
        val resp = transport.executeQuery(req)
        store.assertSessionCurrent(session, "listing cached records")
        store.checkAndResetOnEpochChange(resp.databaseEpoch, expectedGeneration = session.authGeneration)
        if (resp.items.isNotEmpty()) {
            store.putRecords(resp.items, resp.databaseEpoch, expectedGeneration = session.authGeneration)
        }
        store.assertSessionCurrent(session, "listing cached records")
        val hasPending = store.hasPendingWrites(req.path)
        val finalItems = if (hasPending) store.overlayServerList(resp.items, req) else resp.items
        return ResultEnvelope(
            data = finalItems,
            source = ResultSource.SERVER,
            complete = !hasPending,
            pendingWrites = hasPending,
            revision = resp.snapshotRevision,
            databaseEpoch = resp.databaseEpoch,
            nextPageCursor = resp.nextPageCursor,
            includedRefs = resp.includedRefs
        )
    }

    internal fun executeCount(req: QueryRequest): ResultEnvelope<Long> {
        val session = store.requireUnlockedSession("counting cached records")
        if (!_isOnline) {
            val local = store.queryWithOverlay(req)
            return ResultEnvelope(
                data = local.data.size.toLong(),
                source = ResultSource.CACHE,
                complete = false,
                pendingWrites = local.pendingWrites,
                revision = local.revision,
                databaseEpoch = local.databaseEpoch
            )
        }
        val resp = transport.executeQuery(req)
        store.assertSessionCurrent(session, "counting cached records")
        store.checkAndResetOnEpochChange(resp.databaseEpoch, expectedGeneration = session.authGeneration)
        store.assertSessionCurrent(session, "counting cached records")
        val hasPending = store.hasPendingWrites(req.path)
        val finalCount = if (hasPending) store.overlayServerList(resp.items, req).size.toLong() else resp.count
        return ResultEnvelope(
            data = finalCount,
            source = ResultSource.SERVER,
            complete = !hasPending,
            pendingWrites = hasPending,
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
                store.removeOutboxMutation(mut.clientId, mut.mutationId, expectedGeneration = session.authGeneration)
                flushed++
                acknowledged.add(receipt)
                runCatching {
                    val resp = transport.executeQuery(QueryRequest(path = mut.path, exactGet = true))
                    if (store.isSessionCurrent(session)) {
                        store.checkAndResetOnEpochChange(resp.databaseEpoch, expectedGeneration = session.authGeneration)
                        if (resp.items.isNotEmpty()) {
                            store.putRecords(resp.items, resp.databaseEpoch, expectedGeneration = session.authGeneration)
                        } else {
                            store.markAbsentFromServer(
                                mut.path,
                                maxOf(receipt.revision, resp.snapshotRevision),
                                resp.databaseEpoch,
                                expectedGeneration = session.authGeneration
                            )
                        }
                    }
                }
            } catch (ex: ZdbException) {
                store.assertSessionCurrent(session, "flushing outbox")
                if (isPermanentRejection(ex.status)) {
                    store.removeOutboxMutation(mut.clientId, mut.mutationId, expectedGeneration = session.authGeneration)
                    rejected.add(RejectedMutation(mut, ex))
                } else {
                    throw ex
                }
            }
        }
        return FlushOutcome(flushed, acknowledged, rejected, touchedPartitions)
    }

    internal fun addWatch(
        path: String,
        isCollection: Boolean,
        query: QueryRequest?,
        callback: (ResultEnvelope<List<RecordEnvelope>>) -> Unit
    ): () -> Unit {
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
                w.callback(store.queryWithOverlay(w.query))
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

    fun reconnect(
        partitions: List<String> = emptyList(),
        onTokenRefresh: (() -> String?)? = null
    ): ReconnectReport {
        var identityReset = false
        val refresher = onTokenRefresh ?: synchronized(lock) { tokenRefresher }
        val token = refresher?.invoke()
        if (token != null) {
            val transitionGen = store.advanceAuthGeneration()
            val authResp = transport.authenticate(token)
            identityReset = store.reconcileAuthenticatedIdentity(
                authResp = authResp,
                endpoint = endpoint,
                database = database,
                baseIdentity = baseIdentity,
                token = token,
                expectedTransitionGeneration = transitionGen
            )
        }

        // Never replay outbox if identity is still locked!
        val session = store.requireUnlockedSession("reconnecting and replaying outbox")

        _isOnline = true

        val flushRes = flushPendingOutbox(session)
        store.assertSessionCurrent(session, "reconnecting")

        var epochReset = false
        var pulledEvents = 0
        val meta = store.metadata()
        val targetPartitions = LinkedHashSet<String>()
        targetPartitions.addAll(partitions)
        targetPartitions.addAll(meta.partitionRevisions.keys)
        targetPartitions.addAll(flushRes.touchedPartitions)

        for (pid in targetPartitions.sorted()) {
            store.assertSessionCurrent(session, "reconnecting")
            val afterRev = meta.partitionRevisions[pid] ?: 0L
            try {
                val pull = transport.pullChanges(pid, afterRev)
                store.assertSessionCurrent(session, "reconnecting")
                if (store.checkAndResetOnEpochChange(pull.databaseEpoch, expectedGeneration = session.authGeneration)) {
                    epochReset = true
                }
                store.applySyncPull(pull, pid, expectedGeneration = session.authGeneration)
                pulledEvents += pull.events.size
            } catch (ex: ZdbException) {
                if (ex.status == ZdbStatus.CURSOR_EXPIRED || ex.status == ZdbStatus.FORCE_RESYNC) {
                    store.assertSessionCurrent(session, "reconnecting")
                    val cleared = store.resetPartitionCache(pid, expectedGeneration = session.authGeneration)
                    epochReset = true
                    resyncPartitionSnapshot(pid, cleared, session)
                } else {
                    throw ex
                }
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
            identityReset = identityReset
        )
    }

    private fun resyncPartitionSnapshot(
        partitionId: String,
        cachedPaths: List<String>,
        session: OfflineSessionToken
    ) {
        var latestRevision = 0L
        var latestEpoch = 0L

        for (path in cachedPaths) {
            store.assertSessionCurrent(session, "resyncing partition")
            val resp = runCatching {
                transport.executeQuery(QueryRequest(path = path, exactGet = true))
            }.getOrNull()
            store.assertSessionCurrent(session, "resyncing partition")
            if (resp != null) {
                latestEpoch = maxOf(latestEpoch, resp.databaseEpoch)
                latestRevision = maxOf(latestRevision, resp.snapshotRevision)
                if (resp.items.isNotEmpty()) {
                    store.putRecords(resp.items, resp.databaseEpoch, expectedGeneration = session.authGeneration)
                }
            }
        }

        val currentWatchers = synchronized(lock) { watchers.values.toList() }
        for (w in currentWatchers) {
            store.assertSessionCurrent(session, "resyncing partition")
            if (w.isCollection && w.query != null) {
                val resp = runCatching { transport.executeQuery(w.query) }.getOrNull()
                store.assertSessionCurrent(session, "resyncing partition")
                if (resp != null) {
                    latestEpoch = maxOf(latestEpoch, resp.databaseEpoch)
                    latestRevision = maxOf(latestRevision, resp.snapshotRevision)
                    if (resp.items.isNotEmpty()) {
                        store.putRecords(resp.items, resp.databaseEpoch, expectedGeneration = session.authGeneration)
                    }
                }
            }
        }

        if (cachedPaths.isEmpty()) {
            store.assertSessionCurrent(session, "resyncing partition")
            val baseOrg = partitionId.substringBefore('#')
            if (baseOrg.isNotEmpty()) {
                val resp = runCatching { transport.executeQuery(QueryRequest(path = "/orgs/$baseOrg")) }.getOrNull()
                store.assertSessionCurrent(session, "resyncing partition")
                if (resp != null) {
                    latestEpoch = maxOf(latestEpoch, resp.databaseEpoch)
                    latestRevision = maxOf(latestRevision, resp.snapshotRevision)
                    if (resp.items.isNotEmpty()) {
                        store.putRecords(resp.items, resp.databaseEpoch, expectedGeneration = session.authGeneration)
                    }
                }
            }
        }

        store.assertSessionCurrent(session, "resyncing partition")
        if (latestRevision > 0L || latestEpoch > 0L) {
            store.setPartitionRevision(
                partitionId,
                latestRevision,
                latestEpoch,
                expectedGeneration = session.authGeneration
            )
        }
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
    private val orderByList = ArrayList<QueryOrderBy>()
    private var limitVal: Int? = null
    private var shallowVal = false
    private var depthVal: Int? = null
    private val projectionList = ArrayList<String>()
    private var countOnlyVal = false
    private val includeRefsList = ArrayList<String>()
    private var pageCursorVal: PageCursor? = null
    private var hasQueryModifiers = false

    fun where(field: String, op: FilterOp, value: ZdbValue): ZdbBuilder = apply {
        hasQueryModifiers = true
        filters.add(QueryFilter(field, op, value))
    }

    fun where(field: String, op: String, value: ZdbValue): ZdbBuilder =
        where(field, FilterOp.parse(op), value)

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

    fun buildRequest(exactGet: Boolean): QueryRequest = QueryRequest(
        path = path,
        shallow = shallowVal,
        depth = depthVal,
        filters = filters.toList(),
        orderBy = orderByList.toList(),
        limit = limitVal,
        pageCursor = pageCursorVal,
        projection = projectionList.toList(),
        countOnly = countOnlyVal,
        includeRefs = includeRefsList.toList(),
        exactGet = exactGet
    )

    fun get(): ResultEnvelope<ZdbValue> = client.executeExactGet(buildRequest(exactGet = true))

    fun list(): ResultEnvelope<List<RecordEnvelope>> = client.executeList(buildRequest(exactGet = false))

    fun count(): ResultEnvelope<Long> {
        countOnlyVal = true
        hasQueryModifiers = true
        return client.executeCount(buildRequest(exactGet = false))
    }

    fun explain(): ExplainReport = client.transport.executeExplain(buildRequest(exactGet = false))

    fun watch(callback: (ResultEnvelope<List<RecordEnvelope>>) -> Unit): () -> Unit {
        val query = if (hasQueryModifiers) buildRequest(exactGet = false) else null
        return client.addWatch(path, hasQueryModifiers, query, callback)
    }

    fun set(value: ZdbValue, options: MutationOptions = MutationOptions()): MutationReceipt =
        client.executeMutate(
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

    fun patch(fields: Map<String, ZdbValue>, options: MutationOptions = MutationOptions()): MutationReceipt =
        client.executeMutate(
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

    fun increment(delta: Long, options: MutationOptions = MutationOptions()): MutationReceipt =
        client.executeMutate(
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

    fun increment(delta: Double, options: MutationOptions = MutationOptions()): MutationReceipt =
        client.executeMutate(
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

    fun compareAndSet(
        expectedRevision: Long,
        expectedGeneration: Long,
        value: ZdbValue,
        options: MutationOptions = MutationOptions()
    ): MutationReceipt =
        client.executeMutate(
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

    fun delete(options: MutationOptions = MutationOptions()): MutationReceipt =
        client.executeMutate(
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

    fun transaction(
        partitionId: String,
        ops: List<TxSubOp>,
        readSet: List<ReadSetEntry> = emptyList(),
        rangeReads: List<RangeReadEntry> = emptyList(),
        options: MutationOptions = MutationOptions()
    ): MutationReceipt =
        client.transport.executeTx(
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
