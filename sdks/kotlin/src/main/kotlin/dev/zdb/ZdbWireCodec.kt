package dev.zdb

typealias ZdbMsgType = MsgType
typealias ZdbFrameHeader = FrameHeader
typealias ZdbChangeEvent = ChangeEvent

enum class SubscriptionKind(val code: Int) {
    EXACT_PATH(0),
    DIRECT_COLLECTION(1);

    companion object {
        fun fromCode(code: Int): SubscriptionKind =
            entries.find { it.code == code }
                ?: throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "Invalid SubscriptionKind: $code")
    }
}

enum class SubscribeResyncReason(val code: Int) {
    CURSOR_EXPIRED(1),
    EPOCH_CHANGED(2),
    BACKPRESSURE(3),
    SECURITY_REVOKED(4),
    PARTITION_MOVED(5),
    PARTITION_SPLIT(6);

    companion object {
        fun fromCode(code: Int): SubscribeResyncReason =
            entries.find { it.code == code } ?: CURSOR_EXPIRED
    }
}

enum class AdminIndexAction(val code: Int) {
    ADD(0),
    SET_STATE(1),
    DROP(2),
    LIST(3)
}

data class SubscribeAck(
    val subscriptionId: Long,
    val cursor: Cursor,
    val snapshot: List<RecordEnvelope>,
    val deltas: List<ChangeEvent>
)

data class SubscribeDelta(
    val subscriptionId: Long,
    val databaseEpoch: Long,
    val securityVersion: Long,
    val deltas: List<ChangeEvent>
)

data class SubscribeResync(
    val subscriptionId: Long,
    val code: ZdbStatus,
    val reason: SubscribeResyncReason,
    val message: String
)

data class SyncPullRequest(
    val partitionId: String,
    val afterRevision: Long,
    val expectedEpoch: Long? = null,
    val afterOrdinal: Long? = null
)

data class SubscribeRequest(
    val path: String,
    val kind: SubscriptionKind,
    val cursor: Cursor? = null,
    val querySpec: SubscribeQuerySpec? = null
)

/**
 * Full ZDB v1 binary wire codec matching `core/codec/wire_codec.zig`, `server/http_ws.zig`,
 * and `sdks/typescript/src/wire.ts` byte-for-byte.
 */
object ZdbWireCodec {
    // --- Frame & Value Delegation ---

    fun encodeFrame(msgType: MsgType, requestId: Long, payload: ByteArray = ByteArray(0), flags: Int = 0): ByteArray =
        WireCodec.encodeFrame(msgType, requestId, payload, flags)

    fun decodeFrame(bytes: ByteArray): DecodedFrame =
        WireCodec.decodeFrame(bytes)

    fun encodeValue(valItem: ZdbValue, preserveObjectAbsent: Boolean = false): ByteArray =
        WireCodec.encodeValue(valItem, preserveObjectAbsent)

    fun decodeValue(bytes: ByteArray): ZdbValue =
        WireCodec.decodeValue(bytes)

    fun encodeCursor(c: Cursor): ByteArray = WireCodec.encodeCursor(c)
    fun decodeCursor(bytes: ByteArray): Cursor = WireCodec.decodeCursor(bytes)

    fun encodePageCursor(pc: PageCursor): ByteArray = WireCodec.encodePageCursor(pc)
    fun decodePageCursor(bytes: ByteArray): PageCursor = WireCodec.decodePageCursor(bytes)

    fun encodeQueryReq(requestId: Long, req: QueryRequest): ByteArray = WireCodec.encodeQueryReq(requestId, req)
    fun encodeExplainReq(requestId: Long, req: QueryRequest): ByteArray = WireCodec.encodeExplainReq(requestId, req)
    fun decodeQueryResp(payload: ByteArray): QueryResponse = WireCodec.decodeQueryResp(payload)
    fun decodeExplainResp(payload: ByteArray): ExplainReport = WireCodec.decodeExplainResp(payload)

    fun encodeMutateReq(requestId: Long, env: MutationEnvelope): ByteArray = WireCodec.encodeMutateReq(requestId, env)
    fun decodeMutationReceipt(payload: ByteArray): MutationReceipt = WireCodec.decodeMutationReceipt(payload)
    fun encodeTxReq(requestId: Long, tx: TxRequest): ByteArray = WireCodec.encodeTxReq(requestId, tx)

    fun decodeSyncPullResp(payload: ByteArray): SyncPullResp = WireCodec.decodeSyncPullResp(payload)
    fun decodeErrorResp(payload: ByteArray): ZdbException = WireCodec.decodeErrorResp(payload)

    fun <T> parseResponseFrame(frameBytes: ByteArray, expectedType: MsgType, decode: (ByteArray) -> T): T =
        WireCodec.parseResponseFrame(frameBytes, expectedType, decode)

    // --- Internal Envelope Writers ---

    internal fun writeRecordEnvelope(w: ByteWriter, rec: RecordEnvelope) {
        w.writeString(rec.partitionId)
        w.writeString(rec.path)
        w.writeU64(rec.revision)
        w.writeU64(rec.generation)
        w.writeU8(if (rec.deleted) 1 else 0)
        WireCodec.writeValue(w, rec.payload, preserveObjectAbsent = false)
    }

    internal fun writeChangeEvent(w: ByteWriter, ev: ChangeEvent) {
        w.writeString(ev.partitionId)
        w.writeU64(ev.revision)
        w.writeU32(ev.ordinal)
        w.writeU64(ev.txId)
        w.writeString(ev.mutationId)
        w.writeString(ev.recordPath)
        w.writeU8(ev.op.code)
        w.writeU32(ev.changedFields.size)
        for (cf in ev.changedFields) {
            w.writeString(cf)
        }
        WireCodec.writeValue(w, ev.beforeIndexedFields, preserveObjectAbsent = false)
        WireCodec.writeValue(w, ev.afterOrDelta, preserveObjectAbsent = false)
    }

    // --- Auth ---

    fun encodeAuthReq(requestId: Long, token: String): ByteArray {
        val w = ByteWriter(128)
        w.writeString(token)
        return encodeFrame(MsgType.AUTH_REQ, requestId, w.toByteArray())
    }

    fun decodeAuthReq(payload: ByteArray): String {
        val r = ByteReader(payload)
        return r.readString()
    }

    fun decodeAuthResp(payload: ByteArray): AuthResp {
        val r = ByteReader(payload)
        return AuthResp(
            authenticated = r.readU8() != 0,
            subject = r.readString(),
            securityVersion = r.readU64()
        )
    }

    fun encodeAuthResp(requestId: Long, resp: AuthResp): ByteArray {
        val w = ByteWriter(64)
        w.writeU8(if (resp.authenticated) 1 else 0)
        w.writeString(resp.subject)
        w.writeU64(resp.securityVersion)
        return encodeFrame(MsgType.AUTH_RESP, requestId, w.toByteArray())
    }

    // --- Subscribe / Unsubscribe ---

    fun encodeSubscribeReq(
        requestId: Long,
        path: String,
        kind: SubscriptionKind,
        cursor: Cursor? = null,
        querySpec: SubscribeQuerySpec? = null
    ): ByteArray {
        val w = ByteWriter(128)
        w.writeString(path)
        w.writeU8(kind.code)
        if (cursor != null) {
            w.writeU8(1)
            WireCodec.writeCursor(w, cursor)
        } else {
            w.writeU8(0)
        }
        // Backwards-compatible trailing extension for Class B/C live query predicates
        if (querySpec != null && !querySpec.isEmpty) {
            w.writeU8(1)
            w.writeU32(querySpec.filters.size)
            for (f in querySpec.filters) {
                w.writeString(f.field)
                w.writeU8(f.op.code)
                WireCodec.writeValue(w, f.value, preserveObjectAbsent = false)
            }
            w.writeU32(querySpec.orderBy.size)
            for (ob in querySpec.orderBy) {
                w.writeString(ob.field)
                w.writeU8(ob.direction.code)
            }
            if (querySpec.limit != null) {
                w.writeU8(1)
                w.writeU32(querySpec.limit)
            } else {
                w.writeU8(0)
            }
            w.writeU32(querySpec.orGroups.size)
            for (group in querySpec.orGroups) {
                w.writeU32(group.size)
                for (f in group) {
                    w.writeString(f.field)
                    w.writeU8(f.op.code)
                    WireCodec.writeValue(w, f.value, preserveObjectAbsent = false)
                }
            }
            if (querySpec.fulltext != null) {
                w.writeU8(1)
                w.writeString(querySpec.fulltext.field)
                w.writeString(querySpec.fulltext.query)
            } else {
                w.writeU8(0)
            }
            if (querySpec.countOnly) {
                w.writeU8(1)
            }
        }
        return encodeFrame(MsgType.SUBSCRIBE_REQ, requestId, w.toByteArray())
    }

    fun decodeSubscribeReq(payload: ByteArray): SubscribeRequest {
        val r = ByteReader(payload)
        val path = r.readString()
        val kind = SubscriptionKind.fromCode(r.readU8())
        val hasCursor = r.readU8() != 0
        val cursor = if (hasCursor) WireCodec.readCursor(r) else null
        var querySpec: SubscribeQuerySpec? = null
        if (r.remaining >= 1) {
            val hasSpec = r.readU8() != 0
            if (hasSpec) {
                val fcount = r.validateCount(r.readU32Unsigned(), 6, 32)
                val filters = ArrayList<QueryFilter>(fcount)
                for (i in 0 until fcount) {
                    val field = r.readString()
                    val op = FilterOp.fromCode(r.readU8())
                    val value = WireCodec.readValue(r, 0)
                    filters.add(QueryFilter(field, op, value))
                }
                val ocount = r.validateCount(r.readU32Unsigned(), 5, 24)
                val orderBy = ArrayList<QueryOrderBy>(ocount)
                for (i in 0 until ocount) {
                    val field = r.readString()
                    val dir = SortDirection.fromCode(r.readU8())
                    orderBy.add(QueryOrderBy(field, dir))
                }
                val hasLimit = r.readU8() != 0
                val limit = if (hasLimit) r.readU32() else null
                val ogCount = r.validateCount(r.readU32Unsigned(), 4, 24)
                val orGroups = ArrayList<List<QueryFilter>>(ogCount)
                for (gi in 0 until ogCount) {
                    val gLen = r.validateCount(r.readU32Unsigned(), 6, 32)
                    val group = ArrayList<QueryFilter>(gLen)
                    for (fi in 0 until gLen) {
                        val field = r.readString()
                        val op = FilterOp.fromCode(r.readU8())
                        val value = WireCodec.readValue(r, 0)
                        group.add(QueryFilter(field, op, value))
                    }
                    orGroups.add(group)
                }
                val hasFulltext = r.readU8() != 0
                val fulltext = if (hasFulltext) FulltextQuery(r.readString(), r.readString()) else null
                var countOnly = false
                if (r.remaining >= 1) {
                    countOnly = r.readU8() != 0
                }
                querySpec = SubscribeQuerySpec(
                    filters = filters,
                    orGroups = orGroups,
                    orderBy = orderBy,
                    limit = limit,
                    fulltext = fulltext,
                    countOnly = countOnly
                )
            }
        }
        return SubscribeRequest(path, kind, cursor, querySpec)
    }

    fun decodeSubscribeAck(payload: ByteArray): SubscribeAck {
        val r = ByteReader(payload)
        val subscriptionId = r.readU64()
        val cursor = WireCodec.readCursor(r)
        val snapCount = r.validateCount(r.readU32Unsigned(), 26, 64)
        val snapshot = ArrayList<RecordEnvelope>(snapCount)
        for (i in 0 until snapCount) {
            snapshot.add(WireCodec.readRecordEnvelope(r))
        }
        val deltaCount = r.validateCount(r.readU32Unsigned(), 39, 64)
        val deltas = ArrayList<ChangeEvent>(deltaCount)
        for (i in 0 until deltaCount) {
            deltas.add(WireCodec.readChangeEvent(r))
        }
        return SubscribeAck(subscriptionId, cursor, snapshot, deltas)
    }

    fun encodeSubscribeAck(requestId: Long, ack: SubscribeAck): ByteArray {
        val w = ByteWriter(256)
        w.writeU64(ack.subscriptionId)
        WireCodec.writeCursor(w, ack.cursor)
        w.writeU32(ack.snapshot.size)
        for (rec in ack.snapshot) {
            writeRecordEnvelope(w, rec)
        }
        w.writeU32(ack.deltas.size)
        for (ev in ack.deltas) {
            writeChangeEvent(w, ev)
        }
        return encodeFrame(MsgType.SUBSCRIBE_ACK, requestId, w.toByteArray())
    }

    fun decodeSubscribeDelta(payload: ByteArray): SubscribeDelta {
        val r = ByteReader(payload)
        val subscriptionId = r.readU64()
        val databaseEpoch = r.readU64()
        val securityVersion = r.readU64()
        val count = r.validateCount(r.readU32Unsigned(), 39, 64)
        val deltas = ArrayList<ChangeEvent>(count)
        for (i in 0 until count) {
            deltas.add(WireCodec.readChangeEvent(r))
        }
        return SubscribeDelta(subscriptionId, databaseEpoch, securityVersion, deltas)
    }

    fun encodeSubscribeDelta(requestId: Long = 0L, delta: SubscribeDelta): ByteArray {
        val w = ByteWriter(256)
        w.writeU64(delta.subscriptionId)
        w.writeU64(delta.databaseEpoch)
        w.writeU64(delta.securityVersion)
        w.writeU32(delta.deltas.size)
        for (ev in delta.deltas) {
            writeChangeEvent(w, ev)
        }
        return encodeFrame(MsgType.SUBSCRIBE_DELTA, requestId, w.toByteArray())
    }

    fun decodeSubscribeResync(payload: ByteArray): SubscribeResync {
        val r = ByteReader(payload)
        val subscriptionId = r.readU64()
        val code = ZdbStatus.fromCode(r.readU16())
        val reason = SubscribeResyncReason.fromCode(r.readU8())
        val message = r.readString()
        return SubscribeResync(subscriptionId, code, reason, message)
    }

    fun encodeSubscribeResync(requestId: Long = 0L, resync: SubscribeResync): ByteArray {
        val w = ByteWriter(64)
        w.writeU64(resync.subscriptionId)
        w.writeU16(resync.code.code)
        w.writeU8(resync.reason.code)
        w.writeString(resync.message)
        return encodeFrame(MsgType.SUBSCRIBE_RESYNC, requestId, w.toByteArray())
    }

    fun encodeUnsubscribeReq(requestId: Long, subscriptionId: Long): ByteArray {
        val w = ByteWriter(8)
        w.writeU64(subscriptionId)
        return encodeFrame(MsgType.UNSUBSCRIBE_REQ, requestId, w.toByteArray())
    }

    fun decodeUnsubscribeReq(payload: ByteArray): Long {
        val r = ByteReader(payload)
        return r.readU64()
    }

    // --- Sync Pull (with optional trailing afterOrdinal / hasMore / lastOrdinal) ---

    fun encodeSyncPullReq(
        requestId: Long,
        partitionId: String,
        afterRevision: Long,
        expectedEpoch: Long? = null,
        afterOrdinal: Long? = null
    ): ByteArray {
        val normalizedOrdinal = normalizeUnsignedOrdinal(afterOrdinal)
        val w = ByteWriter(72)
        w.writeString(partitionId)
        w.writeU64(afterRevision)
        if (expectedEpoch != null) {
            w.writeU8(1)
            w.writeU64(expectedEpoch)
        } else {
            w.writeU8(0)
        }
        if (normalizedOrdinal != null) {
            w.writeU8(1)
            w.writeU32(normalizedOrdinal.toInt())
        }
        return encodeFrame(MsgType.SYNC_PULL_REQ, requestId, w.toByteArray())
    }

    fun decodeSyncPullReq(payload: ByteArray): SyncPullRequest {
        val r = ByteReader(payload)
        val partitionId = r.readString()
        val afterRevision = r.readU64()
        var expectedEpoch: Long? = null
        if (r.remaining >= 1) {
            val hasEpoch = r.readU8() != 0
            if (hasEpoch) {
                expectedEpoch = r.readU64()
            }
        }
        var afterOrdinal: Long? = null
        if (r.remaining >= 1) {
            val hasOrdinal = r.readU8() != 0
            if (hasOrdinal) {
                val rawOrdinal = r.readU32Unsigned()
                afterOrdinal = if (rawOrdinal == 0xFFFFFFFFL) null else rawOrdinal
            }
        }
        return SyncPullRequest(partitionId, afterRevision, expectedEpoch, afterOrdinal)
    }

    fun encodeSyncPullResp(requestId: Long, resp: SyncPullResp): ByteArray {
        val w = ByteWriter(256)
        w.writeU64(resp.databaseEpoch)
        w.writeU64(resp.currentRevision)
        w.writeU64(resp.gcFloorRevision)
        w.writeU64(resp.securityVersion)
        w.writeU32(resp.events.size)
        for (ev in resp.events) {
            writeChangeEvent(w, ev)
        }
        val normalizedLastOrdinal = normalizeUnsignedOrdinal(resp.lastOrdinal)
        if (resp.hasMore || normalizedLastOrdinal != null) {
            w.writeU8(if (resp.hasMore) 1 else 0)
            w.writeU32(normalizedLastOrdinal?.toInt() ?: -1)
        }
        return encodeFrame(MsgType.SYNC_PULL_RESP, requestId, w.toByteArray())
    }

    // --- Admin Index ---

    fun encodeAdminIndexReq(requestId: Long, action: AdminIndexAction, def: IndexDef): ByteArray =
        encodeAdminIndexReq(requestId, action.code, def)

    fun encodeAdminIndexReq(requestId: Long, action: Int, def: IndexDef): ByteArray {
        val w = ByteWriter(128)
        w.writeU8(action)
        w.writeU32(def.id)
        w.writeString(def.name)
        w.writeString(def.collectionPattern)
        w.writeU8(def.kind.code)
        w.writeU8(def.state.code)
        w.writeU32(def.maxArrayIndexElements)
        w.writeU32(def.fields.size)
        for (f in def.fields) {
            w.writeString(f.name)
            w.writeU8(f.direction.code)
        }
        return encodeFrame(MsgType.ADMIN_INDEX_REQ, requestId, w.toByteArray())
    }

    fun decodeAdminIndexReq(payload: ByteArray): Pair<Int, IndexDef> {
        val r = ByteReader(payload)
        val action = r.readU8()
        val id = r.readU32()
        val name = r.readString()
        val collectionPattern = r.readString()
        val kind = IndexKind.fromCode(r.readU8())
        val state = IndexState.fromCode(r.readU8())
        val maxArr = r.readU32()
        val fcount = r.validateCount(r.readU32Unsigned(), 5, 24)
        val fields = ArrayList<IndexFieldDef>(fcount)
        for (i in 0 until fcount) {
            r.chargeNodes(1)
            fields.add(IndexFieldDef(r.readString(), SortDirection.fromCode(r.readU8())))
        }
        return action to IndexDef(id, name, collectionPattern, kind, state, maxArr, fields)
    }

    fun decodeAdminIndexResp(payload: ByteArray): List<IndexDef> {
        val r = ByteReader(payload)
        r.readU8() // ok byte
        val count = r.validateCount(r.readU32Unsigned(), 18, 48)
        val out = ArrayList<IndexDef>(count)
        for (i in 0 until count) {
            r.chargeNodes(1)
            val id = r.readU32()
            val name = r.readString()
            val collectionPattern = r.readString()
            val kind = IndexKind.fromCode(r.readU8())
            val state = IndexState.fromCode(r.readU8())
            val fcount = r.validateCount(r.readU32Unsigned(), 5, 24)
            val fields = ArrayList<IndexFieldDef>(fcount)
            for (j in 0 until fcount) {
                r.chargeNodes(1)
                fields.add(IndexFieldDef(r.readString(), SortDirection.fromCode(r.readU8())))
            }
            out.add(IndexDef(id = id, name = name, collectionPattern = collectionPattern, kind = kind, state = state, fields = fields))
        }
        return out
    }

    fun encodeAdminIndexResp(requestId: Long, defs: List<IndexDef>, ok: Boolean = true): ByteArray {
        val w = ByteWriter(128)
        w.writeU8(if (ok) 1 else 0)
        w.writeU32(defs.size)
        for (d in defs) {
            w.writeU32(d.id)
            w.writeString(d.name)
            w.writeString(d.collectionPattern)
            w.writeU8(d.kind.code)
            w.writeU8(d.state.code)
            w.writeU32(d.fields.size)
            for (f in d.fields) {
                w.writeString(f.name)
                w.writeU8(f.direction.code)
            }
        }
        return encodeFrame(MsgType.ADMIN_INDEX_RESP, requestId, w.toByteArray())
    }

    // --- Ping / Pong / Error ---

    fun encodePing(requestId: Long, payload: ByteArray = ByteArray(0)): ByteArray =
        encodeFrame(MsgType.PING, requestId, payload)

    fun encodePong(requestId: Long, payload: ByteArray = ByteArray(0)): ByteArray =
        encodeFrame(MsgType.PONG, requestId, payload)

    fun decodePong(payload: ByteArray): ByteArray = payload

    fun encodeErrorResp(
        requestId: Long,
        status: ZdbStatus,
        message: String,
        detail: String = ""
    ): ByteArray {
        val w = ByteWriter(64)
        w.writeU16(status.code)
        w.writeString(message)
        w.writeString(detail)
        return encodeFrame(MsgType.ERROR_RESP, requestId, w.toByteArray())
    }

    // --- Symmetric Query / Mutate Encoders & Decoders (for protocol tests & mock servers) ---

    fun encodeQueryResp(requestId: Long, resp: QueryResponse): ByteArray {
        val w = ByteWriter(256)
        w.writeU64(resp.snapshotRevision)
        w.writeU64(resp.databaseEpoch)
        w.writeU64(resp.count)
        w.writeU32(resp.items.size)
        for (rec in resp.items) {
            writeRecordEnvelope(w, rec)
        }
        if (resp.nextPageCursor != null) {
            w.writeU8(1)
            WireCodec.writePageCursor(w, resp.nextPageCursor)
        } else {
            w.writeU8(0)
        }
        w.writeU32(resp.includedRefs.size)
        for (ref in resp.includedRefs) {
            w.writeString(ref.path)
            w.writeU8(ref.status.code)
            if (ref.record != null) {
                w.writeU8(1)
                writeRecordEnvelope(w, ref.record)
            } else {
                w.writeU8(0)
            }
        }
        return encodeFrame(MsgType.QUERY_RESP, requestId, w.toByteArray())
    }

    fun encodeMutationReceipt(
        requestId: Long,
        receipt: MutationReceipt,
        msgType: MsgType = MsgType.MUTATE_RESP
    ): ByteArray {
        val w = ByteWriter(64)
        w.writeU64(receipt.revision)
        w.writeU64(receipt.generation)
        w.writeU16(receipt.status.code)
        WireCodec.writeValue(w, receipt.result, preserveObjectAbsent = false)
        return encodeFrame(msgType, requestId, w.toByteArray())
    }

    fun decodeQueryReq(payload: ByteArray): QueryRequest {
        val r = ByteReader(payload)
        val path = r.readString()
        val flags = r.readU8()
        val shallow = (flags and 0x01) != 0
        val countOnly = (flags and 0x02) != 0
        val hasDepth = (flags and 0x04) != 0
        val hasLimit = (flags and 0x08) != 0
        val hasPageCursor = (flags and 0x10) != 0
        val exactGet = (flags and 0x20) != 0
        val hasOrGroups = (flags and 0x40) != 0
        val hasFulltext = (flags and 0x80) != 0

        val depth = if (hasDepth) r.readU16() else null
        val fcount = r.validateCount(r.readU32Unsigned(), 6, 32)
        val filters = ArrayList<QueryFilter>(fcount)
        for (i in 0 until fcount) {
            val field = r.readString()
            val op = FilterOp.fromCode(r.readU8())
            val value = WireCodec.readValue(r, 0)
            filters.add(QueryFilter(field, op, value))
        }
        val ocount = r.validateCount(r.readU32Unsigned(), 5, 24)
        val orderBy = ArrayList<QueryOrderBy>(ocount)
        for (i in 0 until ocount) {
            val field = r.readString()
            val dir = SortDirection.fromCode(r.readU8())
            orderBy.add(QueryOrderBy(field, dir))
        }
        val limit = if (hasLimit) r.readU32() else null
        val pageCursor = if (hasPageCursor) WireCodec.readPageCursor(r) else null
        val pcount = r.validateCount(r.readU32Unsigned(), 4, 16)
        val projection = ArrayList<String>(pcount)
        for (i in 0 until pcount) {
            projection.add(r.readString())
        }
        val rcount = r.validateCount(r.readU32Unsigned(), 4, 16)
        val includeRefs = ArrayList<String>(rcount)
        for (i in 0 until rcount) {
            includeRefs.add(r.readString())
        }
        val orGroups = ArrayList<List<QueryFilter>>()
        if (hasOrGroups) {
            val ogCount = r.validateCount(r.readU32Unsigned(), 4, 24)
            for (gi in 0 until ogCount) {
                val gLen = r.validateCount(r.readU32Unsigned(), 6, 32)
                val group = ArrayList<QueryFilter>(gLen)
                for (fi in 0 until gLen) {
                    val field = r.readString()
                    val op = FilterOp.fromCode(r.readU8())
                    val value = WireCodec.readValue(r, 0)
                    group.add(QueryFilter(field, op, value))
                }
                orGroups.add(group)
            }
        }
        val fulltext = if (hasFulltext) FulltextQuery(r.readString(), r.readString()) else null
        return QueryRequest(
            path = path,
            shallow = shallow,
            depth = depth,
            filters = filters,
            orGroups = orGroups,
            fulltext = fulltext,
            orderBy = orderBy,
            limit = limit,
            pageCursor = pageCursor,
            projection = projection,
            countOnly = countOnly,
            includeRefs = includeRefs,
            exactGet = exactGet
        )
    }

    fun decodeMutateReq(payload: ByteArray): MutationEnvelope {
        val r = ByteReader(payload)
        val clientId = r.readString()
        val mutationId = r.readString()
        val baseRevision = r.readU64()
        val hasGen = r.readU8() != 0
        val recordGeneration = if (hasGen) r.readU64() else null
        val op = MutationOp.fromCode(r.readU8())
        val path = r.readString()
        val value = WireCodec.readValue(r, 0)
        val casRev = r.readU64()
        val casGen = r.readU64()
        return MutationEnvelope(
            clientId = clientId,
            mutationId = mutationId,
            baseRevision = baseRevision,
            recordGeneration = recordGeneration,
            op = op,
            path = path,
            payload = value,
            casExpectedRevision = casRev,
            casExpectedGeneration = casGen
        )
    }
}
