package dev.zdb

typealias ZdbMsgType = MsgType
typealias ZdbFrameHeader = FrameHeader
typealias ZdbChangeEvent = ChangeEvent

/**
 * Compatibility facade forwarding to the unified [WireCodec] object so callers can
 * reference `ZdbWireCodec` and `WireCodec` interchangeably (matching Swift's `ZdbWireCodec` alias).
 */
object ZdbWireCodec {
    fun encodeFrame(msgType: MsgType, requestId: Long, payload: ByteArray = ByteArray(0), flags: Int = 0): ByteArray =
        WireCodec.encodeFrame(msgType, requestId, payload, flags)

    fun decodeFrame(bytes: ByteArray): DecodedFrame = WireCodec.decodeFrame(bytes)

    fun encodeValue(valItem: ZdbValue, preserveObjectAbsent: Boolean = false): ByteArray =
        WireCodec.encodeValue(valItem, preserveObjectAbsent)

    fun decodeValue(bytes: ByteArray): ZdbValue = WireCodec.decodeValue(bytes)

    fun encodeCursor(c: Cursor): ByteArray = WireCodec.encodeCursor(c)
    fun decodeCursor(bytes: ByteArray): Cursor = WireCodec.decodeCursor(bytes)

    fun encodePageCursor(pc: PageCursor): ByteArray = WireCodec.encodePageCursor(pc)
    fun decodePageCursor(bytes: ByteArray): PageCursor = WireCodec.decodePageCursor(bytes)

    fun encodeAuthReq(requestId: Long, token: String): ByteArray = WireCodec.encodeAuthReq(requestId, token)
    fun decodeAuthReq(payload: ByteArray): String = WireCodec.decodeAuthReq(payload)
    fun decodeAuthResp(payload: ByteArray): AuthResp = WireCodec.decodeAuthResp(payload)
    fun encodeAuthResp(requestId: Long, resp: AuthResp): ByteArray = WireCodec.encodeAuthResp(requestId, resp)

    fun encodeQueryReq(requestId: Long, req: QueryRequest): ByteArray = WireCodec.encodeQueryReq(requestId, req)
    fun decodeQueryReq(payload: ByteArray): QueryRequest = WireCodec.decodeQueryReq(payload)
    fun encodeExplainReq(requestId: Long, req: QueryRequest): ByteArray = WireCodec.encodeExplainReq(requestId, req)
    fun decodeQueryResp(payload: ByteArray): QueryResponse = WireCodec.decodeQueryResp(payload)
    fun encodeQueryResp(requestId: Long, resp: QueryResponse): ByteArray = WireCodec.encodeQueryResp(requestId, resp)
    fun decodeExplainResp(payload: ByteArray): ExplainReport = WireCodec.decodeExplainResp(payload)

    fun encodeMutateReq(requestId: Long, env: MutationEnvelope): ByteArray = WireCodec.encodeMutateReq(requestId, env)
    fun decodeMutateReq(payload: ByteArray): MutationEnvelope = WireCodec.decodeMutateReq(payload)
    fun decodeMutationReceipt(payload: ByteArray): MutationReceipt = WireCodec.decodeMutationReceipt(payload)
    fun encodeMutationReceipt(
        requestId: Long,
        receipt: MutationReceipt,
        msgType: MsgType = MsgType.MUTATE_RESP
    ): ByteArray = WireCodec.encodeMutationReceipt(requestId, receipt, msgType)
    fun encodeTxReq(requestId: Long, tx: TxRequest): ByteArray = WireCodec.encodeTxReq(requestId, tx)

    fun encodeSubscribeReq(
        requestId: Long,
        path: String,
        kind: SubscriptionKind,
        cursor: Cursor? = null,
        querySpec: SubscribeQuerySpec? = null
    ): ByteArray = WireCodec.encodeSubscribeReq(requestId, path, kind, cursor, querySpec)
    fun decodeSubscribeReq(payload: ByteArray): SubscribeRequest = WireCodec.decodeSubscribeReq(payload)
    fun decodeSubscribeAck(payload: ByteArray): SubscribeAck = WireCodec.decodeSubscribeAck(payload)
    fun encodeSubscribeAck(requestId: Long, ack: SubscribeAck): ByteArray = WireCodec.encodeSubscribeAck(requestId, ack)
    fun decodeSubscribeDelta(payload: ByteArray): SubscribeDelta = WireCodec.decodeSubscribeDelta(payload)
    fun encodeSubscribeDelta(requestId: Long = 0L, delta: SubscribeDelta): ByteArray =
        WireCodec.encodeSubscribeDelta(requestId, delta)
    fun decodeSubscribeResync(payload: ByteArray): SubscribeResync = WireCodec.decodeSubscribeResync(payload)
    fun encodeSubscribeResync(requestId: Long = 0L, resync: SubscribeResync): ByteArray =
        WireCodec.encodeSubscribeResync(requestId, resync)
    fun encodeUnsubscribeReq(requestId: Long, subscriptionId: Long): ByteArray =
        WireCodec.encodeUnsubscribeReq(requestId, subscriptionId)
    fun decodeUnsubscribeReq(payload: ByteArray): Long = WireCodec.decodeUnsubscribeReq(payload)

    fun encodeSyncPullReq(
        requestId: Long,
        partitionId: String,
        afterRevision: Long,
        expectedEpoch: Long? = null,
        afterOrdinal: Long? = null,
        generations: Boolean = false
    ): ByteArray = WireCodec.encodeSyncPullReq(requestId, partitionId, afterRevision, expectedEpoch, afterOrdinal, generations)
    fun decodeSyncPullReq(payload: ByteArray): SyncPullRequest = WireCodec.decodeSyncPullReq(payload)
    fun decodeSyncPullResp(payload: ByteArray): SyncPullResp = WireCodec.decodeSyncPullResp(payload)
    fun encodeSyncPullResp(requestId: Long, resp: SyncPullResp): ByteArray = WireCodec.encodeSyncPullResp(requestId, resp)

    fun encodeAdminIndexReq(requestId: Long, action: AdminIndexAction, def: IndexDef): ByteArray =
        WireCodec.encodeAdminIndexReq(requestId, action, def)
    fun encodeAdminIndexReq(requestId: Long, action: Int, def: IndexDef): ByteArray =
        WireCodec.encodeAdminIndexReq(requestId, action, def)
    fun decodeAdminIndexReq(payload: ByteArray): Pair<Int, IndexDef> = WireCodec.decodeAdminIndexReq(payload)
    fun decodeAdminIndexResp(payload: ByteArray): List<IndexDef> = WireCodec.decodeAdminIndexResp(payload)
    fun encodeAdminIndexResp(requestId: Long, defs: List<IndexDef>, ok: Boolean = true): ByteArray =
        WireCodec.encodeAdminIndexResp(requestId, defs, ok)

    fun encodePing(requestId: Long, payload: ByteArray = ByteArray(0)): ByteArray =
        WireCodec.encodePing(requestId, payload)
    fun encodePong(requestId: Long, payload: ByteArray = ByteArray(0)): ByteArray =
        WireCodec.encodePong(requestId, payload)
    fun decodePong(payload: ByteArray): ByteArray = WireCodec.decodePong(payload)

    fun decodeErrorResp(payload: ByteArray): ZdbException = WireCodec.decodeErrorResp(payload)
    fun encodeErrorResp(
        requestId: Long,
        status: ZdbStatus,
        message: String,
        detail: String = ""
    ): ByteArray = WireCodec.encodeErrorResp(requestId, status, message, detail)

    fun <T> parseResponseFrame(frameBytes: ByteArray, expectedType: MsgType, decode: (ByteArray) -> T): T =
        WireCodec.parseResponseFrame(frameBytes, expectedType, decode)
}
