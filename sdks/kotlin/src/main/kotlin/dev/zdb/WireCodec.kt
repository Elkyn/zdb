package dev.zdb

import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets

object WireConstants {
    const val MAGIC_BYTES: Int = 0x5A44
    const val PROTOCOL_VERSION: Int = 1
    const val HEADER_SIZE: Int = 16
    const val MAX_FRAME_BYTES: Int = 8 * 1024 * 1024
    const val MAX_DEPTH: Int = 64
    const val MAX_DECODE_NODES: Int = 100_000
    const val MAX_DECODED_BYTES: Int = 32 * 1024 * 1024
}

enum class MsgType(val code: Int) {
    AUTH_REQ(1),
    AUTH_RESP(2),
    QUERY_REQ(3),
    QUERY_RESP(4),
    MUTATE_REQ(5),
    MUTATE_RESP(6),
    TX_REQ(7),
    TX_RESP(8),
    SUBSCRIBE_REQ(9),
    SUBSCRIBE_ACK(10),
    SUBSCRIBE_DELTA(11),
    SUBSCRIBE_RESYNC(12),
    UNSUBSCRIBE_REQ(13),
    SYNC_PULL_REQ(14),
    SYNC_PULL_RESP(15),
    EXPLAIN_REQ(16),
    EXPLAIN_RESP(17),
    ADMIN_INDEX_REQ(18),
    ADMIN_INDEX_RESP(19),
    ADMIN_BACKUP_REQ(20),
    ADMIN_BACKUP_RESP(21),
    PING(22),
    PONG(23),
    ERROR_RESP(255);

    companion object {
        fun fromCode(code: Int): MsgType =
            entries.find { it.code == code }
                ?: throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "Unknown ZDB msgType: $code")
    }
}

data class FrameHeader(
    val magic: Int = WireConstants.MAGIC_BYTES,
    val version: Int = WireConstants.PROTOCOL_VERSION,
    val msgType: MsgType,
    val flags: Int = 0,
    val reserved: Int = 0,
    val requestId: Long,
    val payloadLen: Long
) {
    fun encode(): ByteArray {
        val buf = ByteBuffer.allocate(WireConstants.HEADER_SIZE).order(ByteOrder.LITTLE_ENDIAN)
        buf.putShort(magic.toShort())
        buf.put(version.toByte())
        buf.put(msgType.code.toByte())
        buf.putShort(flags.toShort())
        buf.putShort(reserved.toShort())
        buf.putInt(requestId.toInt())
        buf.putInt(payloadLen.toInt())
        return buf.array()
    }

    companion object {
        fun decode(bytes: ByteArray): FrameHeader {
            if (bytes.size < WireConstants.HEADER_SIZE) {
                throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "Frame too short for 16-byte header")
            }
            if (bytes.size > WireConstants.HEADER_SIZE + WireConstants.MAX_FRAME_BYTES) {
                throw ZdbException(
                    ZdbStatus.INVALID_ARGUMENT,
                    "Frame exceeds MAX_FRAME_BYTES (${bytes.size - WireConstants.HEADER_SIZE} > ${WireConstants.MAX_FRAME_BYTES})"
                )
            }
            val buf = ByteBuffer.wrap(bytes, 0, WireConstants.HEADER_SIZE).order(ByteOrder.LITTLE_ENDIAN)
            val magic = buf.short.toInt() and 0xffff
            if (magic != WireConstants.MAGIC_BYTES) {
                throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "Invalid ZDB frame magic: 0x${magic.toString(16)}")
            }
            val version = buf.get().toInt() and 0xff
            if (version != WireConstants.PROTOCOL_VERSION) {
                throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "Unsupported ZDB protocol version: $version")
            }
            val msgType = MsgType.fromCode(buf.get().toInt() and 0xff)
            val flags = buf.short.toInt() and 0xffff
            val reserved = buf.short.toInt() and 0xffff
            val requestId = buf.int.toLong() and 0xffffffffL
            val payloadLen = buf.int.toLong() and 0xffffffffL
            if (payloadLen > WireConstants.MAX_FRAME_BYTES.toLong()) {
                throw ZdbException(
                    ZdbStatus.INVALID_ARGUMENT,
                    "Frame payloadLen exceeds MAX_FRAME_BYTES ($payloadLen > ${WireConstants.MAX_FRAME_BYTES})"
                )
            }
            return FrameHeader(magic, version, msgType, flags, reserved, requestId, payloadLen)
        }
    }
}

data class DecodedFrame(val header: FrameHeader, val payload: ByteArray)

data class PartitionRevision(val partitionId: String, val revision: Long)

data class Cursor(
    val databaseEpoch: Long,
    val partitionId: String,
    val revision: Long,
    val queryHash: Long = 0L,
    val securityVersion: Long = 0L,
    val partitionCursors: List<PartitionRevision> = emptyList()
)

data class PageCursor(
    val databaseEpoch: Long,
    val queryHash: Long,
    val securityVersion: Long,
    val snapshotRevision: Long,
    val lastSortTuple: List<ZdbValue>,
    val lastPath: String
)

enum class FilterOp(val code: Int) {
    EQ(0),
    NE(1),
    LT(2),
    LE(3),
    GT(4),
    GE(5),
    IN(6),
    ARRAY_CONTAINS(7);

    companion object {
        fun fromCode(code: Int): FilterOp =
            entries.find { it.code == code }
                ?: throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "Invalid FilterOp: $code")

        fun parse(s: String): FilterOp = when (s) {
            "==", "=" -> EQ
            "!=" -> NE
            "<" -> LT
            "<=" -> LE
            ">" -> GT
            ">=" -> GE
            "in", "IN" -> IN
            "array-contains", "array_contains" -> ARRAY_CONTAINS
            else -> throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "Unknown filter operator: $s")
        }
    }
}

enum class SortDirection(val code: Int) {
    ASC(0),
    DESC(1);

    companion object {
        fun fromCode(code: Int): SortDirection =
            entries.find { it.code == code }
                ?: throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "Invalid SortDirection: $code")

        fun parse(s: String): SortDirection = when (s.lowercase()) {
            "asc" -> ASC
            "desc" -> DESC
            else -> throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "Unknown sort direction: $s")
        }
    }
}

data class QueryFilter(val field: String, val op: FilterOp, val value: ZdbValue)

data class QueryOrderBy(val field: String, val direction: SortDirection = SortDirection.ASC)

data class FulltextQuery(val field: String, val query: String)

data class SubscribeQuerySpec(
    val filters: List<QueryFilter> = emptyList(),
    val orGroups: List<List<QueryFilter>> = emptyList(),
    val orderBy: List<QueryOrderBy> = emptyList(),
    val limit: Int? = null,
    val fulltext: FulltextQuery? = null,
    val countOnly: Boolean = false
) {
    val isEmpty: Boolean
        get() = filters.isEmpty() &&
            orGroups.isEmpty() &&
            orderBy.isEmpty() &&
            limit == null &&
            fulltext == null &&
            !countOnly
}

data class QueryRequest(
    val path: String,
    val shallow: Boolean = false,
    val depth: Int? = null,
    val filters: List<QueryFilter> = emptyList(),
    val orGroups: List<List<QueryFilter>> = emptyList(),
    val fulltext: FulltextQuery? = null,
    val orderBy: List<QueryOrderBy> = emptyList(),
    val limit: Int? = null,
    val pageCursor: PageCursor? = null,
    val projection: List<String> = emptyList(),
    val countOnly: Boolean = false,
    val includeRefs: List<String> = emptyList(),
    val exactGet: Boolean = false
)

data class RecordEnvelope(
    val partitionId: String,
    val path: String,
    val revision: Long,
    val generation: Long,
    val deleted: Boolean,
    val payload: ZdbValue
)

enum class RefStatus(val code: Int) {
    OK(0),
    NOT_FOUND(1),
    PERMISSION_DENIED(2);

    companion object {
        fun fromCode(code: Int): RefStatus =
            entries.find { it.code == code }
                ?: throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "Invalid RefStatus: $code")
    }
}

data class RefResult(val path: String, val status: RefStatus, val record: RecordEnvelope?)

data class QueryResponse(
    val snapshotRevision: Long,
    val databaseEpoch: Long,
    val count: Long,
    val items: List<RecordEnvelope>,
    val nextPageCursor: PageCursor?,
    val includedRefs: List<RefResult>
)

enum class MutationOp(val code: Int) {
    SET(0),
    PATCH(1),
    INCREMENT(2),
    COMPARE_AND_SET(3),
    DELETE(4),
    TX(5);

    companion object {
        fun fromCode(code: Int): MutationOp =
            entries.find { it.code == code }
                ?: throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "Invalid MutationOp: $code")
    }
}

data class MutationEnvelope(
    val clientId: String,
    val mutationId: String,
    val baseRevision: Long = 0L,
    val recordGeneration: Long? = null,
    val op: MutationOp,
    val path: String,
    val payload: ZdbValue = ZdbValue.Absent,
    val casExpectedRevision: Long = 0L,
    val casExpectedGeneration: Long = 0L
)

data class MutationReceipt(
    val revision: Long,
    val generation: Long,
    val status: ZdbStatus,
    val result: ZdbValue
)

data class ReadSetEntry(val path: String, val expectedRevision: Long, val expectedGeneration: Long)

data class RangeReadEntry(val indexId: Int, val startKey: ByteArray, val endKey: ByteArray, val snapshotRevision: Long)

data class TxSubOp(
    val op: MutationOp,
    val path: String,
    val recordGeneration: Long? = null,
    val payload: ZdbValue = ZdbValue.Absent,
    val casExpectedRevision: Long = 0L,
    val casExpectedGeneration: Long = 0L
)

data class TxRequest(
    val clientId: String,
    val mutationId: String,
    val baseRevision: Long = 0L,
    val partitionId: String,
    val readSet: List<ReadSetEntry> = emptyList(),
    val rangeReads: List<RangeReadEntry> = emptyList(),
    val ops: List<TxSubOp>
)

enum class ChangeOp(val code: Int) {
    INSERT(0),
    UPDATE(1),
    DELETE(2),
    VIEW_EXIT(3),
    VIEW_INVALIDATE(4);

    companion object {
        fun fromCode(code: Int): ChangeOp =
            entries.find { it.code == code }
                ?: throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "Invalid ChangeOp: $code")
    }
}

data class ChangeEvent(
    val partitionId: String,
    val revision: Long,
    val ordinal: Int,
    val txId: Long,
    val mutationId: String,
    val recordPath: String,
    val op: ChangeOp,
    val changedFields: List<String>,
    val beforeIndexedFields: ZdbValue,
    val afterOrDelta: ZdbValue
) {
    val ordinalUnsigned: Long
        get() = ordinal.toLong() and 0xFFFFFFFFL
}

data class SyncPullResp(
    val databaseEpoch: Long,
    val currentRevision: Long,
    val gcFloorRevision: Long,
    val securityVersion: Long,
    val events: List<ChangeEvent>,
    val hasMore: Boolean = false,
    val lastOrdinal: Long? = null
)

internal fun normalizeUnsignedOrdinal(ordinal: Long?): Long? {
    if (ordinal == null) return null
    if (ordinal < 0L || ordinal > 0xFFFFFFFFL) {
        throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "Ordinal out of unsigned u32 range: $ordinal")
    }
    return if (ordinal == 0xFFFFFFFFL) null else ordinal
}

data class ExplainReport(
    val planKind: Int,
    val indexId: Int?,
    val indexName: String,
    val recordsScanned: Long,
    val resultsReturned: Long,
    val rlsFiltered: Long,
    val elapsedUs: Long,
    val estimatedCost: Long
)

enum class IndexKind(val code: Int, val jsonName: String) {
    SCALAR(0, "scalar"),
    COMPOSITE(1, "composite"),
    ARRAY_CONTAINS(2, "array_contains"),
    FULLTEXT(3, "fulltext");

    companion object {
        fun fromCode(code: Int): IndexKind =
            entries.find { it.code == code }
                ?: throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "Invalid IndexKind: $code")
    }
}

enum class IndexState(val code: Int, val jsonName: String) {
    BUILDING(0, "building"),
    READY(1, "ready"),
    DROPPING(2, "dropping");

    companion object {
        fun fromCode(code: Int): IndexState =
            entries.find { it.code == code }
                ?: throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "Invalid IndexState: $code")
    }
}

data class IndexFieldDef(val name: String, val direction: SortDirection = SortDirection.ASC)

data class IndexDef(
    val id: Int,
    val name: String,
    val collectionPattern: String,
    val kind: IndexKind = IndexKind.SCALAR,
    val state: IndexState = IndexState.READY,
    val maxArrayIndexElements: Int = 64,
    val fields: List<IndexFieldDef>
)

data class MembershipGrant(val orgId: String, val uid: String, val role: String)

data class PolicyDef(
    val canGet: String? = null,
    val canList: String? = null,
    val canCreate: String? = null,
    val canUpdate: String? = null,
    val canDelete: String? = null,
    val memberships: List<MembershipGrant> = emptyList()
)

data class AuthResp(val authenticated: Boolean, val subject: String, val securityVersion: Long)

internal class ByteWriter(initialCap: Int = 256) {
    private val out = ByteArrayOutputStream(initialCap)
    private val tmp = ByteArray(8)
    private val buf = ByteBuffer.wrap(tmp).order(ByteOrder.LITTLE_ENDIAN)

    fun writeU8(v: Int) {
        out.write(v and 0xff)
    }

    fun writeU16(v: Int) {
        buf.clear()
        buf.putShort(v.toShort())
        out.write(tmp, 0, 2)
    }

    fun writeU32(v: Int) {
        buf.clear()
        buf.putInt(v)
        out.write(tmp, 0, 4)
    }

    fun writeU64(v: Long) {
        buf.clear()
        buf.putLong(v)
        out.write(tmp, 0, 8)
    }

    fun writeF64(v: Double) {
        writeU64(java.lang.Double.doubleToRawLongBits(v))
    }

    fun writeBytes(bytes: ByteArray) {
        writeU32(bytes.size)
        out.write(bytes)
    }

    fun writeString(str: String) {
        writeBytes(str.toByteArray(StandardCharsets.UTF_8))
    }

    fun toByteArray(): ByteArray = out.toByteArray()
}

internal class ByteReader(private val data: ByteArray, enforceFrameLimit: Boolean = true) {
    var pos: Int = 0
        private set
    private var nodes: Int = 0
    private var decodedBytes: Long = 0L
    private val buf = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN)

    init {
        if (enforceFrameLimit && data.size > WireConstants.MAX_FRAME_BYTES) {
            throw ZdbException(
                ZdbStatus.INVALID_ARGUMENT,
                "Wire payload exceeds MAX_FRAME_BYTES (${data.size} > ${WireConstants.MAX_FRAME_BYTES})"
            )
        }
    }

    val remaining: Int get() = data.size - pos

    fun chargeNodes(n: Int) {
        if (n < 0 || n > WireConstants.MAX_DECODE_NODES - nodes) {
            throw ZdbException(
                ZdbStatus.INVALID_ARGUMENT,
                "Wire decode node budget exceeded (limit ${WireConstants.MAX_DECODE_NODES})"
            )
        }
        nodes += n
    }

    fun chargeBytes(n: Long) {
        if (n < 0L || n > WireConstants.MAX_DECODED_BYTES.toLong() - decodedBytes) {
            throw ZdbException(
                ZdbStatus.INVALID_ARGUMENT,
                "Wire decode byte budget exceeded (limit ${WireConstants.MAX_DECODED_BYTES})"
            )
        }
        decodedBytes += n
    }

    fun validateCount(rawCount: Long, minElemBytes: Int, estDecodedElemBytes: Int = 16): Int {
        if (rawCount < 0L || minElemBytes <= 0 || estDecodedElemBytes <= 0) {
            throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "Invalid wire collection count: $rawCount")
        }
        val maxByBytes = (remaining / minElemBytes).toLong()
        if (rawCount > maxByBytes) {
            throw ZdbException(
                ZdbStatus.INVALID_ARGUMENT,
                "Wire collection count $rawCount exceeds remaining payload capacity ($remaining bytes)"
            )
        }
        val count = rawCount.toInt()
        if (count > WireConstants.MAX_DECODE_NODES - nodes) {
            throw ZdbException(
                ZdbStatus.INVALID_ARGUMENT,
                "Wire collection count $rawCount exceeds MAX_DECODE_NODES (${WireConstants.MAX_DECODE_NODES})"
            )
        }
        val estTotal = rawCount * estDecodedElemBytes.toLong()
        if (estTotal > WireConstants.MAX_DECODED_BYTES.toLong() - decodedBytes) {
            throw ZdbException(
                ZdbStatus.INVALID_ARGUMENT,
                "Wire collection count $rawCount exceeds MAX_DECODED_BYTES (${WireConstants.MAX_DECODED_BYTES})"
            )
        }
        return count
    }

    private fun need(n: Int) {
        if (n < 0 || n > remaining) {
            throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "Unexpected EOF at offset $pos (need $n, have $remaining)")
        }
    }

    fun readU8(): Int {
        need(1)
        return data[pos++].toInt() and 0xff
    }

    fun readU16(): Int {
        need(2)
        val v = buf.getShort(pos).toInt() and 0xffff
        pos += 2
        return v
    }

    fun readU32(): Int {
        need(4)
        val v = buf.getInt(pos)
        pos += 4
        return v
    }

    fun readU32Unsigned(): Long = readU32().toLong() and 0xffffffffL

    fun readU64(): Long {
        need(8)
        val v = buf.getLong(pos)
        pos += 8
        return v
    }

    fun readF64(): Double = java.lang.Double.longBitsToDouble(readU64())

    fun readBytes(): ByteArray {
        val rawLen = readU32Unsigned()
        if (rawLen > remaining.toLong()) {
            throw ZdbException(
                ZdbStatus.INVALID_ARGUMENT,
                "Unexpected EOF at offset $pos (need $rawLen, have $remaining)"
            )
        }
        val len = rawLen.toInt()
        chargeBytes(rawLen + 16L)
        val slice = data.copyOfRange(pos, pos + len)
        pos += len
        return slice
    }

    fun readString(): String = String(readBytes(), StandardCharsets.UTF_8)
}

object WireCodec {
    fun encodeFrame(msgType: MsgType, requestId: Long, payload: ByteArray = ByteArray(0), flags: Int = 0): ByteArray {
        val hdr = FrameHeader(
            msgType = msgType,
            flags = flags,
            requestId = requestId,
            payloadLen = payload.size.toLong()
        ).encode()
        val out = ByteArray(WireConstants.HEADER_SIZE + payload.size)
        System.arraycopy(hdr, 0, out, 0, WireConstants.HEADER_SIZE)
        if (payload.isNotEmpty()) {
            System.arraycopy(payload, 0, out, WireConstants.HEADER_SIZE, payload.size)
        }
        return out
    }

    fun decodeFrame(bytes: ByteArray): DecodedFrame {
        val header = FrameHeader.decode(bytes)
        val avail = (bytes.size - WireConstants.HEADER_SIZE).toLong()
        if (header.payloadLen > avail) {
            throw ZdbException(
                ZdbStatus.INVALID_ARGUMENT,
                "Truncated frame payload: expected ${header.payloadLen}, got $avail"
            )
        }
        val end = WireConstants.HEADER_SIZE + header.payloadLen.toInt()
        return DecodedFrame(header, bytes.copyOfRange(WireConstants.HEADER_SIZE, end))
    }

    fun encodeValue(valItem: ZdbValue, preserveObjectAbsent: Boolean = false): ByteArray {
        val w = ByteWriter(64)
        writeValue(w, valItem, preserveObjectAbsent = preserveObjectAbsent)
        return w.toByteArray()
    }

    fun decodeValue(bytes: ByteArray): ZdbValue {
        val r = ByteReader(bytes)
        val v = readValue(r, 0)
        if (r.remaining != 0) {
            throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "Trailing bytes after Value decode: ${r.remaining}")
        }
        return v
    }

    internal fun writeValue(w: ByteWriter, v: ZdbValue, preserveObjectAbsent: Boolean) {
        w.writeU8(v.tag.code)
        when (v) {
            is ZdbValue.Absent, is ZdbValue.Null -> {}
            is ZdbValue.Bool -> w.writeU8(if (v.value) 1 else 0)
            is ZdbValue.Int64 -> w.writeU64(v.value)
            is ZdbValue.Float64 -> w.writeF64(v.value)
            is ZdbValue.Timestamp -> w.writeU64(v.micros)
            is ZdbValue.Str -> w.writeString(v.value)
            is ZdbValue.Bytes -> w.writeBytes(v.value)
            is ZdbValue.Reference -> w.writeString(v.path)
            is ZdbValue.ArrayVal -> {
                w.writeU32(v.items.size)
                for (item in v.items) {
                    writeValue(w, item, preserveObjectAbsent = false)
                }
            }
            is ZdbValue.ObjectVal -> {
                val entries = if (preserveObjectAbsent) {
                    v.fields.entries
                        .map { it.key to it.value }
                        .sortedWith { a, b ->
                            compareUtf8(a.first, b.first)
                        }
                } else {
                    v.canonicalEntries()
                }
                w.writeU32(entries.size)
                for ((k, fv) in entries) {
                    w.writeString(k)
                    writeValue(w, fv, preserveObjectAbsent = false)
                }
            }
        }
    }

    private fun compareUtf8(a: String, b: String): Int {
        val ab = a.toByteArray(StandardCharsets.UTF_8)
        val bb = b.toByteArray(StandardCharsets.UTF_8)
        val n = minOf(ab.size, bb.size)
        for (i in 0 until n) {
            val ua = ab[i].toInt() and 0xff
            val ub = bb[i].toInt() and 0xff
            if (ua != ub) return if (ua < ub) -1 else 1
        }
        return ab.size.compareTo(bb.size)
    }

    internal fun readValue(r: ByteReader, depth: Int = 0): ZdbValue {
        if (depth > WireConstants.MAX_DEPTH) {
            throw ZdbException(
                ZdbStatus.INVALID_ARGUMENT,
                "Wire value nesting depth exceeded (max ${WireConstants.MAX_DEPTH})"
            )
        }
        r.chargeNodes(1)
        r.chargeBytes(16L)
        val tag = ZdbValueTag.fromCode(r.readU8())
        return when (tag) {
            ZdbValueTag.ABSENT -> ZdbValue.Absent
            ZdbValueTag.NULL -> ZdbValue.Null
            ZdbValueTag.BOOLEAN -> when (val b = r.readU8()) {
                0 -> ZdbValue.Bool(false)
                1 -> ZdbValue.Bool(true)
                else -> throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "Invalid boolean byte: $b")
            }
            ZdbValueTag.INT64 -> ZdbValue.Int64(r.readU64())
            ZdbValueTag.FLOAT64 -> ZdbValue.Float64(r.readF64())
            ZdbValueTag.TIMESTAMP -> ZdbValue.Timestamp(r.readU64())
            ZdbValueTag.STRING -> ZdbValue.Str(r.readString())
            ZdbValueTag.BYTES -> ZdbValue.Bytes(r.readBytes())
            ZdbValueTag.REFERENCE -> ZdbValue.Reference(r.readString())
            ZdbValueTag.ARRAY -> {
                val count = r.validateCount(r.readU32Unsigned(), 1, 16)
                val items = ArrayList<ZdbValue>(count)
                for (i in 0 until count) items.add(readValue(r, depth + 1))
                ZdbValue.ArrayVal(items)
            }
            ZdbValueTag.OBJECT -> {
                val count = r.validateCount(r.readU32Unsigned(), 5, 32)
                val map = LinkedHashMap<String, ZdbValue>(count)
                for (i in 0 until count) {
                    val k = r.readString()
                    map[k] = readValue(r, depth + 1)
                }
                ZdbValue.ObjectVal(map)
            }
        }
    }

    internal fun writeCursor(w: ByteWriter, c: Cursor) {
        w.writeU64(c.databaseEpoch)
        w.writeString(c.partitionId)
        w.writeU64(c.revision)
        w.writeU64(c.queryHash)
        w.writeU64(c.securityVersion)
        w.writeU32(c.partitionCursors.size)
        for (pc in c.partitionCursors) {
            w.writeString(pc.partitionId)
            w.writeU64(pc.revision)
        }
    }

    fun encodeCursor(c: Cursor): ByteArray {
        val w = ByteWriter(128)
        writeCursor(w, c)
        return w.toByteArray()
    }

    fun decodeCursor(bytes: ByteArray): Cursor {
        val r = ByteReader(bytes)
        val c = readCursor(r)
        if (r.remaining != 0) throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "Trailing bytes in Cursor")
        return c
    }

    internal fun readCursor(r: ByteReader): Cursor {
        val epoch = r.readU64()
        val pid = r.readString()
        val rev = r.readU64()
        val qhash = r.readU64()
        val secVer = r.readU64()
        val count = r.validateCount(r.readU32Unsigned(), 12, 32)
        val pcs = ArrayList<PartitionRevision>(count)
        for (i in 0 until count) {
            r.chargeNodes(1)
            pcs.add(PartitionRevision(r.readString(), r.readU64()))
        }
        return Cursor(epoch, pid, rev, qhash, secVer, pcs)
    }

    internal fun writePageCursor(w: ByteWriter, pc: PageCursor) {
        w.writeU64(pc.databaseEpoch)
        w.writeU64(pc.queryHash)
        w.writeU64(pc.securityVersion)
        w.writeU64(pc.snapshotRevision)
        w.writeU32(pc.lastSortTuple.size)
        for (v in pc.lastSortTuple) writeValue(w, v, preserveObjectAbsent = false)
        w.writeString(pc.lastPath)
    }

    fun encodePageCursor(pc: PageCursor): ByteArray {
        val w = ByteWriter(128)
        writePageCursor(w, pc)
        return w.toByteArray()
    }

    fun decodePageCursor(bytes: ByteArray): PageCursor {
        val r = ByteReader(bytes)
        val pc = readPageCursor(r)
        if (r.remaining != 0) throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "Trailing bytes in PageCursor")
        return pc
    }

    internal fun readPageCursor(r: ByteReader): PageCursor {
        val epoch = r.readU64()
        val qhash = r.readU64()
        val secVer = r.readU64()
        val snapRev = r.readU64()
        val count = r.validateCount(r.readU32Unsigned(), 1, 16)
        val tuple = ArrayList<ZdbValue>(count)
        for (i in 0 until count) tuple.add(readValue(r, 0))
        val lastPath = r.readString()
        ZdbPath.validate(lastPath)
        return PageCursor(epoch, qhash, secVer, snapRev, tuple, lastPath)
    }

    internal fun readRecordEnvelope(r: ByteReader): RecordEnvelope {
        r.chargeNodes(1)
        r.chargeBytes(48L)
        val pid = r.readString()
        val path = r.readString()
        val rev = r.readU64()
        val gen = r.readU64()
        val deleted = r.readU8() != 0
        val payload = readValue(r, 0)
        return RecordEnvelope(pid, path, rev, gen, deleted, payload)
    }

    internal fun readChangeEvent(r: ByteReader): ChangeEvent {
        r.chargeNodes(1)
        r.chargeBytes(64L)
        val pid = r.readString()
        val rev = r.readU64()
        val ordinal = r.readU32()
        val txId = r.readU64()
        val mutId = r.readString()
        val recPath = r.readString()
        val op = ChangeOp.fromCode(r.readU8())
        val cfCount = r.validateCount(r.readU32Unsigned(), 4, 24)
        val cf = ArrayList<String>(cfCount)
        for (i in 0 until cfCount) {
            r.chargeNodes(1)
            cf.add(r.readString())
        }
        val before = readValue(r, 0)
        val after = readValue(r, 0)
        return ChangeEvent(pid, rev, ordinal, txId, mutId, recPath, op, cf, before, after)
    }

    fun decodeErrorResp(payload: ByteArray): ZdbException {
        val r = ByteReader(payload)
        val code = ZdbStatus.fromCode(r.readU16())
        val msg = r.readString()
        val detail = if (r.remaining > 0) r.readString() else ""
        return ZdbException(code, msg, detail)
    }

    private fun encodeQueryPayload(req: QueryRequest): ByteArray {
        val w = ByteWriter(256)
        w.writeString(req.path)
        val hasOrGroups = req.orGroups.isNotEmpty()
        val hasFulltext = req.fulltext != null
        var flags = 0
        if (req.shallow) flags = flags or 0x01
        if (req.countOnly) flags = flags or 0x02
        if (req.depth != null) flags = flags or 0x04
        if (req.limit != null) flags = flags or 0x08
        if (req.pageCursor != null) flags = flags or 0x10
        if (req.exactGet) flags = flags or 0x20
        if (hasOrGroups) flags = flags or 0x40
        if (hasFulltext) flags = flags or 0x80
        w.writeU8(flags)
        if (req.depth != null) w.writeU16(req.depth)

        w.writeU32(req.filters.size)
        for (f in req.filters) {
            w.writeString(f.field)
            w.writeU8(f.op.code)
            writeValue(w, f.value, preserveObjectAbsent = false)
        }
        w.writeU32(req.orderBy.size)
        for (ob in req.orderBy) {
            w.writeString(ob.field)
            w.writeU8(ob.direction.code)
        }
        if (req.limit != null) w.writeU32(req.limit)
        if (req.pageCursor != null) writePageCursor(w, req.pageCursor)

        w.writeU32(req.projection.size)
        for (p in req.projection) w.writeString(p)

        w.writeU32(req.includeRefs.size)
        for (rf in req.includeRefs) w.writeString(rf)

        // Backwards-compatible trailing extensions for OR groups (0x40) & fulltext search (0x80)
        if (hasOrGroups) {
            w.writeU32(req.orGroups.size)
            for (group in req.orGroups) {
                w.writeU32(group.size)
                for (f in group) {
                    w.writeString(f.field)
                    w.writeU8(f.op.code)
                    writeValue(w, f.value, preserveObjectAbsent = false)
                }
            }
        }
        if (req.fulltext != null) {
            w.writeString(req.fulltext.field)
            w.writeString(req.fulltext.query)
        }

        return w.toByteArray()
    }

    fun encodeQueryReq(requestId: Long, req: QueryRequest): ByteArray =
        encodeFrame(MsgType.QUERY_REQ, requestId, encodeQueryPayload(req))

    fun encodeExplainReq(requestId: Long, req: QueryRequest): ByteArray =
        encodeFrame(MsgType.EXPLAIN_REQ, requestId, encodeQueryPayload(req))

    fun decodeQueryResp(payload: ByteArray): QueryResponse {
        val r = ByteReader(payload)
        val snapRev = r.readU64()
        val epoch = r.readU64()
        val count = r.readU64()
        val itemCount = r.validateCount(r.readU32Unsigned(), 26, 64)
        val items = ArrayList<RecordEnvelope>(itemCount)
        for (i in 0 until itemCount) items.add(readRecordEnvelope(r))
        val hasPc = r.readU8() != 0
        val nextPc = if (hasPc) readPageCursor(r) else null
        val refCount = r.validateCount(r.readU32Unsigned(), 6, 32)
        val refs = ArrayList<RefResult>(refCount)
        for (i in 0 until refCount) {
            r.chargeNodes(1)
            val path = r.readString()
            val status = RefStatus.fromCode(r.readU8())
            val hasRec = r.readU8() != 0
            val rec = if (hasRec) readRecordEnvelope(r) else null
            refs.add(RefResult(path, status, rec))
        }
        return QueryResponse(snapRev, epoch, count, items, nextPc, refs)
    }

    fun decodeExplainResp(payload: ByteArray): ExplainReport {
        val r = ByteReader(payload)
        val planKind = r.readU8()
        val hasIdx = r.readU8() != 0
        val indexId = if (hasIdx) r.readU32() else null
        val indexName = r.readString()
        val recordsScanned = r.readU64()
        val resultsReturned = r.readU64()
        val rlsFiltered = r.readU64()
        val elapsedUs = r.readU64()
        val estimatedCost = r.readU64()
        return ExplainReport(planKind, indexId, indexName, recordsScanned, resultsReturned, rlsFiltered, elapsedUs, estimatedCost)
    }

    fun encodeMutateReq(requestId: Long, env: MutationEnvelope): ByteArray {
        val w = ByteWriter(256)
        w.writeString(env.clientId)
        w.writeString(env.mutationId)
        w.writeU64(env.baseRevision)
        if (env.recordGeneration != null) {
            w.writeU8(1)
            w.writeU64(env.recordGeneration)
        } else {
            w.writeU8(0)
        }
        w.writeU8(env.op.code)
        w.writeString(env.path)
        writeValue(w, env.payload, preserveObjectAbsent = env.op == MutationOp.PATCH)
        w.writeU64(env.casExpectedRevision)
        w.writeU64(env.casExpectedGeneration)
        return encodeFrame(MsgType.MUTATE_REQ, requestId, w.toByteArray())
    }

    fun decodeMutationReceipt(payload: ByteArray): MutationReceipt {
        val r = ByteReader(payload)
        val rev = r.readU64()
        val gen = r.readU64()
        val status = ZdbStatus.fromCode(r.readU16())
        val result = readValue(r)
        return MutationReceipt(rev, gen, status, result)
    }

    fun encodeTxReq(requestId: Long, tx: TxRequest): ByteArray {
        val w = ByteWriter(512)
        w.writeString(tx.clientId)
        w.writeString(tx.mutationId)
        w.writeU64(tx.baseRevision)
        w.writeString(tx.partitionId)

        w.writeU32(tx.readSet.size)
        for (entry in tx.readSet) {
            w.writeString(entry.path)
            w.writeU64(entry.expectedRevision)
            w.writeU64(entry.expectedGeneration)
        }

        w.writeU32(tx.rangeReads.size)
        for (entry in tx.rangeReads) {
            w.writeU32(entry.indexId)
            w.writeBytes(entry.startKey)
            w.writeBytes(entry.endKey)
            w.writeU64(entry.snapshotRevision)
        }

        w.writeU32(tx.ops.size)
        for (op in tx.ops) {
            w.writeU8(op.op.code)
            w.writeString(op.path)
            if (op.recordGeneration != null) {
                w.writeU8(1)
                w.writeU64(op.recordGeneration)
            } else {
                w.writeU8(0)
            }
            writeValue(w, op.payload, preserveObjectAbsent = op.op == MutationOp.PATCH)
            w.writeU64(op.casExpectedRevision)
            w.writeU64(op.casExpectedGeneration)
        }
        return encodeFrame(MsgType.TX_REQ, requestId, w.toByteArray())
    }

    fun decodeSyncPullResp(payload: ByteArray): SyncPullResp {
        val r = ByteReader(payload)
        val epoch = r.readU64()
        val curRev = r.readU64()
        val gcFloor = r.readU64()
        val secVer = r.readU64()
        val count = r.validateCount(r.readU32Unsigned(), 39, 64)
        val events = ArrayList<ChangeEvent>(count)
        for (i in 0 until count) events.add(readChangeEvent(r))
        var hasMore = false
        var lastOrdinal: Long? = null
        if (r.remaining >= 1) {
            hasMore = r.readU8() != 0
        }
        if (r.remaining >= 4) {
            val rawOrdinal = r.readU32Unsigned()
            lastOrdinal = if (rawOrdinal == 0xFFFFFFFFL) null else rawOrdinal
        }
        return SyncPullResp(epoch, curRev, gcFloor, secVer, events, hasMore, lastOrdinal)
    }

    fun <T> parseResponseFrame(frameBytes: ByteArray, expectedType: MsgType, decode: (ByteArray) -> T): T {
        val (hdr, payload) = decodeFrame(frameBytes)
        if (hdr.msgType == MsgType.ERROR_RESP) {
            throw decodeErrorResp(payload)
        }
        if (hdr.msgType != expectedType) {
            throw ZdbException(ZdbStatus.INTERNAL_ERROR, "Unexpected response msgType ${hdr.msgType}, expected $expectedType")
        }
        return decode(payload)
    }
}
