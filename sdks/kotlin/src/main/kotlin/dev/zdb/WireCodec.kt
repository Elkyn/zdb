package dev.zdb

import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.CharacterCodingException
import java.nio.charset.CharsetDecoder
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets

object WireConstants {
    const val MAGIC_BYTES: Int = 0x5A44
    const val PROTOCOL_VERSION: Int = 1
    const val HEADER_SIZE: Int = 16
    const val MAX_FRAME_BYTES: Int = 8 * 1024 * 1024
    const val MAX_DEPTH: Int = 64
    const val MAX_DECODE_NODES: Int = 100_000
    const val MAX_DECODED_BYTES: Int = 32 * 1024 * 1024
    const val MAX_VECTOR_FIELD_BYTES: Int = 256
    const val MAX_VECTOR_DIMENSIONS: Int = 4096
    const val MAX_GEO_FIELD_BYTES: Int = 256
    const val MAX_AGG_GROUP_BY_FIELDS: Int = 4
    const val MAX_AGG_EXPRESSIONS: Int = 8
    const val MAX_AGG_ALIAS_BYTES: Int = 64
    const val MAX_QUERY_ORDER_BY: Int = 16
    const val DEFAULT_VECTOR_M: Int = 16
    const val DEFAULT_VECTOR_EF_CONSTRUCTION: Int = 100
    const val DEFAULT_GEO_MIN_LEVEL: Int = 4
    const val DEFAULT_GEO_MAX_LEVEL: Int = 20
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
    ARRAY_CONTAINS(7),
    STARTS_WITH(8),
    ARRAY_CONTAINS_ANY(9),
    NOT_IN(10),
    EXISTS(11);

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
            "startsWith", "starts_with", "starts-with" -> STARTS_WITH
            "array-contains-any", "array_contains_any", "arrayContainsAny" -> ARRAY_CONTAINS_ANY
            "not-in", "not_in", "notIn", "NOT_IN" -> NOT_IN
            "exists", "EXISTS" -> EXISTS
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

enum class VectorMetric(val code: Int, val jsonName: String) {
    COSINE(0, "cosine"),
    L2(1, "l2"),
    DOT(2, "dot");

    companion object {
        fun fromCode(code: Int): VectorMetric =
            entries.find { it.code == code }
                ?: throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "Invalid VectorMetric: $code")

        fun parse(s: String): VectorMetric = when (s.lowercase()) {
            "cosine" -> COSINE
            "l2", "euclidean" -> L2
            "dot", "inner_product" -> DOT
            else -> throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "Unknown vector metric: $s")
        }
    }
}

data class VectorQuery(
    val field: String,
    val values: FloatArray,
    val metric: VectorMetric = VectorMetric.COSINE,
    val efSearch: Int = 0,
    val maxDistance: Float? = null
) {
    fun validate() {
        val fieldLen = field.toByteArray(StandardCharsets.UTF_8).size
        if (fieldLen == 0 || fieldLen > WireConstants.MAX_VECTOR_FIELD_BYTES) {
            throw ZdbException(
                ZdbStatus.INVALID_ARGUMENT,
                "VectorQuery field must be 1..${WireConstants.MAX_VECTOR_FIELD_BYTES} UTF-8 bytes (got $fieldLen)"
            )
        }
        if (values.isEmpty() || values.size > WireConstants.MAX_VECTOR_DIMENSIONS) {
            throw ZdbException(
                ZdbStatus.INVALID_ARGUMENT,
                "VectorQuery values must have 1..${WireConstants.MAX_VECTOR_DIMENSIONS} dimensions (got ${values.size})"
            )
        }
        for (i in values.indices) {
            if (!values[i].isFinite()) {
                throw ZdbException(
                    ZdbStatus.INVALID_ARGUMENT,
                    "VectorQuery values[$i] must be finite (got ${values[i]})"
                )
            }
        }
        if (efSearch < 0 || efSearch > 0xFFFF) {
            throw ZdbException(
                ZdbStatus.INVALID_ARGUMENT,
                "VectorQuery efSearch must be in 0..65535 (got $efSearch)"
            )
        }
        if (maxDistance != null && !maxDistance.isFinite()) {
            throw ZdbException(
                ZdbStatus.INVALID_ARGUMENT,
                "VectorQuery maxDistance must be finite (got $maxDistance)"
            )
        }
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is VectorQuery) return false
        return field == other.field &&
            values.contentEquals(other.values) &&
            metric == other.metric &&
            efSearch == other.efSearch &&
            maxDistance == other.maxDistance
    }

    override fun hashCode(): Int {
        var result = field.hashCode()
        result = 31 * result + values.contentHashCode()
        result = 31 * result + metric.hashCode()
        result = 31 * result + efSearch
        result = 31 * result + (maxDistance?.hashCode() ?: 0)
        return result
    }
}

enum class FulltextMatchMode(val code: Int) {
    ALL_TERMS(0),
    ANY_TERM(1);

    companion object {
        fun fromCode(code: Int): FulltextMatchMode =
            entries.find { it.code == code }
                ?: throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "Invalid FulltextMatchMode: $code")

        fun parse(s: String): FulltextMatchMode = when (s.lowercase()) {
            "all", "all_terms", "allterms" -> ALL_TERMS
            "any", "any_term", "anyterm" -> ANY_TERM
            else -> throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "Unknown FulltextMatchMode: $s")
        }
    }
}

data class HybridRrfSpec(
    val bm25Only: Boolean = false,
    val rrfK: Int = 60,
    val bm25Weight: Float = 1.0f,
    val vectorWeight: Float = if (bm25Only) 0.0f else 1.0f,
    val bm25K1: Float = 1.2f,
    val bm25B: Float = 0.75f,
    val bm25K: Int = 0,
    val vectorK: Int = 0,
    val candidateMultiplier: Int = 4,
    val ftMatchMode: FulltextMatchMode = FulltextMatchMode.ALL_TERMS
) {
    fun validate() {
        if (rrfK !in 1..10_000) {
            throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "HybridRrfSpec rrfK must be in 1..10000 (got $rrfK)")
        }
        if (bm25K !in 0..1_000) {
            throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "HybridRrfSpec bm25K must be in 0..1000 (got $bm25K)")
        }
        if (vectorK !in 0..1_000) {
            throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "HybridRrfSpec vectorK must be in 0..1000 (got $vectorK)")
        }
        if (candidateMultiplier !in 1..16) {
            throw ZdbException(
                ZdbStatus.INVALID_ARGUMENT,
                "HybridRrfSpec candidateMultiplier must be in 1..16 (got $candidateMultiplier)"
            )
        }
        if (!bm25Weight.isFinite() || !vectorWeight.isFinite() || !bm25K1.isFinite() || !bm25B.isFinite()) {
            throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "HybridRrfSpec float parameters must be finite")
        }
    }
}

enum class AggOp(val code: Int) {
    COUNT(0),
    SUM(1),
    AVG(2),
    MIN(3),
    MAX(4);

    companion object {
        fun fromCode(code: Int): AggOp =
            entries.find { it.code == code }
                ?: throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "Invalid AggOp: $code")

        fun parse(s: String): AggOp = when (s.lowercase()) {
            "count" -> COUNT
            "sum" -> SUM
            "avg" -> AVG
            "min" -> MIN
            "max" -> MAX
            else -> throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "Unknown AggOp: $s")
        }
    }
}

data class AggExpr(
    val alias: String,
    val op: AggOp,
    val field: String? = null
) {
    companion object {
        fun count(alias: String = "count", field: String? = null): AggExpr = AggExpr(alias, AggOp.COUNT, field)
        fun sum(alias: String, field: String): AggExpr = AggExpr(alias, AggOp.SUM, field)
        fun avg(alias: String, field: String): AggExpr = AggExpr(alias, AggOp.AVG, field)
        fun min(alias: String, field: String): AggExpr = AggExpr(alias, AggOp.MIN, field)
        fun max(alias: String, field: String): AggExpr = AggExpr(alias, AggOp.MAX, field)
    }
}

data class AggregateSpec(
    val groupBy: List<String> = emptyList(),
    val aggs: List<AggExpr>,
    val groupLimit: Int? = null,
    val groupOrderBy: List<QueryOrderBy> = emptyList()
) {
    fun validate() {
        if (groupBy.size > WireConstants.MAX_AGG_GROUP_BY_FIELDS) {
            throw ZdbException(
                ZdbStatus.INVALID_ARGUMENT,
                "AggregateSpec groupBy exceeds max ${WireConstants.MAX_AGG_GROUP_BY_FIELDS} fields"
            )
        }
        for (g in groupBy) {
            val n = g.toByteArray(StandardCharsets.UTF_8).size
            if (n == 0 || n > 256) {
                throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "AggregateSpec groupBy field must be 1..256 UTF-8 bytes")
            }
        }
        if (aggs.isEmpty() || aggs.size > WireConstants.MAX_AGG_EXPRESSIONS) {
            throw ZdbException(
                ZdbStatus.INVALID_ARGUMENT,
                "AggregateSpec aggs must have 1..${WireConstants.MAX_AGG_EXPRESSIONS} expressions"
            )
        }
        for (a in aggs) {
            val alen = a.alias.toByteArray(StandardCharsets.UTF_8).size
            if (alen == 0 || alen > WireConstants.MAX_AGG_ALIAS_BYTES) {
                throw ZdbException(
                    ZdbStatus.INVALID_ARGUMENT,
                    "AggExpr alias must be 1..${WireConstants.MAX_AGG_ALIAS_BYTES} UTF-8 bytes"
                )
            }
            if (a.field != null) {
                val flen = a.field.toByteArray(StandardCharsets.UTF_8).size
                if (flen == 0 || flen > 256) {
                    throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "AggExpr field must be 1..256 UTF-8 bytes")
                }
            }
        }
        if (groupLimit != null && groupLimit < 1) {
            throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "AggregateSpec groupLimit must be >= 1 (got $groupLimit)")
        }
        if (groupOrderBy.size > WireConstants.MAX_QUERY_ORDER_BY) {
            throw ZdbException(
                ZdbStatus.INVALID_ARGUMENT,
                "AggregateSpec groupOrderBy exceeds max ${WireConstants.MAX_QUERY_ORDER_BY} fields"
            )
        }
    }
}

data class AggregateGroup(
    val key: Map<String, ZdbValue>,
    val values: Map<String, ZdbValue>
)

data class AggregateResult(
    val aliases: List<String>,
    val groupBy: List<String>,
    val groups: List<AggregateGroup>
)

enum class GeoQueryKind(val code: Int) {
    NEAR(0),
    WITHIN_BOX(1);

    companion object {
        fun fromCode(code: Int): GeoQueryKind =
            entries.find { it.code == code }
                ?: throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "Invalid GeoQueryKind: $code")
    }
}

data class GeoNear(val lat: Double, val lng: Double, val radiusMeters: Double)

data class GeoBox(val minLat: Double, val minLng: Double, val maxLat: Double, val maxLng: Double)

data class GeoQuery(
    val field: String,
    val kind: GeoQueryKind,
    val near: GeoNear? = null,
    val box: GeoBox? = null
) {
    fun validate() {
        val fieldLen = field.toByteArray(StandardCharsets.UTF_8).size
        if (fieldLen == 0 || fieldLen > WireConstants.MAX_GEO_FIELD_BYTES) {
            throw ZdbException(
                ZdbStatus.INVALID_ARGUMENT,
                "GeoQuery field must be 1..${WireConstants.MAX_GEO_FIELD_BYTES} UTF-8 bytes (got $fieldLen)"
            )
        }
        when (kind) {
            GeoQueryKind.NEAR -> {
                val gn = near
                    ?: throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "GeoQuery.NEAR requires near parameters")
                if (!gn.lat.isFinite() || !gn.lng.isFinite() || !gn.radiusMeters.isFinite()) {
                    throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "GeoQuery.NEAR values must be finite")
                }
                if (gn.lat < -90.0 || gn.lat > 90.0 || gn.lng < -180.0 || gn.lng > 180.0 || gn.radiusMeters < 0.0) {
                    throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "GeoQuery.NEAR coordinates or radius out of range")
                }
            }
            GeoQueryKind.WITHIN_BOX -> {
                val gb = box
                    ?: throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "GeoQuery.WITHIN_BOX requires box parameters")
                if (!gb.minLat.isFinite() || !gb.minLng.isFinite() || !gb.maxLat.isFinite() || !gb.maxLng.isFinite()) {
                    throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "GeoQuery.WITHIN_BOX values must be finite")
                }
                if (gb.minLat < -90.0 || gb.minLat > 90.0 || gb.maxLat < -90.0 || gb.maxLat > 90.0 ||
                    gb.minLng < -180.0 || gb.minLng > 180.0 || gb.maxLng < -180.0 || gb.maxLng > 180.0 ||
                    gb.minLat > gb.maxLat
                ) {
                    throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "GeoQuery.WITHIN_BOX coordinates out of range")
                }
            }
        }
    }

    companion object {
        fun near(field: String, lat: Double, lng: Double, radiusMeters: Double): GeoQuery =
            GeoQuery(field = field, kind = GeoQueryKind.NEAR, near = GeoNear(lat, lng, radiusMeters))

        fun withinBox(
            field: String,
            minLat: Double,
            minLng: Double,
            maxLat: Double,
            maxLng: Double
        ): GeoQuery = GeoQuery(
            field = field,
            kind = GeoQueryKind.WITHIN_BOX,
            box = GeoBox(minLat, minLng, maxLat, maxLng)
        )
    }
}

data class CollectionGroupSpec(
    val collectionId: String,
    val scopePrefix: String? = null,
    val minDepth: Int? = null,
    val maxDepth: Int? = null
) {
    fun validate() {
        if (!isValidCollectionGroupId(collectionId)) {
            throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "Invalid collectionGroup collectionId: $collectionId")
        }
        if (scopePrefix != null) {
            ZdbPath.validate(scopePrefix)
        }
        if (minDepth != null && (minDepth < 2 || minDepth > 32)) {
            throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "CollectionGroupSpec minDepth must be in 2..32 (got $minDepth)")
        }
        if (maxDepth != null && (maxDepth < 2 || maxDepth > 32)) {
            throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "CollectionGroupSpec maxDepth must be in 2..32 (got $maxDepth)")
        }
        if (minDepth != null && maxDepth != null && minDepth > maxDepth) {
            throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "CollectionGroupSpec minDepth ($minDepth) > maxDepth ($maxDepth)")
        }
    }

    companion object {
        fun isValidCollectionGroupId(cid: String): Boolean {
            val bytes = cid.toByteArray(StandardCharsets.UTF_8)
            if (bytes.isEmpty() || bytes.size > ZdbPath.MAX_SEGMENT_BYTES) return false
            if (cid == "." || cid == ".." || cid == "*") return false
            if (bytes[0] == '$'.code.toByte()) return false
            for (b in bytes) {
                if (b == '/'.code.toByte() || b == 0.toByte()) return false
            }
            return true
        }
    }
}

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
    val vector: VectorQuery? = null,
    val hybrid: HybridRrfSpec? = null,
    val aggregate: AggregateSpec? = null,
    val geo: GeoQuery? = null,
    val collectionGroup: CollectionGroupSpec? = null,
    val orderBy: List<QueryOrderBy> = emptyList(),
    val limit: Int? = null,
    val pageCursor: PageCursor? = null,
    val projection: List<String> = emptyList(),
    val countOnly: Boolean = false,
    val includeRefs: List<String> = emptyList(),
    val exactGet: Boolean = false
) {
    fun nearVector(
        field: String,
        values: FloatArray,
        metric: VectorMetric = VectorMetric.COSINE,
        efSearch: Int = 0,
        maxDistance: Float? = null
    ): QueryRequest {
        val vq = VectorQuery(field, values.copyOf(), metric, efSearch, maxDistance)
        vq.validate()
        return copy(vector = vq)
    }

    fun nearVector(
        field: String,
        values: List<Float>,
        metric: VectorMetric = VectorMetric.COSINE,
        efSearch: Int = 0,
        maxDistance: Float? = null
    ): QueryRequest = nearVector(field, values.toFloatArray(), metric, efSearch, maxDistance)

    fun hybrid(spec: HybridRrfSpec = HybridRrfSpec()): QueryRequest {
        spec.validate()
        return copy(hybrid = spec)
    }

    fun aggregate(spec: AggregateSpec): QueryRequest {
        spec.validate()
        return copy(aggregate = spec)
    }

    fun nearGeo(field: String, lat: Double, lng: Double, radiusMeters: Double): QueryRequest {
        val gq = GeoQuery.near(field, lat, lng, radiusMeters)
        gq.validate()
        return copy(geo = gq)
    }

    fun withinBox(
        field: String,
        minLat: Double,
        minLng: Double,
        maxLat: Double,
        maxLng: Double
    ): QueryRequest {
        val gq = GeoQuery.withinBox(field, minLat, minLng, maxLat, maxLng)
        gq.validate()
        return copy(geo = gq)
    }

    companion object {
        fun collectionGroup(
            collectionId: String,
            scopePrefix: String? = null,
            minDepth: Int? = null,
            maxDepth: Int? = null
        ): QueryRequest {
            val cg = CollectionGroupSpec(collectionId, scopePrefix, minDepth, maxDepth)
            cg.validate()
            return QueryRequest(path = scopePrefix ?: "/", collectionGroup = cg)
        }
    }
}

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
    val includedRefs: List<RefResult>,
    /**
     * Vector distances aligned 1:1 with [items]. In hybrid queries, lexical-only hits carry
     * `Float.NaN` to preserve array index alignment; use [normalizedDistances] or [finiteDistanceAt]
     * for nullable access.
     */
    val distances: List<Float> = emptyList(),
    val scores: List<Float> = emptyList(),
    val bm25Scores: List<Float> = emptyList(),
    val aggregateResult: AggregateResult? = null,
    /** Great-circle geo distances in meters aligned 1:1 with [items] for geo NEAR queries. */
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
    val afterOrDelta: ZdbValue,
    val generation: Long? = null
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
    val lastOrdinal: Long? = null,
    val snapshotRequired: Boolean = false
)

internal fun String.strictUtf8(): ByteArray = try {
    encodeToByteArray(throwOnInvalidSequence = true)
} catch (_: CharacterCodingException) {
    throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "Unpaired UTF-16 surrogate")
}

internal fun normalizeUnsignedOrdinal(ordinal: Long?): Long? {
    if (ordinal == null) return null
    if (ordinal < 0L || ordinal > 0xFFFFFFFFL) {
        throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "Ordinal out of unsigned u32 range: $ordinal")
    }
    return if (ordinal == 0xFFFFFFFFL) null else ordinal
}

enum class PlanKind(val code: Int) {
    PRIMARY_SCAN(0),
    INDEX_SCAN(1),
    MULTI_RANGE_INDEX_SCAN(2),
    ARRAY_INDEX_SCAN(3),
    SHORT_CIRCUIT_DENIED(4),
    FULLTEXT_INDEX_SCAN(5),
    VECTOR_INDEX_SCAN(6),
    HYBRID_RRF_SCAN(7),
    AGGREGATE_SCAN(8),
    GEO_INDEX_SCAN(9),
    COLLECTION_GROUP_SCAN(10);

    companion object {
        fun fromCode(code: Int): PlanKind =
            entries.find { it.code == code }
                ?: throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "Invalid PlanKind: $code")
    }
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
    FULLTEXT(3, "fulltext"),
    VECTOR(4, "vector"),
    GEO(5, "geo");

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
    val fields: List<IndexFieldDef>,
    val vectorDimensions: Int = 0,
    val vectorMetric: VectorMetric = VectorMetric.COSINE,
    val vectorM: Int = WireConstants.DEFAULT_VECTOR_M,
    val vectorEfConstruction: Int = WireConstants.DEFAULT_VECTOR_EF_CONSTRUCTION,
    val geoCurve: Int = 0,
    val geoMinLevel: Int = WireConstants.DEFAULT_GEO_MIN_LEVEL,
    val geoMaxLevel: Int = WireConstants.DEFAULT_GEO_MAX_LEVEL,
    val collectionGroup: Boolean = false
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

    fun writeF32(v: Float) {
        writeU32(java.lang.Float.floatToRawIntBits(v))
    }

    fun writeF64(v: Double) {
        writeU64(java.lang.Double.doubleToRawLongBits(v))
    }

    fun writeBytes(bytes: ByteArray) {
        writeU32(bytes.size)
        out.write(bytes)
    }

    fun writeString(str: String) {
        writeBytes(str.strictUtf8())
    }

    fun toByteArray(): ByteArray = out.toByteArray()
}

internal class ByteReader(private val data: ByteArray, enforceFrameLimit: Boolean = true) {
    var pos: Int = 0
        private set
    private var nodes: Int = 0
    private var decodedBytes: Long = 0L
    private val buf = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN)
    private val utf8Decoder: CharsetDecoder by lazy(LazyThreadSafetyMode.NONE) {
        StandardCharsets.UTF_8.newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
    }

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

    fun readF32(): Float = java.lang.Float.intBitsToFloat(readU32())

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

    fun readString(): String {
        val rawLen = readU32Unsigned()
        if (rawLen > remaining.toLong()) {
            throw ZdbException(
                ZdbStatus.INVALID_ARGUMENT,
                "Unexpected EOF at offset $pos (need $rawLen, have $remaining)"
            )
        }
        val len = rawLen.toInt()
        chargeBytes(rawLen + 16L)
        val start = pos
        pos += len
        if (len == 0) return ""
        return try {
            utf8Decoder.reset()
            utf8Decoder.decode(ByteBuffer.wrap(data, start, len)).toString()
        } catch (e: CharacterCodingException) {
            throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "Invalid UTF-8 string in wire payload: ${e.message}")
        }
    }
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
        val wirePath = if (req.collectionGroup != null) (req.collectionGroup.scopePrefix ?: "/") else req.path
        w.writeString(wirePath)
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
        // Backwards-compatible trailing extension block (`ext_flags` in strict ascending bit order):
        // 0x01 = VectorQuery, 0x02 = HybridRrfSpec, 0x04 = AggregateSpec, 0x08 = GeoQuery, 0x10 = CollectionGroupSpec
        var extFlags = 0
        if (req.vector != null) extFlags = extFlags or 0x01
        if (req.hybrid != null) extFlags = extFlags or 0x02
        if (req.aggregate != null) extFlags = extFlags or 0x04
        if (req.geo != null) extFlags = extFlags or 0x08
        if (req.collectionGroup != null) extFlags = extFlags or 0x10
        if (extFlags != 0) {
            w.writeU8(extFlags)
            if (req.vector != null) {
                req.vector.validate()
                w.writeString(req.vector.field)
                w.writeU8(req.vector.metric.code)
                w.writeU16(req.vector.efSearch)
                if (req.vector.maxDistance != null) {
                    w.writeU8(1)
                    w.writeF32(req.vector.maxDistance)
                } else {
                    w.writeU8(0)
                }
                w.writeU32(req.vector.values.size)
                for (v in req.vector.values) {
                    w.writeF32(v)
                }
            }
            if (req.hybrid != null) {
                req.hybrid.validate()
                val cfgFlags = if (req.hybrid.bm25Only) 0x01 else 0x00
                w.writeU8(cfgFlags)
                w.writeU32(req.hybrid.rrfK)
                w.writeF32(req.hybrid.bm25Weight)
                w.writeF32(req.hybrid.vectorWeight)
                w.writeF32(req.hybrid.bm25K1)
                w.writeF32(req.hybrid.bm25B)
                w.writeU32(req.hybrid.bm25K)
                w.writeU32(req.hybrid.vectorK)
                w.writeU16(req.hybrid.candidateMultiplier)
                w.writeU8(req.hybrid.ftMatchMode.code)
            }
            if (req.aggregate != null) {
                req.aggregate.validate()
                w.writeU32(req.aggregate.groupBy.size)
                for (gb in req.aggregate.groupBy) {
                    w.writeString(gb)
                }
                w.writeU32(req.aggregate.aggs.size)
                for (a in req.aggregate.aggs) {
                    w.writeString(a.alias)
                    w.writeU8(a.op.code)
                    if (a.field != null) {
                        w.writeU8(1)
                        w.writeString(a.field)
                    } else {
                        w.writeU8(0)
                    }
                }
                if (req.aggregate.groupLimit != null) {
                    w.writeU8(1)
                    w.writeU32(req.aggregate.groupLimit)
                } else {
                    w.writeU8(0)
                }
                w.writeU32(req.aggregate.groupOrderBy.size)
                for (ob in req.aggregate.groupOrderBy) {
                    w.writeString(ob.field)
                    w.writeU8(ob.direction.code)
                }
            }
            if (req.geo != null) {
                req.geo.validate()
                w.writeString(req.geo.field)
                w.writeU8(req.geo.kind.code)
                when (req.geo.kind) {
                    GeoQueryKind.NEAR -> {
                        val gn = req.geo.near!!
                        w.writeF64(gn.lat)
                        w.writeF64(gn.lng)
                        w.writeF64(gn.radiusMeters)
                    }
                    GeoQueryKind.WITHIN_BOX -> {
                        val gb = req.geo.box!!
                        w.writeF64(gb.minLat)
                        w.writeF64(gb.minLng)
                        w.writeF64(gb.maxLat)
                        w.writeF64(gb.maxLng)
                    }
                }
            }
            if (req.collectionGroup != null) {
                req.collectionGroup.validate()
                w.writeString(req.collectionGroup.collectionId)
                if (req.collectionGroup.scopePrefix != null) {
                    w.writeU8(1)
                    w.writeString(req.collectionGroup.scopePrefix)
                } else {
                    w.writeU8(0)
                }
                if (req.collectionGroup.minDepth != null || req.collectionGroup.maxDepth != null) {
                    w.writeU8(1)
                    w.writeU16(req.collectionGroup.minDepth ?: 0)
                    w.writeU16(req.collectionGroup.maxDepth ?: 0)
                } else {
                    w.writeU8(0)
                }
            }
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
        var distances: List<Float> = emptyList()
        var scores: List<Float> = emptyList()
        var bm25Scores: List<Float> = emptyList()
        var aggregateResult: AggregateResult? = null
        var geoDistances: List<Float> = emptyList()
        if (r.remaining >= 1) {
            val extFlags = r.readU8()
            if ((extFlags and 0x01) != 0) {
                val distCount = r.validateCount(r.readU32Unsigned(), 4, 4)
                r.chargeBytes(distCount.toLong() * 4L)
                val distList = ArrayList<Float>(distCount)
                for (i in 0 until distCount) {
                    distList.add(r.readF32())
                }
                distances = distList
            }
            if ((extFlags and 0x02) != 0) {
                val scoreFlags = r.readU8()
                val hasBm25 = (scoreFlags and 0x01) != 0
                val elemBytes = if (hasBm25) 8 else 4
                val scoreCount = r.validateCount(r.readU32Unsigned(), elemBytes, elemBytes)
                r.chargeBytes(scoreCount.toLong() * elemBytes.toLong())
                val scoreList = ArrayList<Float>(scoreCount)
                val bm25List = if (hasBm25) ArrayList<Float>(scoreCount) else null
                for (i in 0 until scoreCount) {
                    scoreList.add(r.readF32())
                    if (bm25List != null) {
                        bm25List.add(r.readF32())
                    }
                }
                scores = scoreList
                if (bm25List != null) bm25Scores = bm25List
            }
            if ((extFlags and 0x04) != 0) {
                val rawGroupCount = r.readU32Unsigned()
                val aliasCount = r.validateCount(r.readU32Unsigned(), 4, 16)
                val aliases = ArrayList<String>(aliasCount)
                for (i in 0 until aliasCount) {
                    r.chargeNodes(1)
                    aliases.add(r.readString())
                }
                val gbCount = r.validateCount(r.readU32Unsigned(), 4, 16)
                val groupBy = ArrayList<String>(gbCount)
                for (i in 0 until gbCount) {
                    r.chargeNodes(1)
                    groupBy.add(r.readString())
                }
                val minGroupBytes = maxOf(1, gbCount + aliasCount)
                val estGroupBytes = maxOf(16, (gbCount + aliasCount) * 16)
                val groupCount = r.validateCount(rawGroupCount, minGroupBytes, estGroupBytes)
                val groups = ArrayList<AggregateGroup>(groupCount)
                for (i in 0 until groupCount) {
                    r.chargeNodes(1)
                    val keyMap = LinkedHashMap<String, ZdbValue>(gbCount)
                    for (gb in groupBy) {
                        val kv = readValue(r, 0)
                        if (kv !is ZdbValue.Absent) {
                            keyMap[gb] = kv
                        }
                    }
                    val valMap = LinkedHashMap<String, ZdbValue>(aliasCount)
                    for (al in aliases) {
                        valMap[al] = readValue(r, 0)
                    }
                    groups.add(AggregateGroup(keyMap, valMap))
                }
                aggregateResult = AggregateResult(aliases, groupBy, groups)
            }
            if ((extFlags and 0x08) != 0) {
                val gdCount = r.validateCount(r.readU32Unsigned(), 4, 4)
                r.chargeBytes(gdCount.toLong() * 4L)
                val gdList = ArrayList<Float>(gdCount)
                for (i in 0 until gdCount) {
                    gdList.add(r.readF32())
                }
                geoDistances = gdList
            }
        }
        return QueryResponse(
            snapshotRevision = snapRev,
            databaseEpoch = epoch,
            count = count,
            items = items,
            nextPageCursor = nextPc,
            includedRefs = refs,
            distances = distances,
            scores = scores,
            bm25Scores = bm25Scores,
            aggregateResult = aggregateResult,
            geoDistances = geoDistances
        )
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
        val trailer = r.remaining
        if (trailer != 0 && trailer != 5 && trailer != 6 && trailer.toLong() != 6L + 8L * count) {
            throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "Invalid change page trailer length")
        }
        if (trailer != 0) {
            val flag = r.readU8()
            if (flag > 1) throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "Invalid change page flag")
            hasMore = flag == 1
            val rawOrdinal = r.readU32Unsigned()
            lastOrdinal = if (rawOrdinal == 0xFFFFFFFFL) null else rawOrdinal
        }
        if (trailer > 6) {
            if (r.readU8() != 2) throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "Invalid change generation tag")
            for (i in events.indices) {
                val generation = r.readU64()
                if (generation != 0L) events[i] = events[i].copy(generation = generation)
            }
        }
        if (trailer == 6 && (r.readU8() != 1 || hasMore || events.isNotEmpty() || gcFloor != 0L)) {
            throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "Invalid snapshot requirement")
        }
        return SyncPullResp(epoch, curRev, gcFloor, secVer, events, hasMore, lastOrdinal, trailer == 6)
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

    // --- Internal Envelope Writers ---

    internal fun writeRecordEnvelope(w: ByteWriter, rec: RecordEnvelope) {
        w.writeString(rec.partitionId)
        w.writeString(rec.path)
        w.writeU64(rec.revision)
        w.writeU64(rec.generation)
        w.writeU8(if (rec.deleted) 1 else 0)
        writeValue(w, rec.payload, preserveObjectAbsent = false)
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
        writeValue(w, ev.beforeIndexedFields, preserveObjectAbsent = false)
        writeValue(w, ev.afterOrDelta, preserveObjectAbsent = false)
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
            writeCursor(w, cursor)
        } else {
            w.writeU8(0)
        }
        // Backwards-compatible trailing extension for filtered live query subscriptions
        if (querySpec != null && !querySpec.isEmpty) {
            w.writeU8(1)
            w.writeU32(querySpec.filters.size)
            for (f in querySpec.filters) {
                w.writeString(f.field)
                w.writeU8(f.op.code)
                writeValue(w, f.value, preserveObjectAbsent = false)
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
                    writeValue(w, f.value, preserveObjectAbsent = false)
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
        val cursor = if (hasCursor) readCursor(r) else null
        var querySpec: SubscribeQuerySpec? = null
        if (r.remaining >= 1) {
            val hasSpec = r.readU8() != 0
            if (hasSpec) {
                val fcount = r.validateCount(r.readU32Unsigned(), 6, 32)
                val filters = ArrayList<QueryFilter>(fcount)
                for (i in 0 until fcount) {
                    val field = r.readString()
                    val op = FilterOp.fromCode(r.readU8())
                    val value = readValue(r, 0)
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
                        val value = readValue(r, 0)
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
        val cursor = readCursor(r)
        val snapCount = r.validateCount(r.readU32Unsigned(), 26, 64)
        val snapshot = ArrayList<RecordEnvelope>(snapCount)
        for (i in 0 until snapCount) {
            snapshot.add(readRecordEnvelope(r))
        }
        val deltaCount = r.validateCount(r.readU32Unsigned(), 39, 64)
        val deltas = ArrayList<ChangeEvent>(deltaCount)
        for (i in 0 until deltaCount) {
            deltas.add(readChangeEvent(r))
        }
        return SubscribeAck(subscriptionId, cursor, snapshot, deltas)
    }

    fun encodeSubscribeAck(requestId: Long, ack: SubscribeAck): ByteArray {
        val w = ByteWriter(256)
        w.writeU64(ack.subscriptionId)
        writeCursor(w, ack.cursor)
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
            deltas.add(readChangeEvent(r))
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
        afterOrdinal: Long? = null,
        generations: Boolean = false
    ): ByteArray {
        if (afterRevision < -1L || (expectedEpoch != null && expectedEpoch < 0L) ||
            partitionId.length !in 1..256 || '\u0000' in partitionId
        ) throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "Invalid partition, revision or epoch")
        val id = partitionId.strictUtf8()
        if (id.size > 256) throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "Partition ID exceeds 256 bytes")
        val normalizedOrdinal = normalizeUnsignedOrdinal(afterOrdinal)
        val w = ByteWriter(72)
        w.writeBytes(id)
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
        return encodeFrame(MsgType.SYNC_PULL_REQ, requestId, w.toByteArray(), flags = if (generations) 1 else 0)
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
        val generations = resp.events.any { it.generation != null }
        if (resp.hasMore || normalizedLastOrdinal != null || resp.snapshotRequired || generations) {
            w.writeU8(if (resp.hasMore) 1 else 0)
            w.writeU32(normalizedLastOrdinal?.toInt() ?: -1)
            if (resp.snapshotRequired) w.writeU8(1)
            else if (generations) {
                w.writeU8(2)
                for (ev in resp.events) w.writeU64(ev.generation ?: 0L)
            }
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
        if (def.kind == IndexKind.VECTOR) {
            w.writeU32(def.vectorDimensions)
            w.writeU8(def.vectorMetric.code)
            w.writeU16(def.vectorM)
            w.writeU16(def.vectorEfConstruction)
        }
        if (def.kind == IndexKind.GEO || def.collectionGroup) {
            var v3Flags = 0
            if (def.kind == IndexKind.GEO) v3Flags = v3Flags or 0x02
            if (def.collectionGroup) v3Flags = v3Flags or 0x04
            w.writeU8(v3Flags)
            if ((v3Flags and 0x02) != 0) {
                if (def.geoMinLevel !in 1..30 || def.geoMaxLevel !in 1..30 || def.geoMinLevel > def.geoMaxLevel) {
                    throw ZdbException(
                        ZdbStatus.INVALID_ARGUMENT,
                        "Invalid geo index levels: geoMinLevel=${def.geoMinLevel}, geoMaxLevel=${def.geoMaxLevel} (must be in 1..30 with min <= max)"
                    )
                }
                w.writeU8(def.geoCurve)
                w.writeU8(def.geoMinLevel)
                w.writeU8(def.geoMaxLevel)
            }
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
        var vectorDimensions = 0
        var vectorMetric = VectorMetric.COSINE
        var vectorM = WireConstants.DEFAULT_VECTOR_M
        var vectorEfConstruction = WireConstants.DEFAULT_VECTOR_EF_CONSTRUCTION
        var geoCurve = 0
        var geoMinLevel = WireConstants.DEFAULT_GEO_MIN_LEVEL
        var geoMaxLevel = WireConstants.DEFAULT_GEO_MAX_LEVEL
        var collectionGroup = false

        if (kind == IndexKind.VECTOR && r.remaining > 0) {
            vectorDimensions = r.readU32()
            vectorMetric = VectorMetric.fromCode(r.readU8())
            if (r.remaining >= 4) {
                vectorM = r.readU16()
                vectorEfConstruction = r.readU16()
            }
        }
        if (r.remaining >= 1) {
            val v3Flags = r.readU8()
            collectionGroup = (v3Flags and 0x04) != 0
            if ((v3Flags and 0x02) != 0) {
                geoCurve = r.readU8()
                geoMinLevel = r.readU8()
                geoMaxLevel = r.readU8()
            }
        }
        return action to IndexDef(
            id = id,
            name = name,
            collectionPattern = collectionPattern,
            kind = kind,
            state = state,
            maxArrayIndexElements = maxArr,
            fields = fields,
            vectorDimensions = vectorDimensions,
            vectorMetric = vectorMetric,
            vectorM = vectorM,
            vectorEfConstruction = vectorEfConstruction,
            geoCurve = geoCurve,
            geoMinLevel = geoMinLevel,
            geoMaxLevel = geoMaxLevel,
            collectionGroup = collectionGroup
        )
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
        if (r.remaining > 0) {
            val extVersion = r.readU8()
            if (extVersion == 0x01) {
                for (i in 0 until count) {
                    val metaFlags = r.readU8()
                    val base = out[i]
                    var dims = base.vectorDimensions
                    var metric = base.vectorMetric
                    var vecM = base.vectorM
                    var vecEf = base.vectorEfConstruction
                    var geoCurve = base.geoCurve
                    var geoMin = base.geoMinLevel
                    var geoMax = base.geoMaxLevel
                    if ((metaFlags and 0x01) != 0) {
                        dims = r.readU32()
                        metric = VectorMetric.fromCode(r.readU8())
                        vecM = r.readU16()
                        vecEf = r.readU16()
                    }
                    if ((metaFlags and 0x02) != 0) {
                        geoCurve = r.readU8()
                        geoMin = r.readU8()
                        geoMax = r.readU8()
                    }
                    val isCg = (metaFlags and 0x04) != 0
                    out[i] = base.copy(
                        vectorDimensions = dims,
                        vectorMetric = metric,
                        vectorM = vecM,
                        vectorEfConstruction = vecEf,
                        geoCurve = geoCurve,
                        geoMinLevel = geoMin,
                        geoMaxLevel = geoMax,
                        collectionGroup = isCg
                    )
                }
            }
        }
        return out
    }

    fun encodeAdminIndexResp(requestId: Long, defs: List<IndexDef>, ok: Boolean = true): ByteArray {
        val w = ByteWriter(128)
        w.writeU8(if (ok) 1 else 0)
        w.writeU32(defs.size)
        var hasV3Meta = false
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
            if (d.kind == IndexKind.VECTOR || d.kind == IndexKind.GEO || d.collectionGroup) {
                hasV3Meta = true
            }
        }
        if (hasV3Meta) {
            w.writeU8(0x01)
            for (d in defs) {
                var metaFlags = 0
                if (d.kind == IndexKind.VECTOR) metaFlags = metaFlags or 0x01
                if (d.kind == IndexKind.GEO) metaFlags = metaFlags or 0x02
                if (d.collectionGroup) metaFlags = metaFlags or 0x04
                w.writeU8(metaFlags)
                if ((metaFlags and 0x01) != 0) {
                    w.writeU32(d.vectorDimensions)
                    w.writeU8(d.vectorMetric.code)
                    w.writeU16(d.vectorM)
                    w.writeU16(d.vectorEfConstruction)
                }
                if ((metaFlags and 0x02) != 0) {
                    w.writeU8(d.geoCurve)
                    w.writeU8(d.geoMinLevel)
                    w.writeU8(d.geoMaxLevel)
                }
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
            writePageCursor(w, resp.nextPageCursor)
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
        var respExtFlags = 0
        if (resp.distances.isNotEmpty()) respExtFlags = respExtFlags or 0x01
        if (resp.scores.isNotEmpty()) respExtFlags = respExtFlags or 0x02
        if (resp.aggregateResult != null) respExtFlags = respExtFlags or 0x04
        if (resp.geoDistances.isNotEmpty()) respExtFlags = respExtFlags or 0x08
        if (respExtFlags != 0) {
            w.writeU8(respExtFlags)
            if ((respExtFlags and 0x01) != 0) {
                w.writeU32(resp.distances.size)
                for (d in resp.distances) {
                    w.writeF32(d)
                }
            }
            if ((respExtFlags and 0x02) != 0) {
                val emitBm25 = resp.bm25Scores.isNotEmpty() && resp.bm25Scores.size == resp.scores.size
                w.writeU8(if (emitBm25) 0x01 else 0x00)
                w.writeU32(resp.scores.size)
                for (i in resp.scores.indices) {
                    w.writeF32(resp.scores[i])
                    if (emitBm25) {
                        w.writeF32(resp.bm25Scores[i])
                    }
                }
            }
            if ((respExtFlags and 0x04) != 0 && resp.aggregateResult != null) {
                val ar = resp.aggregateResult
                w.writeU32(ar.groups.size)
                w.writeU32(ar.aliases.size)
                for (al in ar.aliases) {
                    w.writeString(al)
                }
                w.writeU32(ar.groupBy.size)
                for (gb in ar.groupBy) {
                    w.writeString(gb)
                }
                for (grp in ar.groups) {
                    for (gb in ar.groupBy) {
                        writeValue(w, grp.key[gb] ?: ZdbValue.Absent, preserveObjectAbsent = false)
                    }
                    for (al in ar.aliases) {
                        writeValue(w, grp.values[al] ?: ZdbValue.Null, preserveObjectAbsent = false)
                    }
                }
            }
            if ((respExtFlags and 0x08) != 0) {
                w.writeU32(resp.geoDistances.size)
                for (gd in resp.geoDistances) {
                    w.writeF32(gd)
                }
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
        writeValue(w, receipt.result, preserveObjectAbsent = false)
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
            val value = readValue(r, 0)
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
        val pageCursor = if (hasPageCursor) readPageCursor(r) else null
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
                    val value = readValue(r, 0)
                    group.add(QueryFilter(field, op, value))
                }
                orGroups.add(group)
            }
        }
        val fulltext = if (hasFulltext) FulltextQuery(r.readString(), r.readString()) else null
        var vector: VectorQuery? = null
        var hybrid: HybridRrfSpec? = null
        var aggregate: AggregateSpec? = null
        var geo: GeoQuery? = null
        var collectionGroup: CollectionGroupSpec? = null
        if (r.remaining >= 1) {
            val extFlags = r.readU8()
            if ((extFlags and 0x01) != 0) {
                val vfield = r.readString()
                val vfieldBytes = vfield.toByteArray(StandardCharsets.UTF_8).size
                if (vfieldBytes == 0 || vfieldBytes > WireConstants.MAX_VECTOR_FIELD_BYTES) {
                    throw ZdbException(
                        ZdbStatus.INVALID_ARGUMENT,
                        "VectorQuery field must be 1..${WireConstants.MAX_VECTOR_FIELD_BYTES} UTF-8 bytes (got $vfieldBytes)"
                    )
                }
                val vmetric = VectorMetric.fromCode(r.readU8())
                val vefSearch = r.readU16()
                val hasMaxDist = r.readU8() != 0
                val maxDist = if (hasMaxDist) {
                    val md = r.readF32()
                    if (!md.isFinite()) {
                        throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "VectorQuery maxDistance must be finite (got $md)")
                    }
                    md
                } else {
                    null
                }
                val rawDims = r.readU32Unsigned()
                if (rawDims == 0L || rawDims > WireConstants.MAX_VECTOR_DIMENSIONS.toLong()) {
                    throw ZdbException(
                        ZdbStatus.INVALID_ARGUMENT,
                        "VectorQuery values must have 1..${WireConstants.MAX_VECTOR_DIMENSIONS} dimensions (got $rawDims)"
                    )
                }
                val dims = r.validateCount(rawDims, 4, 4)
                r.chargeNodes(1)
                r.chargeBytes(dims.toLong() * 4L)
                val vals = FloatArray(dims)
                for (i in 0 until dims) {
                    val fv = r.readF32()
                    if (!fv.isFinite()) {
                        throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "VectorQuery values[$i] must be finite (got $fv)")
                    }
                    vals[i] = fv
                }
                vector = VectorQuery(
                    field = vfield,
                    values = vals,
                    metric = vmetric,
                    efSearch = vefSearch,
                    maxDistance = maxDist
                )
            }
            if ((extFlags and 0x02) != 0) {
                val cfgFlags = r.readU8()
                if ((cfgFlags and 0xFC) != 0) {
                    throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "Invalid HybridRrfSpec config_flags: $cfgFlags")
                }
                val bm25Only = (cfgFlags and 0x01) != 0
                val rrfK = r.readU32()
                val bm25W = r.readF32()
                val vecW = r.readF32()
                val k1 = r.readF32()
                val b = r.readF32()
                val bm25K = r.readU32()
                val vecK = r.readU32()
                val mult = r.readU16()
                val ftMm = FulltextMatchMode.fromCode(r.readU8())
                val spec = HybridRrfSpec(
                    bm25Only = bm25Only,
                    rrfK = rrfK,
                    bm25Weight = bm25W,
                    vectorWeight = vecW,
                    bm25K1 = k1,
                    bm25B = b,
                    bm25K = bm25K,
                    vectorK = vecK,
                    candidateMultiplier = mult,
                    ftMatchMode = ftMm
                )
                spec.validate()
                hybrid = spec
            }
            if ((extFlags and 0x04) != 0) {
                val rawGb = r.readU32Unsigned()
                if (rawGb > WireConstants.MAX_AGG_GROUP_BY_FIELDS.toLong()) {
                    throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "AggregateSpec groupBy count exceeds max")
                }
                val gbCount = r.validateCount(rawGb, 4, 16)
                val gb = ArrayList<String>(gbCount)
                for (i in 0 until gbCount) {
                    gb.add(r.readString())
                }
                val rawAgg = r.readU32Unsigned()
                if (rawAgg == 0L || rawAgg > WireConstants.MAX_AGG_EXPRESSIONS.toLong()) {
                    throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "AggregateSpec agg_count out of bounds: $rawAgg")
                }
                val aggCount = r.validateCount(rawAgg, 6, 24)
                val aggs = ArrayList<AggExpr>(aggCount)
                for (i in 0 until aggCount) {
                    val alias = r.readString()
                    val op = AggOp.fromCode(r.readU8())
                    val hasField = r.readU8() != 0
                    val field = if (hasField) r.readString() else null
                    aggs.add(AggExpr(alias, op, field))
                }
                val hasGl = r.readU8() != 0
                val groupLimit = if (hasGl) r.readU32() else null
                val rawGob = r.readU32Unsigned()
                if (rawGob > WireConstants.MAX_QUERY_ORDER_BY.toLong()) {
                    throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "AggregateSpec groupOrderBy count exceeds max")
                }
                val gobCount = r.validateCount(rawGob, 5, 24)
                val gob = ArrayList<QueryOrderBy>(gobCount)
                for (i in 0 until gobCount) {
                    val fname = r.readString()
                    val dir = SortDirection.fromCode(r.readU8())
                    gob.add(QueryOrderBy(fname, dir))
                }
                val spec = AggregateSpec(gb, aggs, groupLimit, gob)
                spec.validate()
                aggregate = spec
            }
            if ((extFlags and 0x08) != 0) {
                val gfield = r.readString()
                val gkind = GeoQueryKind.fromCode(r.readU8())
                val gq = when (gkind) {
                    GeoQueryKind.NEAR -> {
                        val lat = r.readF64()
                        val lng = r.readF64()
                        val rad = r.readF64()
                        GeoQuery.near(gfield, lat, lng, rad)
                    }
                    GeoQueryKind.WITHIN_BOX -> {
                        val minLat = r.readF64()
                        val minLng = r.readF64()
                        val maxLat = r.readF64()
                        val maxLng = r.readF64()
                        GeoQuery.withinBox(gfield, minLat, minLng, maxLat, maxLng)
                    }
                }
                gq.validate()
                geo = gq
            }
            if ((extFlags and 0x10) != 0) {
                val cid = r.readString()
                val hasScope = r.readU8() != 0
                val scopePrefix = if (hasScope) r.readString() else null
                val hasCgDepth = r.readU8() != 0
                var minDepth: Int? = null
                var maxDepth: Int? = null
                if (hasCgDepth) {
                    val rawMin = r.readU16()
                    val rawMax = r.readU16()
                    if (rawMin > 0) minDepth = rawMin
                    if (rawMax > 0) maxDepth = rawMax
                }
                val spec = CollectionGroupSpec(cid, scopePrefix, minDepth, maxDepth)
                spec.validate()
                collectionGroup = spec
            }
        }
        return QueryRequest(
            path = path,
            shallow = shallow,
            depth = depth,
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
        val value = readValue(r, 0)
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
