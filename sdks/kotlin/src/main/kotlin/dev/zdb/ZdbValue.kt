package dev.zdb

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets

enum class ZdbStatus(val code: Int) {
    OK(0),
    GENERATION_MISMATCH(1),
    RECORD_DELETED(2),
    CAS_CONFLICT(3),
    TX_CONFLICT(4),
    CROSS_PARTITION_TX_NOT_SUPPORTED(5),
    TYPE_MISMATCH(6),
    NUMERIC_OVERFLOW(7),
    RECEIPT_EXPIRED(8),
    BATCH_LIMIT_EXCEEDED(9),
    INDEX_REQUIRED(10),
    QUERY_TOO_EXPENSIVE(11),
    TOO_MANY_PARTITIONS(12),
    PERMISSION_DENIED(13),
    CURSOR_EXPIRED(14),
    FORCE_RESYNC(15),
    RECORD_TOO_LARGE(16),
    SCHEMA_VALIDATION_FAILED(17),
    ARRAY_INDEX_LIMIT_EXCEEDED(18),
    INVALID_PATH(19),
    INVALID_ARGUMENT(20),
    NOT_FOUND(21),
    NOT_LEADER(22),
    PARTITION_MOVED(23),
    PARTITION_SPLIT(24),
    OUTCOME_UNKNOWN(25),
    WRITE_BUSY(26),
    INTERNAL_ERROR(255);

    companion object {
        fun fromCode(code: Int): ZdbStatus = entries.find { it.code == code } ?: INTERNAL_ERROR
    }
}

data class SuggestedIndexField(val name: String, val direction: String)

data class SuggestedIndex(
    val name: String,
    val collectionPattern: String,
    val fields: List<SuggestedIndexField>
)

class ZdbException(
    val status: ZdbStatus,
    override val message: String,
    val detail: String = ""
) : RuntimeException(if (detail.isEmpty()) "ZdbException($status): $message" else "ZdbException($status): $message [$detail]") {

    constructor(statusCode: Int, message: String) : this(ZdbStatus.fromCode(statusCode), message, "")

    val suggestedIndex: SuggestedIndex? by lazy {
        if (status == ZdbStatus.INDEX_REQUIRED && detail.startsWith("{")) {
            parseSuggestedIndexJson(detail)
        } else {
            null
        }
    }

    companion object {
        private fun parseSuggestedIndexJson(json: String): SuggestedIndex? {
            val name = extractJsonString(json, "name") ?: return null
            val pat = extractJsonString(json, "collection_pattern") ?: ""
            val fields = mutableListOf<SuggestedIndexField>()
            val idxStart = json.indexOf("\"fields\"")
            if (idxStart >= 0) {
                val arrStart = json.indexOf('[', idxStart)
                val arrEnd = json.indexOf(']', arrStart)
                if (arrStart >= 0 && arrEnd > arrStart) {
                    val body = json.substring(arrStart + 1, arrEnd)
                    val objRegex = Regex("""\{[^}]*\}""")
                    for (m in objRegex.findAll(body)) {
                        val fName = extractJsonString(m.value, "name") ?: continue
                        val fDir = extractJsonString(m.value, "direction") ?: "asc"
                        fields.add(SuggestedIndexField(fName, fDir))
                    }
                }
            }
            return SuggestedIndex(name, pat, fields)
        }

        private fun extractJsonString(json: String, key: String): String? {
            val regex = Regex(""""${Regex.escape(key)}"\s*:\s*"((?:[^"\\]|\\.)*)"""")
            return regex.find(json)?.groupValues?.get(1)
        }
    }
}

object ZdbPath {
    const val MAX_DEPTH = 32
    const val MAX_SEGMENT_BYTES = 512

    fun isValid(raw: String): Boolean {
        val bytes = raw.toByteArray(StandardCharsets.UTF_8)
        if (bytes.isEmpty() || bytes[0] != '/'.code.toByte()) return false
        if (bytes.size == 1) return true
        if (bytes[bytes.size - 1] == '/'.code.toByte()) return false

        var segCount = 0
        var start = 1
        for (i in 1..bytes.size) {
            if (i == bytes.size || bytes[i] == '/'.code.toByte()) {
                val len = i - start
                if (len == 0 || len > MAX_SEGMENT_BYTES) return false
                if (len == 1 && bytes[start] == '.'.code.toByte()) return false
                if (len == 2 && bytes[start] == '.'.code.toByte() && bytes[start + 1] == '.'.code.toByte()) return false
                segCount++
                if (segCount > MAX_DEPTH) return false
                start = i + 1
            } else if (bytes[i] == 0.toByte()) {
                return false
            }
        }
        return true
    }

    fun validate(raw: String) {
        if (!isValid(raw)) {
            throw ZdbException(ZdbStatus.INVALID_PATH, "Invalid ZDB path: $raw")
        }
    }
}

enum class ZdbValueTag(val code: Int) {
    ABSENT(0),
    NULL(1),
    BOOLEAN(2),
    INT64(3),
    FLOAT64(4),
    TIMESTAMP(5),
    STRING(6),
    BYTES(7),
    REFERENCE(8),
    ARRAY(9),
    OBJECT(10);

    companion object {
        fun fromCode(code: Int): ZdbValueTag =
            entries.find { it.code == code }
                ?: throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "Invalid ZdbValue tag: $code")
    }
}

sealed class ZdbValue : Comparable<ZdbValue> {
    abstract val tag: ZdbValueTag
    abstract val typeRank: Int

    data object Absent : ZdbValue() {
        override val tag = ZdbValueTag.ABSENT
        override val typeRank = 0
    }

    data object Null : ZdbValue() {
        override val tag = ZdbValueTag.NULL
        override val typeRank = 1
    }

    data class Bool(val value: Boolean) : ZdbValue() {
        override val tag = ZdbValueTag.BOOLEAN
        override val typeRank = 2
    }

    data class Int64(val value: Long) : ZdbValue() {
        override val tag = ZdbValueTag.INT64
        override val typeRank = 3
    }

    data class Float64(val value: Double) : ZdbValue() {
        override val tag = ZdbValueTag.FLOAT64
        override val typeRank = 3

        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is Float64) return false
            if (value.isNaN() && other.value.isNaN()) return true
            if (value == 0.0 && other.value == 0.0) return true
            return value == other.value
        }

        override fun hashCode(): Int {
            if (value.isNaN()) return 0x7ff80000
            if (value == 0.0) return 0
            return value.hashCode()
        }
    }

    data class Timestamp(val micros: Long) : ZdbValue() {
        override val tag = ZdbValueTag.TIMESTAMP
        override val typeRank = 4
    }

    data class Str(val value: String) : ZdbValue() {
        override val tag = ZdbValueTag.STRING
        override val typeRank = 5
    }

    data class Bytes(val value: ByteArray) : ZdbValue() {
        override val tag = ZdbValueTag.BYTES
        override val typeRank = 6

        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is Bytes) return false
            return value.contentEquals(other.value)
        }

        override fun hashCode(): Int = value.contentHashCode()
    }

    data class Reference(val path: String) : ZdbValue() {
        init {
            ZdbPath.validate(path)
        }

        override val tag = ZdbValueTag.REFERENCE
        override val typeRank = 7
    }

    data class ArrayVal(val items: List<ZdbValue>) : ZdbValue() {
        override val tag = ZdbValueTag.ARRAY
        override val typeRank = 8
    }

    data class ObjectVal(val fields: Map<String, ZdbValue>) : ZdbValue() {
        override val tag = ZdbValueTag.OBJECT
        override val typeRank = 9

        fun canonicalEntries(): List<Pair<String, ZdbValue>> {
            return fields.entries
                .filter { it.value !is Absent }
                .map { it.key to it.value }
                .sortedWith { a, b ->
                    compareBytes(
                        a.first.toByteArray(StandardCharsets.UTF_8),
                        b.first.toByteArray(StandardCharsets.UTF_8)
                    )
                }
        }
    }

    override fun compareTo(other: ZdbValue): Int = compare(this, other)

    companion object {
        fun compare(a: ZdbValue, b: ZdbValue): Int {
            val ra = a.typeRank
            val rb = b.typeRank
            if (ra != rb) return if (ra < rb) -1 else 1

            return when (a) {
                is Absent, is Null -> 0
                is Bool -> {
                    val vb = (b as Bool).value
                    if (a.value == vb) 0 else if (!a.value && vb) -1 else 1
                }
                is Int64 -> when (b) {
                    is Int64 -> a.value.compareTo(b.value)
                    is Float64 -> compareIntFloat(a.value, b.value)
                    else -> 0
                }
                is Float64 -> when (b) {
                    is Int64 -> -compareIntFloat(b.value, a.value)
                    is Float64 -> compareFloatFloat(a.value, b.value)
                    else -> 0
                }
                is Timestamp -> a.micros.compareTo((b as Timestamp).micros)
                is Str -> compareBytes(
                    a.value.toByteArray(StandardCharsets.UTF_8),
                    (b as Str).value.toByteArray(StandardCharsets.UTF_8)
                )
                is Bytes -> compareBytes(a.value, (b as Bytes).value)
                is Reference -> compareBytes(
                    a.path.toByteArray(StandardCharsets.UTF_8),
                    (b as Reference).path.toByteArray(StandardCharsets.UTF_8)
                )
                is ArrayVal -> {
                    val bb = (b as ArrayVal).items
                    val n = minOf(a.items.size, bb.size)
                    for (i in 0 until n) {
                        val c = compare(a.items[i], bb[i])
                        if (c != 0) return c
                    }
                    a.items.size.compareTo(bb.size)
                }
                is ObjectVal -> {
                    val oa = a.canonicalEntries()
                    val ob = (b as ObjectVal).canonicalEntries()
                    val n = minOf(oa.size, ob.size)
                    for (i in 0 until n) {
                        val kc = compareBytes(
                            oa[i].first.toByteArray(StandardCharsets.UTF_8),
                            ob[i].first.toByteArray(StandardCharsets.UTF_8)
                        )
                        if (kc != 0) return kc
                        val vc = compare(oa[i].second, ob[i].second)
                        if (vc != 0) return vc
                    }
                    oa.size.compareTo(ob.size)
                }
            }
        }

        private fun compareBytes(a: ByteArray, b: ByteArray): Int {
            val n = minOf(a.size, b.size)
            for (i in 0 until n) {
                val ua = a[i].toInt() and 0xff
                val ub = b[i].toInt() and 0xff
                if (ua != ub) return if (ua < ub) -1 else 1
            }
            return a.size.compareTo(b.size)
        }

        private fun floatClassRank(f: Double): Int {
            if (f.isNaN()) return 3
            if (f.isInfinite()) return if (f < 0.0) 0 else 2
            return 1
        }

        private fun compareFloatFloat(a: Double, b: Double): Int {
            val ca = floatClassRank(a)
            val cb = floatClassRank(b)
            if (ca != cb) return if (ca < cb) -1 else 1
            if (ca != 1) return 0
            if (a == 0.0 && b == 0.0) return 0
            return if (a < b) -1 else if (a > b) 1 else 0
        }

        private fun compareIntFloat(i: Long, f: Double): Int {
            val cf = floatClassRank(f)
            if (cf == 0) return 1 // i > -Inf
            if (cf >= 2) return -1 // i < +Inf < NaN
            if (f < -9223372036854775808.0) return 1
            if (f >= 9223372036854775808.0) return -1
            val truncF = kotlin.math.truncate(f)
            val ti = truncF.toLong()
            val frac = f - truncF
            if (i < ti) return -1
            if (i > ti) return 1
            if (frac > 0.0) return -1
            if (frac < 0.0) return 1
            return 0
        }

        /** Deterministic FNV-1a 64-bit hash matching Zig, TS, Swift. */
        fun fnv1a64(bytes: ByteArray): Long {
            var h = -0x340d631b7bdddcdbL // 0xcbf29ce484222325UL
            val prime = 0x100000001b3L
            for (b in bytes) {
                h = (h xor (b.toLong() and 0xffL)) * prime
            }
            return h
        }

        fun fnv1a64(id: String): Long = fnv1a64(id.toByteArray(StandardCharsets.UTF_8))

        /** Deterministic bucket index modulo n, matching zdb_bucket_fnv1a. */
        fun bucketFnv1a(id: String, n: Int): Int {
            if (n <= 1) return 0
            val uHash = fnv1a64(id).toULong()
            return (uHash % n.toUInt().toULong()).toInt()
        }

        fun bucketFnv1a(bytes: ByteArray, n: Int): Int {
            if (n <= 1) return 0
            val uHash = fnv1a64(bytes).toULong()
            return (uHash % n.toUInt().toULong()).toInt()
        }
    }
}
