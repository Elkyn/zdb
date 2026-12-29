package dev.zdb

import kotlinx.serialization.KSerializer
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.doubleOrNull
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.serializer
import java.util.Base64

/**
 * Typed serialization mapper between `ZdbValue`, `kotlinx.serialization.json.JsonElement`,
 * and Kotlin `@Serializable` models via `KSerializer<T>`.
 */
object ZdbValueConverter {
    val defaultJson: Json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
    }

    fun toJsonElement(value: ZdbValue): JsonElement = when (value) {
        is ZdbValue.Absent, is ZdbValue.Null -> JsonNull
        is ZdbValue.Bool -> JsonPrimitive(value.value)
        is ZdbValue.Int64 -> JsonPrimitive(value.value)
        is ZdbValue.Float64 -> JsonPrimitive(value.value)
        is ZdbValue.Timestamp -> JsonPrimitive(value.micros)
        is ZdbValue.Str -> JsonPrimitive(value.value)
        is ZdbValue.Bytes -> JsonPrimitive(Base64.getEncoder().encodeToString(value.value))
        is ZdbValue.Reference -> JsonPrimitive(value.path)
        is ZdbValue.ArrayVal -> JsonArray(value.items.map { toJsonElement(it) })
        is ZdbValue.ObjectVal -> {
            val mapped = LinkedHashMap<String, JsonElement>(value.fields.size)
            for ((k, v) in value.canonicalEntries()) {
                mapped[k] = toJsonElement(v)
            }
            JsonObject(mapped)
        }
    }

    fun fromJsonElement(element: JsonElement): ZdbValue = when (element) {
        is JsonNull -> ZdbValue.Null
        is JsonPrimitive -> {
            if (element.isString) {
                ZdbValue.Str(element.content)
            } else {
                element.booleanOrNull?.let { ZdbValue.Bool(it) }
                    ?: element.longOrNull?.let { ZdbValue.Int64(it) }
                    ?: element.doubleOrNull?.let { ZdbValue.Float64(it) }
                    ?: ZdbValue.Str(element.content)
            }
        }
        is JsonArray -> ZdbValue.ArrayVal(element.map { fromJsonElement(it) })
        is JsonObject -> {
            val map = LinkedHashMap<String, ZdbValue>(element.size)
            for ((k, v) in element) {
                map[k] = fromJsonElement(v)
            }
            ZdbValue.ObjectVal(map)
        }
    }

    fun <T> encodeToZdbValue(
        value: T,
        serializer: KSerializer<T>,
        json: Json = defaultJson
    ): ZdbValue {
        val element = json.encodeToJsonElement(serializer, value)
        return fromJsonElement(element)
    }

    fun <T> decodeFromZdbValue(
        value: ZdbValue,
        serializer: KSerializer<T>,
        json: Json = defaultJson
    ): T {
        val element = toJsonElement(value)
        return json.decodeFromJsonElement(serializer, element)
    }

    inline fun <reified T> encodeToZdbValue(
        value: T,
        json: Json = defaultJson
    ): ZdbValue = encodeToZdbValue(value, json.serializersModule.serializer<T>(), json)

    inline fun <reified T> decodeFromZdbValue(
        value: ZdbValue,
        json: Json = defaultJson
    ): T = decodeFromZdbValue(value, json.serializersModule.serializer<T>(), json)
}

interface ZdbDocumentOperations {
    suspend fun getRawValue(path: String): ZdbValue
    suspend fun setRawValue(path: String, value: ZdbValue, options: MutationOptions = MutationOptions()): MutationReceipt
    suspend fun updateRawFields(path: String, patch: Map<String, ZdbValue>, options: MutationOptions = MutationOptions()): MutationReceipt
    suspend fun deleteRawValue(path: String, options: MutationOptions = MutationOptions()): MutationReceipt
    suspend fun listRawRecords(request: QueryRequest): List<RecordEnvelope>
}

class ZdbTypedCollection<T>(
    rawPath: String,
    private val serializer: KSerializer<T>,
    private val operations: ZdbDocumentOperations,
    private val json: Json = ZdbValueConverter.defaultJson
) {
    val path: String = if (rawPath.length > 1 && rawPath.endsWith("/")) rawPath.dropLast(1) else rawPath

    fun documentPath(id: String): String = if (path == "/") "/$id" else "$path/$id"

    suspend fun get(id: String): T? {
        val raw = operations.getRawValue(documentPath(id))
        if (raw is ZdbValue.Absent || raw is ZdbValue.Null) return null
        return ZdbValueConverter.decodeFromZdbValue(raw, serializer, json)
    }

    suspend fun set(
        id: String,
        value: T,
        options: MutationOptions = MutationOptions()
    ): MutationReceipt {
        val encoded = ZdbValueConverter.encodeToZdbValue(value, serializer, json)
        return operations.setRawValue(documentPath(id), encoded, options)
    }

    suspend fun update(
        id: String,
        patch: Map<String, ZdbValue>,
        options: MutationOptions = MutationOptions()
    ): MutationReceipt = operations.updateRawFields(documentPath(id), patch, options)

    suspend fun delete(
        id: String,
        options: MutationOptions = MutationOptions()
    ): MutationReceipt = operations.deleteRawValue(documentPath(id), options)

    suspend fun list(
        filters: List<QueryFilter> = emptyList(),
        orderBy: List<QueryOrderBy> = emptyList(),
        limit: Int? = null,
        vector: VectorQuery? = null
    ): List<T> {
        val req = QueryRequest(
            path = path,
            filters = filters,
            vector = vector,
            orderBy = orderBy,
            limit = limit,
            exactGet = false
        )
        return operations.listRawRecords(req).map { rec ->
            ZdbValueConverter.decodeFromZdbValue(rec.payload, serializer, json)
        }
    }
}

private class EmbeddedDocumentOperationsAdapter(private val client: ZdbClient) : ZdbDocumentOperations {
    override suspend fun getRawValue(path: String): ZdbValue = client.at(path).get().data

    override suspend fun setRawValue(path: String, value: ZdbValue, options: MutationOptions): MutationReceipt =
        client.at(path).set(value, options)

    override suspend fun updateRawFields(
        path: String,
        patch: Map<String, ZdbValue>,
        options: MutationOptions
    ): MutationReceipt = client.at(path).patch(patch, options)

    override suspend fun deleteRawValue(path: String, options: MutationOptions): MutationReceipt =
        client.at(path).delete(options)

    override suspend fun listRawRecords(request: QueryRequest): List<RecordEnvelope> =
        client.executeList(request).data
}

fun <T> ZdbClient.collection(
    path: String,
    serializer: KSerializer<T>,
    json: Json = ZdbValueConverter.defaultJson
): ZdbTypedCollection<T> = ZdbTypedCollection(path, serializer, EmbeddedDocumentOperationsAdapter(this), json)

inline fun <reified T> ZdbClient.collection(
    path: String,
    json: Json = ZdbValueConverter.defaultJson
): ZdbTypedCollection<T> = collection(path, json.serializersModule.serializer<T>(), json)

fun <T> ZdbClient.getTyped(
    path: String,
    serializer: KSerializer<T>,
    json: Json = ZdbValueConverter.defaultJson
): T? {
    val raw = at(path).get().data
    if (raw is ZdbValue.Absent || raw is ZdbValue.Null) return null
    return ZdbValueConverter.decodeFromZdbValue(raw, serializer, json)
}

fun <T> ZdbClient.setTyped(
    path: String,
    value: T,
    serializer: KSerializer<T>,
    options: MutationOptions = MutationOptions(),
    json: Json = ZdbValueConverter.defaultJson
): MutationReceipt = at(path).set(ZdbValueConverter.encodeToZdbValue(value, serializer, json), options)
