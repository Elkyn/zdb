package dev.zdb

import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.net.URI
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.util.Base64

sealed class BoundarySegment {
    data class Literal(val value: String) : BoundarySegment()
    data class Param(val name: String) : BoundarySegment()
}

data class BoundaryRule(
    val pattern: String,
    val segments: List<BoundarySegment>,
    val partitionSource: String,
    val partitionIsLiteral: Boolean = false,
    val bucketVar: String? = null,
    val bucketCount: Int = 0,
    val literalCount: Int = 0
) {
    companion object {
        fun parse(
            pattern: String,
            partitionSource: String,
            partitionIsLiteral: Boolean = false,
            bucketVar: String? = null,
            bucketCount: Int = 0
        ): BoundaryRule {
            if (pattern.length < 2 || !pattern.startsWith("/") || pattern.endsWith("/")) {
                throw ZdbException(ZdbStatus.INVALID_PATH, "Invalid boundary pattern: $pattern")
            }
            val parsed = ArrayList<BoundarySegment>()
            var litCount = 0
            for (seg in pattern.substring(1).split("/")) {
                if (seg.isEmpty() || seg.toByteArray(StandardCharsets.UTF_8).size > ZdbPath.MAX_SEGMENT_BYTES) {
                    throw ZdbException(ZdbStatus.INVALID_PATH, "Invalid segment in boundary pattern: $pattern")
                }
                if (seg.startsWith("$")) {
                    val name = seg.substring(1)
                    if (name.isEmpty()) throw ZdbException(ZdbStatus.INVALID_PATH, "Empty parameter in pattern: $pattern")
                    parsed.add(BoundarySegment.Param(name))
                } else {
                    litCount++
                    parsed.add(BoundarySegment.Literal(seg))
                }
            }
            if (parsed.isEmpty() || parsed.size > ZdbPath.MAX_DEPTH) {
                throw ZdbException(ZdbStatus.INVALID_PATH, "Invalid segment count in boundary pattern: $pattern")
            }
            return BoundaryRule(pattern, parsed, partitionSource, partitionIsLiteral, bucketVar, bucketCount, litCount)
        }
    }
}

data class ResolvedBoundary(
    val partitionId: String,
    val boundaryPath: String,
    val subpath: String,
    val rulePattern: String
)

class BoundaryRegistry(autoBoundary: Boolean = false) {
    private val lock = Any()
    private val rules = ArrayList<BoundaryRule>()
    private var _autoBoundary: Boolean = autoBoundary

    var autoBoundary: Boolean
        get() = synchronized(lock) { _autoBoundary }
        set(value) = synchronized(lock) { _autoBoundary = value }

    // A named or bucketed ID does not identify a collection path.
    internal fun implicitCollection(id: String): String? = synchronized(lock) {
        if (_autoBoundary && rules.isEmpty() && id.isNotEmpty() && !id.contains('/')) "/$id" else null
    }

    fun addRule(
        pattern: String,
        partitionSource: String,
        partitionIsLiteral: Boolean = false,
        bucketVar: String? = null,
        bucketCount: Int = 0
    ) {
        val rule = BoundaryRule.parse(pattern, partitionSource, partitionIsLiteral, bucketVar, bucketCount)
        synchronized(lock) {
            rules.add(rule)
        }
    }

    private fun matchBestRule(pathSegs: List<String>, currentRules: List<BoundaryRule>): BoundaryRule? {
        var best: BoundaryRule? = null
        for (rule in currentRules) {
            if (pathSegs.size < rule.segments.size) continue
            var matched = true
            for ((idx, rseg) in rule.segments.withIndex()) {
                if (rseg is BoundarySegment.Literal && pathSegs[idx] != rseg.value) {
                    matched = false
                    break
                }
            }
            if (!matched) continue
            val existingBest = best
            if (existingBest == null ||
                rule.segments.size > existingBest.segments.size ||
                (rule.segments.size == existingBest.segments.size && rule.literalCount > existingBest.literalCount)
            ) {
                best = rule
            }
        }
        return best
    }

    private fun resolveMatchedRule(rule: BoundaryRule, pathSegs: List<String>): ResolvedBoundary? {
        var basePartition: String? = if (rule.partitionIsLiteral) rule.partitionSource else null
        var bucketVal: String? = null

        for ((idx, rseg) in rule.segments.withIndex()) {
            if (rseg is BoundarySegment.Param) {
                if (!rule.partitionIsLiteral && rseg.name == rule.partitionSource) {
                    basePartition = pathSegs[idx]
                }
                if (rule.bucketVar != null && rseg.name == rule.bucketVar) {
                    bucketVal = pathSegs[idx]
                }
            }
        }

        val partBase = basePartition ?: return null
        val partitionId = if (rule.bucketVar != null && rule.bucketCount > 1) {
            val bval = bucketVal ?: return null
            "$partBase#b${ZdbValue.bucketFnv1a(bval, rule.bucketCount)}"
        } else {
            partBase
        }

        val boundaryPath = "/" + pathSegs.subList(0, rule.segments.size).joinToString("/")
        val subpath = if (pathSegs.size > rule.segments.size) {
            pathSegs.subList(rule.segments.size, pathSegs.size).joinToString("/")
        } else {
            ""
        }
        return ResolvedBoundary(partitionId, boundaryPath, subpath, rule.pattern)
    }

    fun resolve(path: String): ResolvedBoundary? {
        if (!ZdbPath.isValid(path) || path == "/") return null
        val pathSegs = path.substring(1).split("/")
        val (currentRules, isAuto) = synchronized(lock) { rules.toList() to _autoBoundary }

        val rule = matchBestRule(pathSegs, currentRules)
        if (rule != null) {
            return resolveMatchedRule(rule, pathSegs)
        }

        if (isAuto && pathSegs.size >= 2) {
            val docDepth = if (pathSegs.size % 2 == 0) pathSegs.size else pathSegs.size - 1
            val partitionId = pathSegs[0]
            val boundaryPath = "/" + pathSegs.subList(0, docDepth).joinToString("/")
            val subpath = if (pathSegs.size > docDepth) pathSegs[docDepth] else ""
            return ResolvedBoundary(partitionId, boundaryPath, subpath, "/auto")
        }
        return null
    }

    /**
     * Resolves the `partitionId` for a collection/subscription target path, matching Zig
     * `BoundaryRegistry.resolveCollectionPartition`.
     */
    fun resolveCollectionPartition(path: String): String? {
        if (!ZdbPath.isValid(path) || path == "/") return null
        val segs = path.substring(1).split("/")
        if (segs.isEmpty()) return null

        val (currentRules, isAuto) = synchronized(lock) { rules.toList() to _autoBoundary }

        // 1. Explicit rule whose parent collection prefix matches `path`
        var bestPrefixRule: BoundaryRule? = null
        for (rule in currentRules) {
            if (rule.segments.size != segs.size + 1) continue
            var matched = true
            for (i in segs.indices) {
                val rseg = rule.segments[i]
                if (rseg is BoundarySegment.Literal && rseg.value != segs[i]) {
                    matched = false
                    break
                }
            }
            if (!matched) continue
            val existing = bestPrefixRule
            if (existing == null || rule.literalCount > existing.literalCount) {
                bestPrefixRule = rule
            }
        }
        if (bestPrefixRule != null) {
            if (bestPrefixRule.partitionIsLiteral) return bestPrefixRule.partitionSource
            for (i in segs.indices) {
                val rseg = bestPrefixRule.segments[i]
                if (rseg is BoundarySegment.Param && rseg.name == bestPrefixRule.partitionSource) {
                    return segs[i]
                }
            }
        }

        // 2. Explicit rule matching `path` directly (without auto-boundary fallback)
        val directRule = matchBestRule(segs, currentRules)
        if (directRule != null) {
            resolveMatchedRule(directRule, segs)?.let { return it.partitionId }
        }

        // 3. Zero-config auto-boundary fallback: root segment
        return if (isAuto) segs[0] else null
    }

    /**
     * Checks whether `path` is an exact record boundary (matching Zig `BoundaryRegistry.isRecordBoundary`).
     */
    fun isRecordBoundary(path: String): Boolean {
        if (!ZdbPath.isValid(path) || path == "/") return false
        val segs = path.substring(1).split("/")
        if (segs.size < 2) return false
        val currentRules = synchronized(lock) { rules.toList() }
        for (rule in currentRules) {
            if (rule.segments.size != segs.size) continue
            var matched = true
            for ((idx, rseg) in rule.segments.withIndex()) {
                if (rseg is BoundarySegment.Literal && segs[idx] != rseg.value) {
                    matched = false
                    break
                }
            }
            if (matched) return true
        }
        return (segs.size % 2) == 0
    }

    companion object {
        /**
         * Creates a zero-config registry using uniform Firestore-style auto-boundaries
         * (even depth = document record, odd depth >= 3 = field subpath, partitioned by root segment).
         */
        fun autoRegistry(): BoundaryRegistry = BoundaryRegistry(autoBoundary = true)
    }
}

data class PendingMutation(
    val clientId: String,
    val mutationId: String,
    val baseRevision: Long = 0L,
    val recordGeneration: Long? = null,
    val op: MutationOp,
    val path: String,
    val payload: ZdbValue = ZdbValue.Absent,
    val casExpectedRevision: Long = 0L,
    val casExpectedGeneration: Long = 0L,
    val createdAtMs: Long = System.currentTimeMillis()
) {
    fun toEnvelope(): MutationEnvelope = MutationEnvelope(
        clientId = clientId,
        mutationId = mutationId,
        baseRevision = baseRevision,
        recordGeneration = recordGeneration,
        op = op,
        path = path,
        payload = payload,
        casExpectedRevision = casExpectedRevision,
        casExpectedGeneration = casExpectedGeneration
    )
}

data class RejectedMutation(val mutation: PendingMutation, val error: ZdbException)

data class PendingConflict(
    val mutation: PendingMutation,
    val status: ZdbStatus,
    val message: String,
    val failedAtMs: Long = System.currentTimeMillis()
)

data class PartitionJournalCheckpoint(
    val revision: Long,
    val ordinal: Long? = null
) {
    val normalizedOrdinal: Long?
        get() = normalizeUnsignedOrdinal(ordinal)
}

data class OfflineIdentityBinding(
    val endpoint: String = "",
    val database: String = "",
    val issuer: String = "",
    val audience: String = "",
    val tenantId: String = "",
    val subject: String = ""
) {
    fun normalized(): OfflineIdentityBinding = OfflineIdentityBinding(
        endpoint = normalizeEndpoint(endpoint),
        database = database.trim(),
        issuer = issuer.trim(),
        audience = audience.trim(),
        tenantId = tenantId.trim(),
        subject = subject.trim()
    )

    val isBound: Boolean
        get() = endpoint.isNotEmpty() ||
            database.isNotEmpty() ||
            issuer.isNotEmpty() ||
            audience.isNotEmpty() ||
            tenantId.isNotEmpty() ||
            subject.isNotEmpty()

    fun conflictsWith(candidate: OfflineIdentityBinding): Boolean {
        val p = normalized()
        val c = candidate.normalized()
        if (c.endpoint.isNotEmpty() && c.endpoint != p.endpoint) return true
        if (c.database.isNotEmpty() && c.database != p.database) return true
        if (c.issuer.isNotEmpty() && c.issuer != p.issuer) return true
        if (c.audience.isNotEmpty() && c.audience != p.audience) return true
        if (c.tenantId.isNotEmpty() && c.tenantId != p.tenantId) return true
        if (c.subject.isNotEmpty() && c.subject != p.subject) return true
        return false
    }

    companion object {
        fun normalizeEndpoint(raw: String): String {
            val trimmed = raw.trim()
            if (trimmed.isEmpty()) return ""
            return try {
                val uri = URI(trimmed)
                val scheme = uri.scheme?.lowercase()
                val host = uri.host?.lowercase()
                if (scheme != null && host != null) {
                    val portPart = if (uri.port != -1) ":${uri.port}" else ""
                    val pathPart = (uri.rawPath ?: "").trimEnd('/')
                    "$scheme://$host$portPart$pathPart"
                } else {
                    trimmed.trimEnd('/')
                }
            } catch (_: Throwable) {
                trimmed.trimEnd('/')
            }
        }

        private fun extractJsonStringClaim(json: String, key: String): String {
            val regex = Regex(""""${Regex.escape(key)}"\s*:\s*"((?:[^"\\]|\\.)*)"""")
            val match = regex.find(json) ?: return ""
            return unescapeJsonString(match.groupValues[1]).trim()
        }

        private fun extractJsonAudienceClaim(json: String): String {
            val single = extractJsonStringClaim(json, "aud")
            if (single.isNotEmpty()) return single
            val arrRegex = Regex(""""aud"\s*:\s*\[([^\]]*)\]""")
            val match = arrRegex.find(json) ?: return ""
            val itemRegex = Regex(""""((?:[^"\\]|\\.)*)"""")
            return itemRegex.findAll(match.groupValues[1])
                .map { unescapeJsonString(it.groupValues[1]).trim() }
                .filter { it.isNotEmpty() }
                .sorted()
                .joinToString(",")
        }

        private fun unescapeJsonString(raw: String): String {
            if (!raw.contains('\\')) return raw
            val sb = StringBuilder(raw.length)
            var i = 0
            while (i < raw.length) {
                val c = raw[i]
                if (c == '\\' && i + 1 < raw.length) {
                    when (val n = raw[i + 1]) {
                        '"', '\\', '/' -> { sb.append(n); i += 2 }
                        'b' -> { sb.append('\b'); i += 2 }
                        'f' -> { sb.append('\u000C'); i += 2 }
                        'n' -> { sb.append('\n'); i += 2 }
                        'r' -> { sb.append('\r'); i += 2 }
                        't' -> { sb.append('\t'); i += 2 }
                        'u' -> {
                            if (i + 5 < raw.length) {
                                val code = raw.substring(i + 2, i + 6).toIntOrNull(16)
                                if (code != null) {
                                    sb.append(code.toChar())
                                    i += 6
                                } else {
                                    sb.append(c); i++
                                }
                            } else {
                                sb.append(c); i++
                            }
                        }
                        else -> { sb.append(n); i += 2 }
                    }
                } else {
                    sb.append(c)
                    i++
                }
            }
            return sb.toString()
        }

        fun decodeJwtClaims(token: String?): OfflineIdentityBinding {
            val trimmed = token?.trim() ?: return OfflineIdentityBinding()
            val parts = trimmed.split('.')
            if (parts.size != 3) return OfflineIdentityBinding()
            val json = try {
                val bytes = Base64.getUrlDecoder().decode(parts[1])
                String(bytes, StandardCharsets.UTF_8)
            } catch (_: Throwable) {
                return OfflineIdentityBinding()
            }
            val iss = extractJsonStringClaim(json, "iss")
            val aud = extractJsonAudienceClaim(json)
            val tenant = listOf("tenant_id", "tenant", "org_id", "tid")
                .firstNotNullOfOrNull { k -> extractJsonStringClaim(json, k).takeIf { it.isNotEmpty() } }
                ?: ""
            val sub = extractJsonStringClaim(json, "sub")
            return OfflineIdentityBinding(
                issuer = iss,
                audience = aud,
                tenantId = tenant,
                subject = sub
            )
        }

        fun derive(
            endpoint: String = "",
            database: String = "",
            base: OfflineIdentityBinding? = null,
            token: String? = null,
            authResp: AuthResp? = null
        ): OfflineIdentityBinding {
            val claims = decodeJwtClaims(token)
            val ep = endpoint.ifEmpty { base?.endpoint ?: "" }
            val db = database.ifEmpty { base?.database ?: "" }
            val iss = base?.issuer?.takeIf { it.isNotEmpty() } ?: claims.issuer
            val aud = base?.audience?.takeIf { it.isNotEmpty() } ?: claims.audience
            val tid = base?.tenantId?.takeIf { it.isNotEmpty() } ?: claims.tenantId
            val authSub = if (authResp != null && authResp.authenticated) authResp.subject.trim() else ""
            val sub = authSub.ifEmpty { base?.subject?.takeIf { it.isNotEmpty() } ?: claims.subject }
            return OfflineIdentityBinding(
                endpoint = ep,
                database = db,
                issuer = iss,
                audience = aud,
                tenantId = tid,
                subject = sub
            ).normalized()
        }
    }
}

data class QuarantinedOutboxBatch(
    val previousIdentity: OfflineIdentityBinding?,
    val newIdentity: OfflineIdentityBinding?,
    val quarantinedAtMs: Long = System.currentTimeMillis(),
    val entries: List<PendingMutation>
)

data class OfflineSyncMetadata(
    var databaseEpoch: Long = 0L,
    var securityVersion: Long = 0L,
    val partitionRevisions: MutableMap<String, Long> = LinkedHashMap(),
    var identity: OfflineIdentityBinding? = null,
    val partitionCheckpoints: MutableMap<String, PartitionJournalCheckpoint> = LinkedHashMap()
)

data class OfflineSessionToken(
    val authGeneration: Long,
    val identity: OfflineIdentityBinding? = null
)

class OfflineStore(
    private val storageDir: File? = null,
    val boundaries: BoundaryRegistry = BoundaryRegistry.autoRegistry(),
    expectedIdentity: OfflineIdentityBinding? = null
) {
    private data class CoverageRecord(
        val snapshotRevision: Long,
        val partitionId: String
    )

    private val lock = Any()
    private val stateFile: File?
    private val records = LinkedHashMap<String, RecordEnvelope>()
    // An empty set still names a partition whose journal must be read.
    private val recovery = linkedMapOf<String, MutableSet<String>>()
    private val completedCoverageKeys = LinkedHashMap<String, CoverageRecord>()
    private val outbox = ArrayList<PendingMutation>()
    private val quarantinedBatches = ArrayList<QuarantinedOutboxBatch>()
    private val conflicts = ArrayList<PendingConflict>()
    private val meta = OfflineSyncMetadata()
    private var identityLocked: Boolean = false
    private var authTransitionInProgress: Boolean = false
    private var hadPersistedDataOnInit: Boolean = false
    private var _authGeneration: Long = 1L

    init {
        if (storageDir != null) {
            if (!storageDir.exists()) storageDir.mkdirs()
            val f = File(storageDir, "zdb_offline_state.bin")
            stateFile = f
            if (f.exists() && f.length() > 0) {
                loadLocked(f)
                hadPersistedDataOnInit = records.isNotEmpty() || outbox.isNotEmpty() || conflicts.isNotEmpty() || recovery.isNotEmpty()
            }
        } else {
            stateFile = null
        }

        val persisted = meta.identity?.normalized()?.takeIf { it.isBound }
        val expected = expectedIdentity?.normalized()?.takeIf { it.isBound }
        if (persisted != null) {
            if (expected != null) {
                if (persisted == expected) {
                    identityLocked = false
                } else if (persisted.conflictsWith(expected)) {
                    isolateForIdentityMismatchLocked(persisted, expected)
                } else {
                    identityLocked = true
                }
            } else {
                identityLocked = true
            }
        } else if (expected != null) {
            if (hadPersistedDataOnInit) {
                isolateForIdentityMismatchLocked(null, expected)
            } else {
                meta.identity = expected
                identityLocked = false
                saveLocked()
            }
        }
    }

    private val isLockedLocked: Boolean
        get() = identityLocked || authTransitionInProgress

    val isIdentityLocked: Boolean
        get() = synchronized(lock) { isLockedLocked }

    val isAuthTransitionInProgress: Boolean
        get() = synchronized(lock) { authTransitionInProgress }

    val authGeneration: Long
        get() = synchronized(lock) { _authGeneration }

    private fun advanceAuthGenerationLocked(): Long {
        _authGeneration += 1L
        if (_authGeneration == 0L) _authGeneration = 1L
        return _authGeneration
    }

    private fun isSessionCurrentLocked(session: OfflineSessionToken): Boolean {
        if (isLockedLocked || _authGeneration != session.authGeneration) return false
        val currentId = meta.identity?.normalized()?.takeIf { it.isBound }
        val expectedId = session.identity?.normalized()?.takeIf { it.isBound }
        return currentId == expectedId
    }

    private fun assertGenerationLocked(expectedGeneration: Long?) {
        if (authTransitionInProgress) {
            throw ZdbException(
                ZdbStatus.PERMISSION_DENIED,
                "Offline store authentication transition is in progress; refusing offline store mutation"
            )
        }
        if (expectedGeneration != null && (identityLocked || _authGeneration != expectedGeneration)) {
            throw ZdbException(
                ZdbStatus.PERMISSION_DENIED,
                "Stale auth generation ($expectedGeneration != $_authGeneration); refusing offline store mutation"
            )
        }
        if (identityLocked) {
            throw ZdbException(
                ZdbStatus.PERMISSION_DENIED,
                "Offline store identity is locked; authenticate before mutating offline store"
            )
        }
    }

    fun advanceAuthGeneration(): Long = synchronized(lock) { advanceAuthGenerationLocked() }

    /**
     * Atomically advances `authGeneration` AND locks the store before `transport.authenticate()` starts.
     * While in flight, all cached reads, offline writes, outbox peeks/drains, and session acquisitions
     * fail closed until `reconcileAuthenticatedIdentity()` verifies and reconciles the new identity.
     */
    fun beginAuthTransition(): Long = synchronized(lock) {
        authTransitionInProgress = true
        advanceAuthGenerationLocked()
    }

    /**
     * Marks an in-flight auth transition as failed without unlocking the store.
     * Because `transport.authenticate()` may have already mutated or invalidated the server-side
     * session before failing, the store remains locked (`identityLocked = true`) until a subsequent
     * `authenticate()` succeeds and reconciles identity.
     */
    fun failAuthTransition(expectedTransitionGeneration: Long) = synchronized(lock) {
        if (_authGeneration == expectedTransitionGeneration) {
            authTransitionInProgress = false
            identityLocked = true
        }
    }

    fun captureSession(): OfflineSessionToken = synchronized(lock) {
        OfflineSessionToken(_authGeneration, meta.identity?.normalized()?.takeIf { it.isBound })
    }

    fun requireUnlockedSession(operation: String): OfflineSessionToken = synchronized(lock) {
        if (authTransitionInProgress) {
            throw ZdbException(
                ZdbStatus.PERMISSION_DENIED,
                "Offline store authentication transition is in progress; wait for authenticate() before $operation"
            )
        }
        if (identityLocked) {
            throw ZdbException(
                ZdbStatus.PERMISSION_DENIED,
                "Offline store identity is locked; authenticate before $operation"
            )
        }
        OfflineSessionToken(_authGeneration, meta.identity?.normalized()?.takeIf { it.isBound })
    }

    fun isSessionCurrent(session: OfflineSessionToken): Boolean = synchronized(lock) {
        isSessionCurrentLocked(session)
    }

    fun assertSessionCurrent(session: OfflineSessionToken, operation: String) = synchronized(lock) {
        if (!isSessionCurrentLocked(session)) {
            throw ZdbException(
                ZdbStatus.PERMISSION_DENIED,
                "Offline store session identity changed during $operation; discarding stale completion"
            )
        }
    }

    fun boundIdentity(): OfflineIdentityBinding? = synchronized(lock) { meta.identity }

    fun quarantinedOutbox(): List<QuarantinedOutboxBatch> = synchronized(lock) { quarantinedBatches.toList() }

    private fun isolateForIdentityMismatchLocked(
        previous: OfflineIdentityBinding?,
        next: OfflineIdentityBinding?
    ) {
        advanceAuthGenerationLocked()
        if (outbox.isNotEmpty()) {
            quarantinedBatches.add(
                QuarantinedOutboxBatch(
                    previousIdentity = previous,
                    newIdentity = next,
                    entries = outbox.toList()
                )
            )
            outbox.clear()
        }
        records.clear()
        recovery.clear()
        completedCoverageKeys.clear()
        conflicts.clear()
        meta.partitionRevisions.clear()
        meta.partitionCheckpoints.clear()
        meta.databaseEpoch = 0L
        meta.securityVersion = 0L
        meta.identity = next?.normalized()?.takeIf { it.isBound }
        hadPersistedDataOnInit = false
        saveLocked()
        identityLocked = false
        authTransitionInProgress = false
    }

    fun reconcileAuthenticatedIdentity(
        authResp: AuthResp,
        endpoint: String = "",
        database: String = "",
        baseIdentity: OfflineIdentityBinding? = null,
        token: String? = null,
        expectedTransitionGeneration: Long? = null
    ): Boolean = synchronized(lock) {
        if (expectedTransitionGeneration != null && _authGeneration != expectedTransitionGeneration) {
            throw ZdbException(
                ZdbStatus.PERMISSION_DENIED,
                "Concurrent identity transition superseded reconcileAuthenticatedIdentity"
            )
        }
        advanceAuthGenerationLocked()
        try {
            val persisted = meta.identity?.normalized()?.takeIf { it.isBound }
            if (!authResp.authenticated) {
                authTransitionInProgress = false
                identityLocked = true
                throw ZdbException(ZdbStatus.PERMISSION_DENIED, "Authentication failed; refusing access to offline store")
            }

            val derived = OfflineIdentityBinding.derive(
                endpoint = endpoint,
                database = database,
                base = baseIdentity,
                token = token,
                authResp = authResp
            )

            if (persisted == null) {
                if (hadPersistedDataOnInit) {
                    isolateForIdentityMismatchLocked(null, derived.takeIf { it.isBound })
                    return@synchronized true
                }
                meta.identity = derived.takeIf { it.isBound }
                saveLocked()
                identityLocked = false
                authTransitionInProgress = false
                return@synchronized false
            }

            if (persisted == derived) {
                identityLocked = false
                authTransitionInProgress = false
                return@synchronized false
            }

            if (!hadPersistedDataOnInit && !persisted.conflictsWith(derived)) {
                meta.identity = derived.takeIf { it.isBound }
                saveLocked()
                identityLocked = false
                authTransitionInProgress = false
                return@synchronized false
            }

            isolateForIdentityMismatchLocked(persisted, derived.takeIf { it.isBound })
            true
        } catch (t: Throwable) {
            authTransitionInProgress = false
            identityLocked = true
            throw t
        }
    }

    private fun writeIdentity(dos: DataOutputStream, id: OfflineIdentityBinding?) {
        if (id != null && id.isBound) {
            val n = id.normalized()
            dos.writeBoolean(true)
            writeUtf8(dos, n.endpoint)
            writeUtf8(dos, n.database)
            writeUtf8(dos, n.issuer)
            writeUtf8(dos, n.audience)
            writeUtf8(dos, n.tenantId)
            writeUtf8(dos, n.subject)
        } else {
            dos.writeBoolean(false)
        }
    }

    private fun readIdentity(dis: DataInputStream): OfflineIdentityBinding? {
        if (!dis.readBoolean()) return null
        val ep = readUtf8(dis)
        val db = readUtf8(dis)
        val iss = readUtf8(dis)
        val aud = readUtf8(dis)
        val tid = readUtf8(dis)
        val sub = readUtf8(dis)
        return OfflineIdentityBinding(ep, db, iss, aud, tid, sub).normalized().takeIf { it.isBound }
    }

    private fun writePendingMutation(dos: DataOutputStream, m: PendingMutation) {
        writeUtf8(dos, m.clientId)
        writeUtf8(dos, m.mutationId)
        dos.writeLong(m.baseRevision)
        dos.writeBoolean(m.recordGeneration != null)
        if (m.recordGeneration != null) dos.writeLong(m.recordGeneration)
        dos.writeByte(m.op.code)
        writeUtf8(dos, m.path)
        val enc = WireCodec.encodeValue(m.payload, preserveObjectAbsent = m.op == MutationOp.PATCH)
        dos.writeInt(enc.size)
        dos.write(enc)
        dos.writeLong(m.casExpectedRevision)
        dos.writeLong(m.casExpectedGeneration)
        dos.writeLong(m.createdAtMs)
    }

    private fun readPendingMutation(dis: DataInputStream): PendingMutation {
        val cid = readUtf8(dis)
        val mid = readUtf8(dis)
        val baseRev = dis.readLong()
        val hasGen = dis.readBoolean()
        val recGen = if (hasGen) dis.readLong() else null
        val op = MutationOp.fromCode(dis.readUnsignedByte())
        val path = readUtf8(dis)
        val len = dis.readInt()
        if (len < 0 || len > WireConstants.MAX_FRAME_BYTES) {
            throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "Invalid persisted mutation payload size: $len")
        }
        val enc = ByteArray(len)
        dis.readFully(enc)
        val payload = WireCodec.decodeValue(enc)
        val casRev = dis.readLong()
        val casGen = dis.readLong()
        val created = dis.readLong()
        return PendingMutation(cid, mid, baseRev, recGen, op, path, payload, casRev, casGen, created)
    }

    private fun saveLocked() {
        val f = stateFile ?: return
        val tmp = File(f.parentFile, f.name + ".tmp")
        DataOutputStream(tmp.outputStream().buffered()).use { dos ->
            dos.writeInt(0x5A444F46) // "ZDOF"
            dos.writeInt(4) // Includes interrupted epoch recovery in the atomic snapshot.
            dos.writeLong(meta.databaseEpoch)
            dos.writeLong(meta.securityVersion)
            dos.writeInt(meta.partitionRevisions.size)
            for ((k, v) in meta.partitionRevisions) {
                writeUtf8(dos, k)
                dos.writeLong(v)
            }
            dos.writeInt(records.size)
            for (rec in records.values) {
                writeUtf8(dos, rec.partitionId)
                writeUtf8(dos, rec.path)
                dos.writeLong(rec.revision)
                dos.writeLong(rec.generation)
                dos.writeBoolean(rec.deleted)
                val enc = WireCodec.encodeValue(rec.payload)
                dos.writeInt(enc.size)
                dos.write(enc)
            }
            dos.writeInt(outbox.size)
            for (m in outbox) {
                writePendingMutation(dos, m)
            }
            writeIdentity(dos, meta.identity)
            dos.writeInt(quarantinedBatches.size)
            for (batch in quarantinedBatches) {
                writeIdentity(dos, batch.previousIdentity)
                writeIdentity(dos, batch.newIdentity)
                dos.writeLong(batch.quarantinedAtMs)
                dos.writeInt(batch.entries.size)
                for (m in batch.entries) {
                    writePendingMutation(dos, m)
                }
            }
            dos.writeInt(meta.partitionCheckpoints.size)
            for ((pid, cp) in meta.partitionCheckpoints) {
                writeUtf8(dos, pid)
                dos.writeLong(cp.revision)
                val ord = cp.normalizedOrdinal
                dos.writeBoolean(ord != null)
                if (ord != null) {
                    dos.writeLong(ord)
                }
            }
            dos.writeInt(conflicts.size)
            for (c in conflicts) {
                writePendingMutation(dos, c.mutation)
                dos.writeInt(c.status.code)
                writeUtf8(dos, c.message)
                dos.writeLong(c.failedAtMs)
            }
            dos.writeInt(recovery.size)
            for ((id, paths) in recovery) {
                writeUtf8(dos, id)
                dos.writeInt(paths.size)
                for (path in paths) writeUtf8(dos, path)
            }
        }
        Files.move(tmp.toPath(), f.toPath(), StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE)
    }

    private fun loadLocked(f: File) {
        DataInputStream(f.inputStream().buffered()).use { dis ->
            val magic = dis.readInt()
            if (magic != 0x5A444F46) throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "Invalid OfflineStore magic")
            val ver = dis.readInt()
            if (ver !in 1..4) {
                throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "Unsupported OfflineStore version $ver")
            }
            meta.databaseEpoch = dis.readLong()
            meta.securityVersion = dis.readLong()
            meta.partitionRevisions.clear()
            meta.partitionCheckpoints.clear()
            val prCount = dis.readInt()
            if (prCount < 0 || prCount > WireConstants.MAX_DECODE_NODES) {
                throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "Invalid partitionRevisions count: $prCount")
            }
            for (i in 0 until prCount) {
                val k = readUtf8(dis)
                meta.partitionRevisions[k] = dis.readLong()
            }
            records.clear()
            completedCoverageKeys.clear()
            val recCount = dis.readInt()
            if (recCount < 0 || recCount > WireConstants.MAX_DECODE_NODES) {
                throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "Invalid records count: $recCount")
            }
            for (i in 0 until recCount) {
                val pid = readUtf8(dis)
                val path = readUtf8(dis)
                val rev = dis.readLong()
                val gen = dis.readLong()
                val deleted = dis.readBoolean()
                val len = dis.readInt()
                if (len < 0 || len > WireConstants.MAX_FRAME_BYTES) {
                    throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "Invalid persisted record size: $len")
                }
                val enc = ByteArray(len)
                dis.readFully(enc)
                records[path] = RecordEnvelope(pid, path, rev, gen, deleted, WireCodec.decodeValue(enc))
            }
            outbox.clear()
            val obCount = dis.readInt()
            if (obCount < 0 || obCount > WireConstants.MAX_DECODE_NODES) {
                throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "Invalid outbox count: $obCount")
            }
            for (i in 0 until obCount) {
                outbox.add(readPendingMutation(dis))
            }
            meta.identity = null
            quarantinedBatches.clear()
            conflicts.clear()
            if (ver >= 2) {
                meta.identity = readIdentity(dis)
                val qCount = dis.readInt()
                if (qCount < 0 || qCount > WireConstants.MAX_DECODE_NODES) {
                    throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "Invalid quarantine count: $qCount")
                }
                for (i in 0 until qCount) {
                    val prevId = readIdentity(dis)
                    val nextId = readIdentity(dis)
                    val ts = dis.readLong()
                    val entryCount = dis.readInt()
                    if (entryCount < 0 || entryCount > WireConstants.MAX_DECODE_NODES) {
                        throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "Invalid quarantined batch size: $entryCount")
                    }
                    val entries = ArrayList<PendingMutation>(entryCount)
                    for (j in 0 until entryCount) {
                        entries.add(readPendingMutation(dis))
                    }
                    quarantinedBatches.add(QuarantinedOutboxBatch(prevId, nextId, ts, entries))
                }
            }
            if (ver >= 3) {
                val cpCount = dis.readInt()
                if (cpCount < 0 || cpCount > WireConstants.MAX_DECODE_NODES) {
                    throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "Invalid partitionCheckpoints count: $cpCount")
                }
                for (i in 0 until cpCount) {
                    val pid = readUtf8(dis)
                    val rev = dis.readLong()
                    val hasOrd = dis.readBoolean()
                    val ord = if (hasOrd) normalizeUnsignedOrdinal(dis.readLong()) else null
                    meta.partitionCheckpoints[pid] = PartitionJournalCheckpoint(rev, ord)
                }
                val cCount = dis.readInt()
                if (cCount < 0 || cCount > WireConstants.MAX_DECODE_NODES) {
                    throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "Invalid pendingConflicts count: $cCount")
                }
                for (i in 0 until cCount) {
                    val mut = readPendingMutation(dis)
                    val status = ZdbStatus.fromCode(dis.readInt())
                    val msg = readUtf8(dis)
                    val failedAt = dis.readLong()
                    conflicts.add(PendingConflict(mut, status, msg, failedAt))
                }
            }
            if (ver >= 4) {
                var remaining = WireConstants.MAX_DECODE_NODES
                val count = dis.readInt()
                if (count !in 0..remaining) throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "Invalid recovery partition count")
                repeat(count) {
                    val id = readUtf8(dis)
                    val size = dis.readInt()
                    if (id.isEmpty() || id in recovery || size !in 0..remaining) {
                        throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "Invalid recovery partition")
                    }
                    remaining -= size
                    val paths = linkedSetOf<String>()
                    repeat(size) { paths.add(readUtf8(dis)) }
                    recovery[id] = paths
                }
            }
        }
    }

    fun metadata(): OfflineSyncMetadata = synchronized(lock) {
        OfflineSyncMetadata(
            databaseEpoch = meta.databaseEpoch,
            securityVersion = meta.securityVersion,
            partitionRevisions = LinkedHashMap(meta.partitionRevisions),
            identity = meta.identity,
            partitionCheckpoints = LinkedHashMap(meta.partitionCheckpoints)
        )
    }

    internal fun recoveryPartitions(): Set<String> = synchronized(lock) { recovery.keys.toSet() }

    // Paths, journal targets and the replacement epoch share one atomic
    // write. Never copy payloads, checkpoints or coverage across epochs.
    private fun startRecoveryLocked(extra: Collection<String> = emptyList()) {
        for (id in meta.partitionRevisions.keys + meta.partitionCheckpoints.keys + extra) {
            if (id.isNotEmpty()) recovery.getOrPut(id) { linkedSetOf() }
        }
        for (row in records.values) {
            if (!row.deleted && row.partitionId.isNotEmpty()) {
                recovery.getOrPut(row.partitionId) { linkedSetOf() }.add(row.path)
            }
        }
        records.clear()
        completedCoverageKeys.clear()
        meta.partitionRevisions.clear()
        meta.partitionCheckpoints.clear()
    }

    internal fun resetForReconnect(epoch: Long, targets: Collection<String>, expectedGeneration: Long) =
        synchronized(lock) {
            assertGenerationLocked(expectedGeneration)
            startRecoveryLocked(targets)
            meta.databaseEpoch = epoch
            saveLocked()
        }

    fun checkAndResetOnEpochChange(serverEpoch: Long, expectedGeneration: Long? = null): Boolean = synchronized(lock) {
        assertGenerationLocked(expectedGeneration)
        if (meta.databaseEpoch != 0L && serverEpoch != 0L && meta.databaseEpoch != serverEpoch) {
            startRecoveryLocked()
            meta.databaseEpoch = serverEpoch
            saveLocked()
            return true
        }
        if (meta.databaseEpoch == 0L && serverEpoch != 0L) {
            meta.databaseEpoch = serverEpoch
            saveLocked()
        }
        false
    }

    fun resetCache(newEpoch: Long? = null, expectedGeneration: Long? = null) = synchronized(lock) {
        assertGenerationLocked(expectedGeneration)
        recovery.clear()
        records.clear()
        completedCoverageKeys.clear()
        meta.partitionRevisions.clear()
        meta.partitionCheckpoints.clear()
        if (newEpoch != null) meta.databaseEpoch = newEpoch
        saveLocked()
    }

    fun resetPartitionCache(partitionId: String, expectedGeneration: Long? = null): List<String> = synchronized(lock) {
        assertGenerationLocked(expectedGeneration)
        val cleared = records.values.filter { it.partitionId == partitionId }.map { it.path }.sorted()
        for (p in cleared) records.remove(p)
        completedCoverageKeys.entries.removeIf { it.value.partitionId.isEmpty() || it.value.partitionId == partitionId }
        meta.partitionRevisions.remove(partitionId)
        meta.partitionCheckpoints.remove(partitionId)
        saveLocked()
        cleared
    }

    // Stage network reads outside the lock. Recheck the exact partition at
    // publication so a concurrent pull, local read or auth change takes priority.
    internal data class PartitionRefresh(
        val id: String,
        val epoch: Long,
        val securityVersion: Long,
        val revision: Long?,
        val checkpoint: PartitionJournalCheckpoint?,
        val records: Map<String, RecordEnvelope>,
        val retryPaths: Set<String>?
    )

    internal fun beginPartitionRefresh(id: String, expectedGeneration: Long): PartitionRefresh = synchronized(lock) {
        assertGenerationLocked(expectedGeneration)
        PartitionRefresh(
            id, meta.databaseEpoch, meta.securityVersion, meta.partitionRevisions[id],
            meta.partitionCheckpoints[id], records.filterValues { it.partitionId == id }, recovery[id]?.toSet()
        )
    }

    internal fun commitPartitionRefresh(
        seed: PartitionRefresh,
        replacements: Map<String, RecordEnvelope>,
        epoch: Long,
        revision: Long,
        coverage: List<Pair<QueryRequest, Long>>,
        expectedGeneration: Long
    ): Boolean = synchronized(lock) {
        assertGenerationLocked(expectedGeneration)
        val id = seed.id
        if (meta.databaseEpoch != seed.epoch || (seed.epoch != 0L && seed.epoch != epoch) ||
            meta.securityVersion != seed.securityVersion ||
            meta.partitionRevisions[id] != seed.revision || meta.partitionCheckpoints[id] != seed.checkpoint ||
            recovery[id] != seed.retryPaths || records.filterValues { it.partitionId == id } != seed.records ||
            replacements.any { (path, row) ->
                row.partitionId != id || path != row.path || (path in records && path !in seed.records)
            }
        ) return@synchronized false

        // Retaining a split cursor also retains its per-record deletion floors.
        if (seed.epoch == epoch && seed.records.any { (path, old) ->
                old.deleted && replacements[path]?.let { it.revision <= old.revision } == true
            }) return@synchronized false
        try {
            for ((path, old) in seed.records) {
                if (seed.epoch != epoch || !old.deleted) records.remove(path)
            }
            meta.databaseEpoch = epoch
            // Earlier pulls have already applied this checkpoint. Never
            // lose a split revision's ordinal to a masked empty page.
            val previous = if (seed.epoch == epoch) {
                seed.checkpoint ?: seed.revision?.takeIf { seed.retryPaths == null }?.let { PartitionJournalCheckpoint(it) }
            } else null
            meta.partitionCheckpoints[id] = if (previous != null && previous.revision >= revision) {
                previous
            } else PartitionJournalCheckpoint(revision)
            meta.partitionRevisions[id] = maxOf(revision, meta.partitionCheckpoints.getValue(id).revision)
            for (row in replacements.values) putEnvelopeLocked(row)
            recovery.remove(id)
            saveLocked()
        } catch (e: Exception) {
            seed.retryPaths?.let { recovery[id] = it.toMutableSet() }
            for (path in replacements.keys) records.remove(path)
            records.putAll(seed.records)
            meta.databaseEpoch = seed.epoch
            if (seed.revision == null) meta.partitionRevisions.remove(id) else meta.partitionRevisions[id] = seed.revision
            if (seed.checkpoint == null) meta.partitionCheckpoints.remove(id) else meta.partitionCheckpoints[id] = seed.checkpoint
            throw e
        }
        // Coverage is memory-only. Publish it after the atomic disk write.
        completedCoverageKeys.entries.removeIf { it.value.partitionId.isEmpty() || it.value.partitionId == id }
        for ((request, snapshot) in coverage) markCoverageLocked(request, snapshot, id)
        true
    }

    fun setPartitionRevision(
        partitionId: String,
        revision: Long,
        databaseEpoch: Long? = null,
        expectedGeneration: Long? = null
    ) = synchronized(lock) {
        assertGenerationLocked(expectedGeneration)
        if (databaseEpoch != null && databaseEpoch != 0L) meta.databaseEpoch = databaseEpoch
        val prev = meta.partitionRevisions[partitionId] ?: 0L
        if (revision > prev) meta.partitionRevisions[partitionId] = revision
        val candidate = PartitionJournalCheckpoint(revision, null)
        if (isCheckpointAhead(candidate, meta.partitionCheckpoints[partitionId])) {
            meta.partitionCheckpoints[partitionId] = candidate
        }
        saveLocked()
    }

    fun partitionCheckpoint(partitionId: String): PartitionJournalCheckpoint = synchronized(lock) {
        val cp = meta.partitionCheckpoints[partitionId]
        if (cp != null) {
            PartitionJournalCheckpoint(cp.revision, cp.normalizedOrdinal)
        } else {
            PartitionJournalCheckpoint(if (partitionId in recovery) 0L else meta.partitionRevisions[partitionId] ?: 0L, null)
        }
    }

    fun resolvePartitionId(path: String): String? {
        boundaries.resolve(path)?.let { return it.partitionId }
        boundaries.resolveCollectionPartition(path)?.let { return it }
        return synchronized(lock) {
            val p = findParentRecordPath(path, records) ?: return@synchronized null
            records[p]?.partitionId?.takeIf { it.isNotEmpty() }
        }
    }

    fun enqueueMutation(mutation: PendingMutation, expectedGeneration: Long? = null) = synchronized(lock) {
        if (isLockedLocked) {
            throw ZdbException(ZdbStatus.PERMISSION_DENIED, "Offline store identity is locked; authenticate before mutating")
        }
        assertGenerationLocked(expectedGeneration)
        if (outbox.none { it.clientId == mutation.clientId && it.mutationId == mutation.mutationId }) {
            outbox.add(mutation)
            saveLocked()
        }
    }

    fun pendingOutbox(): List<PendingMutation> = synchronized(lock) {
        if (isLockedLocked) emptyList() else outbox.toList()
    }

    fun pendingCount(): Int = synchronized(lock) {
        if (isLockedLocked) 0 else outbox.size
    }

    fun removeOutboxMutation(clientId: String, mutationId: String, expectedGeneration: Long? = null) = synchronized(lock) {
        if (isLockedLocked) {
            throw ZdbException(ZdbStatus.PERMISSION_DENIED, "Offline store identity is locked")
        }
        assertGenerationLocked(expectedGeneration)
        val removed = outbox.removeAll { it.clientId == clientId && it.mutationId == mutationId }
        if (removed) saveLocked()
    }

    fun recordConflict(conflict: PendingConflict, expectedGeneration: Long? = null) = synchronized(lock) {
        if (isLockedLocked) {
            throw ZdbException(ZdbStatus.PERMISSION_DENIED, "Offline store identity is locked")
        }
        assertGenerationLocked(expectedGeneration)
        outbox.removeAll {
            it.clientId == conflict.mutation.clientId && it.mutationId == conflict.mutation.mutationId
        }
        if (conflicts.none {
                it.mutation.clientId == conflict.mutation.clientId &&
                    it.mutation.mutationId == conflict.mutation.mutationId
            }
        ) {
            conflicts.add(conflict)
        }
        saveLocked()
    }

    fun pendingConflicts(): List<PendingConflict> = synchronized(lock) {
        if (isLockedLocked) emptyList() else conflicts.toList()
    }

    fun removePendingConflict(clientId: String, mutationId: String, expectedGeneration: Long? = null) =
        synchronized(lock) {
            if (isLockedLocked) {
                throw ZdbException(ZdbStatus.PERMISSION_DENIED, "Offline store identity is locked")
            }
            assertGenerationLocked(expectedGeneration)
            val removed = conflicts.removeAll {
                it.mutation.clientId == clientId && it.mutation.mutationId == mutationId
            }
            if (removed) saveLocked()
        }

    fun clearPendingConflicts(expectedGeneration: Long? = null) = synchronized(lock) {
        if (isLockedLocked) {
            throw ZdbException(ZdbStatus.PERMISSION_DENIED, "Offline store identity is locked")
        }
        assertGenerationLocked(expectedGeneration)
        if (conflicts.isNotEmpty()) {
            conflicts.clear()
            saveLocked()
        }
    }

    fun hasPendingWrites(path: String): Boolean = synchronized(lock) {
        if (isLockedLocked) false else hasPendingWritesLocked(path)
    }

    private fun hasPendingWritesLocked(path: String): Boolean {
        val targetBoundary = boundaries.resolve(path)?.boundaryPath ?: path
        return outbox.any { mut ->
            val mutBoundary = boundaries.resolve(mut.path)?.boundaryPath ?: mut.path
            mut.path == path || mutBoundary == targetBoundary || isPrefix(mut.path, path) || isPrefix(path, mut.path)
        }
    }

    fun putRecord(envelope: RecordEnvelope, databaseEpoch: Long? = null, expectedGeneration: Long? = null) = synchronized(lock) {
        assertGenerationLocked(expectedGeneration)
        updateEpochLocked(databaseEpoch)
        putEnvelopeLocked(envelope)
        saveLocked()
    }

    fun putRecords(envelopes: List<RecordEnvelope>, databaseEpoch: Long? = null, expectedGeneration: Long? = null) = synchronized(lock) {
        assertGenerationLocked(expectedGeneration)
        updateEpochLocked(databaseEpoch)
        for (env in envelopes) putEnvelopeLocked(env)
        saveLocked()
    }

    fun markAbsentFromServer(
        path: String,
        revision: Long,
        databaseEpoch: Long? = null,
        expectedGeneration: Long? = null
    ) = synchronized(lock) {
        assertGenerationLocked(expectedGeneration)
        updateEpochLocked(databaseEpoch)
        val res = boundaries.resolve(path)
        if (res != null) {
            if (res.subpath.isEmpty()) {
                val existing = records[res.boundaryPath]
                if (existing != null) {
                    records[res.boundaryPath] = RecordEnvelope(
                        partitionId = existing.partitionId.ifEmpty { res.partitionId },
                        path = res.boundaryPath,
                        revision = maxOf(existing.revision, revision),
                        generation = maxOf(existing.generation, 1L),
                        deleted = true,
                        payload = ZdbValue.Absent
                    )
                }
            } else {
                val existing = records[res.boundaryPath]
                if (existing != null && !existing.deleted) {
                    val updated = applySubpathOpChecked(
                        existing.payload,
                        res.subpath.split("/"),
                        MutationOp.DELETE,
                        ZdbValue.Absent
                    ) ?: existing.payload
                    records[res.boundaryPath] = existing.copy(
                        revision = maxOf(existing.revision, revision),
                        payload = updated
                    )
                }
            }
        } else {
            val existing = records[path]
            if (existing != null) {
                records[path] = RecordEnvelope(
                    partitionId = existing.partitionId,
                    path = path,
                    revision = maxOf(existing.revision, revision),
                    generation = maxOf(existing.generation, 1L),
                    deleted = true,
                    payload = ZdbValue.Absent
                )
            }
        }
        saveLocked()
    }

    private fun updateEpochLocked(databaseEpoch: Long?) {
        if (databaseEpoch != null && meta.databaseEpoch != 0L && databaseEpoch != 0L && databaseEpoch != meta.databaseEpoch) {
            startRecoveryLocked()
            meta.databaseEpoch = databaseEpoch
        } else if (databaseEpoch != null && databaseEpoch != 0L) {
            meta.databaseEpoch = databaseEpoch
        }
    }

    private fun putEnvelopeLocked(envelope: RecordEnvelope) {
        if (envelope.deleted) {
            val prevGen = records[envelope.path]?.generation ?: 0L
            val gen = maxOf(envelope.generation, maxOf(prevGen, 1L))
            records[envelope.path] = RecordEnvelope(
                envelope.partitionId,
                envelope.path,
                envelope.revision,
                gen,
                true,
                ZdbValue.Absent
            )
        } else {
            records[envelope.path] = envelope
        }
        if (envelope.partitionId.isNotEmpty()) {
            val prevRev = meta.partitionRevisions[envelope.partitionId] ?: 0L
            if (envelope.revision > prevRev) meta.partitionRevisions[envelope.partitionId] = envelope.revision
        }
    }

    fun applySyncPull(resp: SyncPullResp, partitionId: String, expectedGeneration: Long? = null) = synchronized(lock) {
        assertGenerationLocked(expectedGeneration)
        if (meta.databaseEpoch != 0L && resp.databaseEpoch != 0L && meta.databaseEpoch != resp.databaseEpoch) {
            startRecoveryLocked()
        }
        if (resp.databaseEpoch != 0L) meta.databaseEpoch = resp.databaseEpoch
        if (resp.securityVersion != 0L) meta.securityVersion = resp.securityVersion
        for (ev in resp.events) applyChangeEventLocked(ev)
        val candidate = PartitionJournalCheckpoint(
            revision = resp.currentRevision,
            ordinal = normalizeUnsignedOrdinal(resp.lastOrdinal)
        )
        if (isCheckpointAhead(candidate, meta.partitionCheckpoints[partitionId])) {
            meta.partitionCheckpoints[partitionId] = candidate
        }
        val prev = meta.partitionRevisions[partitionId] ?: 0L
        if (resp.currentRevision > prev) meta.partitionRevisions[partitionId] = resp.currentRevision
        val finished = if (!resp.hasMore && !resp.snapshotRequired) recovery.remove(partitionId) else null
        try {
            saveLocked()
        } catch (e: Exception) {
            if (finished != null) recovery[partitionId] = finished
            throw e
        }
    }

    fun applyChangeEvents(
        events: List<ChangeEvent>,
        databaseEpoch: Long? = null,
        securityVersion: Long? = null,
        expectedGeneration: Long? = null
    ) =
        synchronized(lock) {
            assertGenerationLocked(expectedGeneration)
            updateEpochLocked(databaseEpoch)
            if (securityVersion != null && securityVersion != 0L) meta.securityVersion = securityVersion
            for (ev in events) applyChangeEventLocked(ev)
            saveLocked()
        }

    fun cachedRecord(path: String): RecordEnvelope? = synchronized(lock) {
        if (isLockedLocked) null else records[path]?.takeIf { !it.deleted }
    }

    fun cachedEnvelopeIncludingTombstone(path: String): RecordEnvelope? = synchronized(lock) {
        if (isLockedLocked) null else records[path]
    }

    fun readWithOverlay(path: String, includeRefs: List<String> = emptyList()): ResultEnvelope<ZdbValue> =
        synchronized(lock) {
            if (isLockedLocked) {
                return@synchronized ResultEnvelope(
                    data = ZdbValue.Absent,
                    source = ResultSource.CACHE,
                    complete = false,
                    pendingWrites = false,
                    revision = 0L,
                    databaseEpoch = 0L,
                    includedRefs = emptyList()
                )
            }
            val overlaid = buildOverlaidRecordsLocked(records)
            val resolvedEnv = resolveBoundaryEnvelopeLocked(path, overlaid)
            val valAt = resolvePathValueLocked(path, overlaid)
            val pending = hasPendingWritesLocked(path)
            val rev = resolvedEnv?.revision ?: maxRevisionLocked()
            val refs = if (valAt !is ZdbValue.Absent && includeRefs.isNotEmpty()) {
                resolveIncludedRefsLocked(
                    listOf(
                        RecordEnvelope(
                            resolvedEnv?.partitionId ?: "",
                            resolvedEnv?.path ?: path,
                            rev,
                            resolvedEnv?.generation ?: 1L,
                            false,
                            valAt
                        )
                    ),
                    includeRefs,
                    overlaid
                )
            } else {
                emptyList()
            }
            ResultEnvelope(
                data = valAt,
                source = ResultSource.CACHE,
                complete = !pending && includeRefs.isEmpty(),
                pendingWrites = pending,
                revision = rev,
                databaseEpoch = meta.databaseEpoch,
                includedRefs = refs
            )
        }

    fun queryWithOverlay(req: QueryRequest): ResultEnvelope<List<RecordEnvelope>> {
        if (req.hybrid != null) {
            throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "Hybrid queries are not supported offline")
        }
        if (req.vector != null) {
            throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "Vector queries are not supported offline")
        }
        if (req.aggregate != null) {
            throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "Aggregate queries are not supported offline")
        }
        return synchronized(lock) {
            if (isLockedLocked) {
                return@synchronized ResultEnvelope(
                    data = emptyList(),
                    source = ResultSource.CACHE,
                    complete = false,
                    pendingWrites = false,
                    revision = 0L,
                    databaseEpoch = 0L,
                    includedRefs = emptyList()
                )
            }
            val overlaid = buildOverlaidRecordsLocked(records)
            val rev = maxRevisionLocked()
            val eval = filterSortLimitRecordsWithGeo(
                overlaid.values,
                req,
                databaseEpoch = meta.databaseEpoch,
                snapshotRevision = rev
            )
            val scopePath = req.collectionGroup?.scopePrefix ?: if (req.collectionGroup != null) "/" else req.path
            val pending = hasPendingWritesLocked(scopePath)
            val refs = if (req.includeRefs.isEmpty()) emptyList() else resolveIncludedRefsLocked(eval.items, req.includeRefs, overlaid)
            ResultEnvelope(
                data = eval.items,
                source = ResultSource.CACHE,
                complete = false,
                pendingWrites = pending,
                revision = rev,
                databaseEpoch = meta.databaseEpoch,
                nextPageCursor = eval.nextPageCursor,
                includedRefs = refs,
                geoDistances = eval.geoDistances
            )
        }
    }

    /** Evaluates matching count over local cache + pending outbox BEFORE `limit` truncation. */
    fun countWithOverlay(req: QueryRequest): ResultEnvelope<Long> {
        if (req.hybrid != null) {
            throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "Hybrid queries are not supported offline")
        }
        if (req.vector != null) {
            throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "Vector queries are not supported offline")
        }
        if (req.aggregate != null) {
            throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "Aggregate queries are not supported offline")
        }
        return synchronized(lock) {
            if (isLockedLocked) {
                return@synchronized ResultEnvelope(
                    data = 0L,
                    source = ResultSource.CACHE,
                    complete = false,
                    pendingWrites = false,
                    revision = 0L,
                    databaseEpoch = 0L
                )
            }
            val overlaid = buildOverlaidRecordsLocked(records)
            val rev = maxRevisionLocked()
            val eval = filterSortLimitRecordsWithGeo(
                overlaid.values,
                req,
                databaseEpoch = meta.databaseEpoch,
                snapshotRevision = rev,
                ignoreLimit = true
            )
            val scopePath = req.collectionGroup?.scopePrefix ?: if (req.collectionGroup != null) "/" else req.path
            val pending = hasPendingWritesLocked(scopePath)
            ResultEnvelope(
                data = eval.totalCount.toLong(),
                source = ResultSource.CACHE,
                complete = false,
                pendingWrites = pending,
                revision = rev,
                databaseEpoch = meta.databaseEpoch
            )
        }
    }

    private fun canonicalCoverageKey(req: QueryRequest): String? {
        if (req.exactGet || req.collectionGroup != null || req.pageCursor != null) return null
        if (req.hybrid != null || req.vector != null || req.aggregate != null || req.fulltext != null) return null
        val normalized = QueryRequest(
            path = req.path,
            shallow = req.shallow,
            depth = req.depth,
            filters = req.filters,
            orGroups = req.orGroups,
            geo = req.geo
        )
        return runCatching {
            Base64.getEncoder().encodeToString(WireCodec.encodeQueryReq(0L, normalized))
        }.getOrNull()
    }

    /**
     * Records complete query coverage ONLY for full, un-truncated, non-`countOnly`,
     * non-`collectionGroup`, non-projected collection queries.
     */
    fun markQueryCoverageComplete(
        req: QueryRequest,
        snapshotRevision: Long,
        partitionIdHint: String? = null,
        expectedGeneration: Long? = null
    ) = synchronized(lock) {
        assertGenerationLocked(expectedGeneration)
        markCoverageLocked(req, snapshotRevision, partitionIdHint)
    }

    private fun markCoverageLocked(req: QueryRequest, snapshotRevision: Long, partitionIdHint: String?) {
        if (req.countOnly || req.limit != null || req.projection.isNotEmpty()) return
        val key = canonicalCoverageKey(req) ?: return
        val pid = boundaries.resolveCollectionPartition(req.path) ?: partitionIdHint.orEmpty()
        if (completedCoverageKeys.containsKey(key)) {
            completedCoverageKeys.remove(key)
        } else if (completedCoverageKeys.size >= MAX_COMPLETED_COVERAGE_KEYS) {
            val oldestKey = completedCoverageKeys.keys.firstOrNull()
            if (oldestKey != null) {
                completedCoverageKeys.remove(oldestKey)
            }
        }
        completedCoverageKeys[key] = CoverageRecord(snapshotRevision = snapshotRevision, partitionId = pid)
    }

    fun hasCompleteCoverage(req: QueryRequest, serverSnapshotRevision: Long = 0L): Boolean = synchronized(lock) {
        if (isLockedLocked) return@synchronized false
        hasCompleteCoverageLocked(req, serverSnapshotRevision)
    }

    private fun hasCompleteCoverageLocked(req: QueryRequest, serverSnapshotRevision: Long = 0L): Boolean {
        val key = canonicalCoverageKey(req) ?: return false
        val entry = completedCoverageKeys[key] ?: return false
        if (serverSnapshotRevision > 0L && entry.snapshotRevision < serverSnapshotRevision) {
            return false
        }
        return true
    }

    /**
     * Computes overlaid count for an online `countOnly` query ONLY when:
     * 1. The local store holds a complete, non-stale coverage baseline for `req`
     *    (`hasCompleteCoverageLocked(req, serverSnapshotRevision)`), AND
     * 2. The un-overlaid local cache matches the authoritative server baseline
     *    (`baseCount == serverCount`).
     * Returns `null` when local cache coverage is incomplete or stale so callers preserve
     * the authoritative server count.
     */
    fun countOverlayIfComplete(
        serverCount: Long,
        req: QueryRequest,
        serverSnapshotRevision: Long = 0L
    ): Long? = synchronized(lock) {
        if (isLockedLocked) return@synchronized null
        if (!hasCompleteCoverageLocked(req, serverSnapshotRevision)) {
            return@synchronized null
        }
        val rev = maxRevisionLocked()
        val baseEval = filterSortLimitRecordsWithGeo(
            records.values,
            req,
            databaseEpoch = meta.databaseEpoch,
            snapshotRevision = rev,
            ignoreLimit = true
        )
        if (baseEval.totalCount.toLong() != serverCount) {
            return@synchronized null
        }
        val overlaid = buildOverlaidRecordsLocked(records)
        val overlaidEval = filterSortLimitRecordsWithGeo(
            overlaid.values,
            req,
            databaseEpoch = meta.databaseEpoch,
            snapshotRevision = rev,
            ignoreLimit = true
        )
        overlaidEval.totalCount.toLong()
    }

    fun overlayServerListWithGeo(
        serverItems: List<RecordEnvelope>,
        req: QueryRequest
    ): Pair<List<RecordEnvelope>, List<Float>> = synchronized(lock) {
        if (isLockedLocked) return@synchronized emptyList<RecordEnvelope>() to emptyList()
        val base = LinkedHashMap(records)
        for (item in serverItems) base[item.path] = item
        val overlaid = buildOverlaidRecordsLocked(base)
        val eval = filterSortLimitRecordsWithGeo(
            overlaid.values,
            req,
            databaseEpoch = meta.databaseEpoch,
            snapshotRevision = maxRevisionLocked()
        )
        eval.items to eval.geoDistances
    }

    fun overlayServerList(serverItems: List<RecordEnvelope>, req: QueryRequest): List<RecordEnvelope> =
        overlayServerListWithGeo(serverItems, req).first

    private data class LocalEvalResult(
        val totalCount: Int,
        val items: List<RecordEnvelope>,
        val geoDistances: List<Float>,
        val nextPageCursor: PageCursor?
    )

    private fun filterSortLimitRecordsWithGeo(
        items: Collection<RecordEnvelope>,
        req: QueryRequest,
        databaseEpoch: Long = 0L,
        snapshotRevision: Long = 0L,
        ignoreLimit: Boolean = false
    ): LocalEvalResult {
        val candidates = ArrayList<Pair<RecordEnvelope, Double?>>()
        for (env in items) {
            if (env.deleted) continue
            if (req.collectionGroup != null) {
                if (!matchesCollectionGroupPath(req.collectionGroup, env.path)) continue
            } else {
                if (!matchesCollectionScope(env.path, req.path, req.shallow, req.depth)) continue
            }
            if (!matchesFilters(env, req.filters)) continue
            if (req.orGroups.isNotEmpty() && req.orGroups.none { grp -> matchesFilters(env, grp) }) continue
            if (req.fulltext != null && !matchesFulltext(env.payload, req.fulltext)) continue
            var geoDist: Double? = null
            if (req.geo != null) {
                val fval = extractField(env.payload, req.geo.field)
                val pt = extractGeoPoint(fval) ?: continue
                when (req.geo.kind) {
                    GeoQueryKind.NEAR -> {
                        val gn = req.geo.near ?: continue
                        val d = haversineMeters(gn.lat, gn.lng, pt.first, pt.second)
                        if (d > gn.radiusMeters) continue
                        geoDist = d
                    }
                    GeoQueryKind.WITHIN_BOX -> {
                        val gb = req.geo.box ?: continue
                        if (!pointInGeoBox(pt.first, pt.second, gb)) continue
                    }
                }
            }
            candidates.add(env to geoDist)
        }

        val sortByGeoDistance = (req.geo?.kind == GeoQueryKind.NEAR && req.orderBy.isEmpty())
        val afterCursor: MutableList<Pair<RecordEnvelope, Double?>> = if (req.pageCursor != null) {
            candidates.filterTo(ArrayList()) { (env, dist) ->
                isAfterCursor(env, dist, sortByGeoDistance, req.orderBy, req.pageCursor)
            }
        } else {
            candidates
        }

        val totalCount = afterCursor.size
        if (ignoreLimit || req.countOnly) {
            return LocalEvalResult(totalCount, emptyList(), emptyList(), null)
        }

        afterCursor.sortWith { a, b ->
            if (sortByGeoDistance) {
                val da = a.second ?: Double.MAX_VALUE
                val db = b.second ?: Double.MAX_VALUE
                val dcmp = da.compareTo(db)
                if (dcmp != 0) return@sortWith dcmp
                return@sortWith compareUtf8(a.first.path, b.first.path)
            }
            for (ob in req.orderBy) {
                val va = if (ob.field == "__path__") ZdbValue.Str(a.first.path) else extractField(a.first.payload, ob.field)
                val vb = if (ob.field == "__path__") ZdbValue.Str(b.first.path) else extractField(b.first.payload, ob.field)
                val cmp = ZdbValue.compare(va, vb)
                if (cmp != 0) return@sortWith if (ob.direction == SortDirection.ASC) cmp else -cmp
            }
            compareUtf8(a.first.path, b.first.path)
        }

        val hasMore = req.limit != null && afterCursor.size > req.limit
        val limited = if (hasMore) {
            afterCursor.subList(0, req.limit!!)
        } else {
            afterCursor
        }

        val nextCursor: PageCursor? = if (hasMore && limited.isNotEmpty()) {
            val last = limited[limited.size - 1]
            val tuple: List<ZdbValue> = if (sortByGeoDistance && last.second != null) {
                listOf(ZdbValue.Float64(last.second!!))
            } else {
                req.orderBy.map { ob ->
                    if (ob.field == "__path__") ZdbValue.Str(last.first.path) else extractField(last.first.payload, ob.field)
                }
            }
            PageCursor(
                databaseEpoch = req.pageCursor?.databaseEpoch ?: databaseEpoch,
                queryHash = 0L,
                securityVersion = req.pageCursor?.securityVersion ?: 0L,
                snapshotRevision = if (snapshotRevision > 0L) snapshotRevision else last.first.revision,
                lastSortTuple = tuple,
                lastPath = last.first.path
            )
        } else {
            null
        }

        val outItems = limited.map { it.first }
        val outDists = if (req.geo?.kind == GeoQueryKind.NEAR) {
            limited.mapNotNull { it.second?.toFloat() }
        } else {
            emptyList()
        }
        return LocalEvalResult(totalCount, outItems, outDists, nextCursor)
    }

    internal fun matchesCollectionGroupPath(cg: CollectionGroupSpec, recordPath: String): Boolean {
        if (!ZdbPath.isValid(recordPath) || recordPath == "/") return false
        val segs = recordPath.substring(1).split("/")
        if (segs.size < 2) return false
        if (segs[segs.size - 2] != cg.collectionId) return false
        if (!boundaries.isRecordBoundary(recordPath)) return false
        if (cg.scopePrefix != null && cg.scopePrefix != "/") {
            if (!isPrefix(cg.scopePrefix, recordPath) || recordPath == cg.scopePrefix) return false
        }
        val d = segs.size
        if (cg.minDepth != null && d < cg.minDepth) return false
        if (cg.maxDepth != null && d > cg.maxDepth) return false
        return true
    }

    private fun resolveIncludedRefsLocked(
        items: List<RecordEnvelope>,
        includeRefs: List<String>,
        recordsMap: Map<String, RecordEnvelope>
    ): List<RefResult> {
        val seen = LinkedHashSet<String>()
        for (item in items) {
            if (item.deleted) continue
            for (rf in includeRefs) {
                val v = extractField(item.payload, rf)
                if (v is ZdbValue.Reference) seen.add(v.path)
            }
        }
        return seen.sorted().map { targetPath ->
            val res = boundaries.resolve(targetPath)
            if (res != null) {
                val env = recordsMap[res.boundaryPath]
                if (env != null && !env.deleted) {
                    if (res.subpath.isEmpty()) {
                        return@map RefResult(targetPath, RefStatus.OK, env)
                    }
                    val projected = extractField(env.payload, res.subpath.replace('/', '.'))
                    if (projected !is ZdbValue.Absent) {
                        return@map RefResult(
                            targetPath,
                            RefStatus.OK,
                            RecordEnvelope(env.partitionId, targetPath, env.revision, env.generation, false, projected)
                        )
                    }
                }
            } else {
                val env = recordsMap[targetPath]
                if (env != null && !env.deleted) {
                    return@map RefResult(targetPath, RefStatus.OK, env)
                }
            }
            RefResult(targetPath, RefStatus.NOT_FOUND, null)
        }
    }

    private fun applyChangeEventLocked(ev: ChangeEvent) {
        val existing = records[ev.recordPath]
        // A multi-read snapshot resumes at the earliest observation.
        if (existing != null && ev.revision < existing.revision) return
        when (ev.op) {
            ChangeOp.DELETE -> {
                val keptGen = ev.generation ?: existing?.generation ?: 0L
                records[ev.recordPath] = RecordEnvelope(
                    ev.partitionId,
                    ev.recordPath,
                    ev.revision,
                    keptGen,
                    true,
                    ZdbValue.Absent
                )
            }
            ChangeOp.VIEW_EXIT -> {
                // Record exited a filtered view only; NEVER tombstone/delete in shared offline cache.
                if (ev.afterOrDelta !is ZdbValue.Absent) {
                    records[ev.recordPath] = RecordEnvelope(
                        ev.partitionId,
                        ev.recordPath,
                        ev.revision,
                        ev.generation ?: existing?.generation ?: 0L,
                        false,
                        ev.afterOrDelta
                    )
                }
                return
            }
            ChangeOp.VIEW_INVALIDATE -> {
                // Single-view invalidation hint; never mutate shared records or reset epoch.
                return
            }
            ChangeOp.INSERT, ChangeOp.UPDATE -> {
                val prior = existing?.generation ?: 0L
                val gen = ev.generation ?: if (ev.op == ChangeOp.INSERT && existing?.deleted == true) {
                    if (prior > 0L && prior < Long.MAX_VALUE) prior + 1L else 0L
                } else prior
                // PartitionEngine emits the full post-mutation payload in `afterOrDelta`.
                records[ev.recordPath] = RecordEnvelope(
                    ev.partitionId,
                    ev.recordPath,
                    ev.revision,
                    gen,
                    false,
                    ev.afterOrDelta
                )
            }
        }
        if (ev.partitionId.isNotEmpty()) {
            val prevRev = meta.partitionRevisions[ev.partitionId] ?: 0L
            if (ev.revision > prevRev) meta.partitionRevisions[ev.partitionId] = ev.revision
        }
    }

    private fun maxRevisionLocked(): Long = meta.partitionRevisions.values.maxOrNull() ?: 0L

    private fun buildOverlaidRecordsLocked(base: Map<String, RecordEnvelope>): LinkedHashMap<String, RecordEnvelope> {
        val overlaid = LinkedHashMap(base)
        for (mut in outbox) applyMutationToOverlay(mut, overlaid)
        return overlaid
    }

    private fun applyMutationToOverlay(mut: PendingMutation, recordsMap: MutableMap<String, RecordEnvelope>) {
        val res = boundaries.resolve(mut.path)
        val boundaryPath: String
        val subpathSegs: List<String>
        val partitionId: String

        if (res != null) {
            boundaryPath = res.boundaryPath
            subpathSegs = if (res.subpath.isEmpty()) emptyList() else res.subpath.split("/")
            partitionId = res.partitionId
        } else {
            val parentPath = findParentRecordPath(mut.path, recordsMap)
            if (parentPath != null && parentPath != mut.path) {
                boundaryPath = parentPath
                subpathSegs = mut.path.substring(parentPath.length + 1).split("/")
                partitionId = recordsMap[parentPath]?.partitionId ?: ""
            } else {
                boundaryPath = mut.path
                subpathSegs = emptyList()
                partitionId = ""
            }
        }

        val isBoundary = subpathSegs.isEmpty()
        val existing = recordsMap[boundaryPath]
        val prevLive = existing != null && !existing.deleted
        val prevPayload: ZdbValue = if (prevLive) existing!!.payload else ZdbValue.ObjectVal(emptyMap())

        if (mut.op != MutationOp.COMPARE_AND_SET && mut.recordGeneration != null) {
            val expectedGen = mut.recordGeneration
            if (expectedGen == 0L) {
                if (prevLive) return
            } else {
                if (existing == null || existing.deleted || existing.generation != expectedGen) return
            }
        }

        if (mut.op == MutationOp.COMPARE_AND_SET) {
            if (existing?.deleted == true) return
            val curRev = existing?.revision ?: 0L
            val curGen = existing?.generation ?: 0L
            if (curRev != mut.casExpectedRevision || curGen != mut.casExpectedGeneration) return
        }

        when (mut.op) {
            MutationOp.SET, MutationOp.COMPARE_AND_SET -> {
                val nextGen = if (existing != null) (if (existing.deleted) existing.generation + 1L else existing.generation) else 1L
                val newPayload = if (isBoundary) {
                    val obj = mut.payload as? ZdbValue.ObjectVal ?: return
                    ZdbValue.ObjectVal(obj.fields.filterValues { it !is ZdbValue.Absent })
                } else {
                    applySubpathOpChecked(prevPayload, subpathSegs, MutationOp.SET, mut.payload) ?: return
                }
                recordsMap[boundaryPath] = RecordEnvelope(
                    existing?.partitionId?.takeIf { it.isNotEmpty() } ?: partitionId,
                    boundaryPath,
                    existing?.revision ?: mut.baseRevision,
                    nextGen,
                    false,
                    newPayload
                )
            }
            MutationOp.PATCH -> {
                if (!prevLive) return
                val updated = applySubpathOpChecked(prevPayload, subpathSegs, MutationOp.PATCH, mut.payload) ?: return
                recordsMap[boundaryPath] = RecordEnvelope(
                    existing!!.partitionId.ifEmpty { partitionId },
                    boundaryPath,
                    existing.revision,
                    existing.generation,
                    false,
                    updated
                )
            }
            MutationOp.INCREMENT -> {
                if (isBoundary) return
                val updated = applySubpathOpChecked(prevPayload, subpathSegs, MutationOp.INCREMENT, mut.payload) ?: return
                val nextGen = if (existing != null) (if (existing.deleted) existing.generation + 1L else existing.generation) else 1L
                recordsMap[boundaryPath] = RecordEnvelope(
                    existing?.partitionId?.takeIf { it.isNotEmpty() } ?: partitionId,
                    boundaryPath,
                    existing?.revision ?: mut.baseRevision,
                    nextGen,
                    false,
                    updated
                )
            }
            MutationOp.DELETE -> {
                if (isBoundary) {
                    val keptGen = existing?.generation ?: 1L
                    recordsMap[boundaryPath] = RecordEnvelope(
                        existing?.partitionId?.takeIf { it.isNotEmpty() } ?: partitionId,
                        boundaryPath,
                        existing?.revision ?: mut.baseRevision,
                        keptGen,
                        true,
                        ZdbValue.Absent
                    )
                } else {
                    if (!prevLive) return
                    val updated = applySubpathOpChecked(prevPayload, subpathSegs, MutationOp.DELETE, ZdbValue.Absent) ?: return
                    recordsMap[boundaryPath] = RecordEnvelope(
                        existing!!.partitionId.ifEmpty { partitionId },
                        boundaryPath,
                        existing.revision,
                        existing.generation,
                        false,
                        updated
                    )
                }
            }
            MutationOp.TX -> {}
        }
    }

    private fun resolveBoundaryEnvelopeLocked(path: String, recordsMap: Map<String, RecordEnvelope>): RecordEnvelope? {
        boundaries.resolve(path)?.let { return recordsMap[it.boundaryPath] }
        recordsMap[path]?.let { return it }
        val p = findParentRecordPath(path, recordsMap) ?: return null
        return recordsMap[p]
    }

    private fun resolvePathValueLocked(path: String, recordsMap: Map<String, RecordEnvelope>): ZdbValue {
        val res = boundaries.resolve(path)
        if (res != null) {
            val env = recordsMap[res.boundaryPath] ?: return ZdbValue.Absent
            if (env.deleted) return ZdbValue.Absent
            if (res.subpath.isEmpty()) return env.payload
            return extractField(env.payload, res.subpath.replace('/', '.'))
        }
        val exact = recordsMap[path]
        if (exact != null) return if (exact.deleted) ZdbValue.Absent else exact.payload
        val parentPath = findParentRecordPath(path, recordsMap) ?: return ZdbValue.Absent
        val parentEnv = recordsMap[parentPath] ?: return ZdbValue.Absent
        if (parentEnv.deleted) return ZdbValue.Absent
        return extractField(parentEnv.payload, path.substring(parentPath.length + 1).replace('/', '.'))
    }

    companion object {
        private const val MAX_COMPLETED_COVERAGE_KEYS = 256

        internal fun isCheckpointAhead(
            candidate: PartitionJournalCheckpoint,
            prev: PartitionJournalCheckpoint?
        ): Boolean {
            if (prev == null) return true
            if (candidate.revision > prev.revision) return true
            if (candidate.revision < prev.revision) return false
            val prevOrd = prev.normalizedOrdinal
            val candOrd = candidate.normalizedOrdinal
            if (prevOrd == null) return false
            if (candOrd == null) return true
            return candOrd > prevOrd
        }

        private fun writeUtf8(dos: DataOutputStream, s: String) {
            val b = s.toByteArray(StandardCharsets.UTF_8)
            dos.writeInt(b.size)
            dos.write(b)
        }

        private fun readUtf8(dis: DataInputStream): String {
            val len = dis.readInt()
            if (len < 0 || len > WireConstants.MAX_FRAME_BYTES) {
                throw ZdbException(ZdbStatus.INVALID_ARGUMENT, "Invalid persisted UTF-8 string size: $len")
            }
            val b = ByteArray(len)
            dis.readFully(b)
            return String(b, StandardCharsets.UTF_8)
        }

        private fun applySubpathOpChecked(root: ZdbValue, segs: List<String>, op: MutationOp, payload: ZdbValue): ZdbValue? {
            if (segs.isEmpty()) {
                return when (op) {
                    MutationOp.SET, MutationOp.COMPARE_AND_SET -> payload
                    MutationOp.PATCH -> {
                        val rootObj = (root as? ZdbValue.ObjectVal) ?: return null
                        val patchObj = (payload as? ZdbValue.ObjectVal) ?: return null
                        val map = LinkedHashMap(rootObj.fields)
                        for ((k, v) in patchObj.fields) {
                            if (v is ZdbValue.Absent) map.remove(k) else map[k] = v
                        }
                        ZdbValue.ObjectVal(map)
                    }
                    MutationOp.INCREMENT -> addNumericChecked(root, payload)
                    MutationOp.DELETE -> ZdbValue.Absent
                    MutationOp.TX -> root
                }
            }
            val first = segs[0]
            val rootObj = (root as? ZdbValue.ObjectVal) ?: return null
            val map = LinkedHashMap(rootObj.fields)
            if (segs.size == 1 && op == MutationOp.DELETE) {
                map.remove(first)
                return ZdbValue.ObjectVal(map)
            }
            val nextRoot: ZdbValue = if (segs.size == 1) {
                map[first] ?: ZdbValue.Absent
            } else {
                val cur = map[first]
                if (cur == null || cur is ZdbValue.Absent) ZdbValue.ObjectVal(emptyMap()) else cur
            }
            val updated = applySubpathOpChecked(nextRoot, segs.subList(1, segs.size), op, payload) ?: return null
            if (updated is ZdbValue.Absent) map.remove(first) else map[first] = updated
            return ZdbValue.ObjectVal(map)
        }

        private fun addNumericChecked(current: ZdbValue, delta: ZdbValue): ZdbValue? {
            val base = if (current is ZdbValue.Absent) ZdbValue.Int64(0L) else current
            return when {
                base is ZdbValue.Int64 && delta is ZdbValue.Int64 -> {
                    try {
                        ZdbValue.Int64(Math.addExact(base.value, delta.value))
                    } catch (_: ArithmeticException) {
                        null
                    }
                }
                base is ZdbValue.Int64 && delta is ZdbValue.Float64 -> ZdbValue.Float64(base.value.toDouble() + delta.value)
                base is ZdbValue.Float64 && delta is ZdbValue.Int64 -> ZdbValue.Float64(base.value + delta.value.toDouble())
                base is ZdbValue.Float64 && delta is ZdbValue.Float64 -> ZdbValue.Float64(base.value + delta.value)
                else -> null
            }
        }

        private fun findParentRecordPath(path: String, recordsMap: Map<String, RecordEnvelope>): String? {
            if (recordsMap.containsKey(path)) return path
            var cur = path
            while (true) {
                val idx = cur.lastIndexOf('/')
                if (idx <= 0) return null
                cur = cur.substring(0, idx)
                if (recordsMap.containsKey(cur)) return cur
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

        private fun matchesCollectionScope(recordPath: String, queryPath: String, shallow: Boolean, depth: Int?): Boolean {
            if (queryPath == "/") {
                if (recordPath == "/") return false
                val segs = recordPath.substring(1).split("/")
                if (shallow) return segs.size == 1
                if (depth != null) return segs.size <= depth
                return true
            }
            if (!isPrefix(queryPath, recordPath) || recordPath == queryPath) return false
            val relSegs = recordPath.substring(queryPath.length + 1).split("/")
            if (shallow) return relSegs.size == 1
            if (depth != null) return relSegs.size <= depth
            return true
        }

        private fun matchesFilters(env: RecordEnvelope, filters: List<QueryFilter>): Boolean {
            for (f in filters) {
                val fv = if (f.field == "__path__") {
                    ZdbValue.Str(env.path)
                } else {
                    extractField(env.payload, f.field)
                }
                // MUST check EXISTS BEFORE checking Absent
                if (f.op == FilterOp.EXISTS) {
                    val expected = (f.value as? ZdbValue.Bool)?.value ?: return false
                    val present = fv !is ZdbValue.Absent
                    if (present != expected) return false
                    continue
                }
                if (fv is ZdbValue.Absent) return false
                val cmp = ZdbValue.compare(fv, f.value)
                when (f.op) {
                    FilterOp.EQ -> if (cmp != 0) return false
                    FilterOp.NE -> if (cmp == 0) return false
                    FilterOp.LT -> if (cmp >= 0) return false
                    FilterOp.LE -> if (cmp > 0) return false
                    FilterOp.GT -> if (cmp <= 0) return false
                    FilterOp.GE -> if (cmp < 0) return false
                    FilterOp.IN -> {
                        val arr = (f.value as? ZdbValue.ArrayVal)?.items ?: return false
                        if (arr.none { ZdbValue.compare(fv, it) == 0 }) return false
                    }
                    FilterOp.ARRAY_CONTAINS -> {
                        val arr = (fv as? ZdbValue.ArrayVal)?.items ?: return false
                        if (arr.none { ZdbValue.compare(it, f.value) == 0 }) return false
                    }
                    FilterOp.STARTS_WITH -> {
                        val s = (fv as? ZdbValue.Str)?.value ?: return false
                        val prefix = (f.value as? ZdbValue.Str)?.value ?: return false
                        if (!utf8StartsWith(s, prefix)) return false
                    }
                    FilterOp.ARRAY_CONTAINS_ANY -> {
                        val arr = (fv as? ZdbValue.ArrayVal)?.items ?: return false
                        val cands = (f.value as? ZdbValue.ArrayVal)?.items ?: return false
                        if (cands.isEmpty()) return false
                        val matched = arr.any { elem -> cands.any { cand -> ZdbValue.compare(elem, cand) == 0 } }
                        if (!matched) return false
                    }
                    FilterOp.NOT_IN -> {
                        val cands = (f.value as? ZdbValue.ArrayVal)?.items ?: return false
                        if (cands.any { ZdbValue.compare(fv, it) == 0 }) return false
                    }
                    FilterOp.EXISTS -> {}
                }
            }
            return true
        }

        private fun utf8StartsWith(str: String, prefix: String): Boolean {
            val sb = str.toByteArray(StandardCharsets.UTF_8)
            val pb = prefix.toByteArray(StandardCharsets.UTF_8)
            if (pb.size > sb.size) return false
            for (i in pb.indices) {
                if (sb[i] != pb[i]) return false
            }
            return true
        }

        private fun compareUtf8(a: String, b: String): Int {
            if (a == b) return 0
            val ba = a.toByteArray(StandardCharsets.UTF_8)
            val bb = b.toByteArray(StandardCharsets.UTF_8)
            val n = minOf(ba.size, bb.size)
            for (i in 0 until n) {
                val ua = ba[i].toInt() and 0xFF
                val ub = bb[i].toInt() and 0xFF
                if (ua != ub) return if (ua < ub) -1 else 1
            }
            return ba.size.compareTo(bb.size)
        }

        private fun isAfterCursor(
            env: RecordEnvelope,
            geoDist: Double?,
            sortByGeoDistance: Boolean,
            orderBy: List<QueryOrderBy>,
            pc: PageCursor
        ): Boolean {
            if (sortByGeoDistance) {
                if (pc.lastSortTuple.isEmpty()) {
                    return compareUtf8(env.path, pc.lastPath) > 0
                }
                val cDist = valueToFiniteDouble(pc.lastSortTuple[0]) ?: return true
                val d = geoDist ?: Double.MAX_VALUE
                if (d > cDist) return true
                if (d < cDist) return false
                return compareUtf8(env.path, pc.lastPath) > 0
            }
            val len = minOf(orderBy.size, pc.lastSortTuple.size)
            for (i in 0 until len) {
                val ob = orderBy[i]
                val va = if (ob.field == "__path__") ZdbValue.Str(env.path) else extractField(env.payload, ob.field)
                val vb = pc.lastSortTuple[i]
                val cmp = ZdbValue.compare(va, vb)
                if (cmp != 0) {
                    val directed = if (ob.direction == SortDirection.ASC) cmp else -cmp
                    return directed > 0
                }
            }
            return compareUtf8(env.path, pc.lastPath) > 0
        }

        private const val MAX_FULLTEXT_TOKEN_BYTES = 128

        /**
         * UTF-8 byte tokenizer used for offline search.
         * - Token bytes: ASCII alphanumeric (`a-z`, `A-Z`, `0-9`), `_`, or any byte `>= 0x80`.
         * - Case folding: ASCII-only (`A-Z` -> `a-z`); non-ASCII bytes `>= 0x80` stay untouched.
         * - Max token length: 128 UTF-8 bytes (bytes beyond 128 in the same token are truncated).
         */
        internal fun tokenizeFulltext(text: String): List<ByteArray> {
            val bytes = text.toByteArray(StandardCharsets.UTF_8)
            val tokens = ArrayList<ByteArray>()
            val cur = ByteArray(MAX_FULLTEXT_TOKEN_BYTES)
            var curLen = 0
            for (b in bytes) {
                val c = b.toInt() and 0xFF
                val isAlnum = (c in 0x61..0x7A) ||
                    (c in 0x41..0x5A) ||
                    (c in 0x30..0x39) ||
                    c == 0x5F ||
                    c >= 0x80
                if (isAlnum) {
                    val lc = if (c in 0x41..0x5A) c + 32 else c
                    if (curLen < MAX_FULLTEXT_TOKEN_BYTES) {
                        cur[curLen++] = lc.toByte()
                    }
                } else if (curLen > 0) {
                    tokens.add(cur.copyOf(curLen))
                    curLen = 0
                }
            }
            if (curLen > 0) {
                tokens.add(cur.copyOf(curLen))
            }
            return tokens
        }

        private fun tokenBytesKey(tok: ByteArray): String = String(tok, StandardCharsets.ISO_8859_1)

        private fun collectValueTokens(valItem: ZdbValue, tokens: MutableSet<String>) {
            when (valItem) {
                is ZdbValue.Str -> {
                    for (tok in tokenizeFulltext(valItem.value)) {
                        tokens.add(tokenBytesKey(tok))
                    }
                }
                is ZdbValue.ArrayVal -> {
                    for (item in valItem.items) {
                        collectValueTokens(item, tokens)
                    }
                }
                is ZdbValue.ObjectVal -> {
                    for (v in valItem.fields.values) {
                        collectValueTokens(v, tokens)
                    }
                }
                else -> {}
            }
        }

        internal fun matchesFulltext(payload: ZdbValue, ft: FulltextQuery): Boolean {
            val queryTokens = tokenizeFulltext(ft.query)
            if (queryTokens.isEmpty()) return false
            val targetVal = if (ft.field.isEmpty()) payload else extractField(payload, ft.field)
            if (targetVal is ZdbValue.Absent) return false
            val docTokens = HashSet<String>()
            collectValueTokens(targetVal, docTokens)
            if (docTokens.isEmpty()) return false
            return queryTokens.all { tokenBytesKey(it) in docTokens }
        }

        /** WGS-84 mean spherical Earth radius in meters. */
        const val EARTH_RADIUS_METERS: Double = 6_371_000.0

        /** Exact WGS-84 spherical Haversine distance in meters. */
        fun haversineMeters(lat1: Double, lng1: Double, lat2: Double, lng2: Double): Double {
            val rad = Math.PI / 180.0
            val rLat1 = lat1 * rad
            val rLat2 = lat2 * rad
            val dLat = (lat2 - lat1) * rad
            val dLng = (lng2 - lng1) * rad
            val sinDLat = Math.sin(dLat * 0.5)
            val sinDLng = Math.sin(dLng * 0.5)
            val a = sinDLat * sinDLat + Math.cos(rLat1) * Math.cos(rLat2) * sinDLng * sinDLng
            val aClamped = minOf(1.0, maxOf(0.0, a))
            val c = 2.0 * Math.atan2(Math.sqrt(aClamped), Math.sqrt(1.0 - aClamped))
            return EARTH_RADIUS_METERS * c
        }

        /** Exact bounding box check supporting anti-meridian wrap (`minLng > maxLng`). */
        fun pointInGeoBox(lat: Double, lng: Double, box: GeoBox): Boolean {
            if (lat < box.minLat || lat > box.maxLat) return false
            return if (box.minLng <= box.maxLng) {
                lng >= box.minLng && lng <= box.maxLng
            } else {
                lng >= box.minLng || lng <= box.maxLng
            }
        }

        private fun valueToFiniteDouble(v: ZdbValue): Double? {
            val d = when (v) {
                is ZdbValue.Float64 -> v.value
                is ZdbValue.Int64 -> v.value.toDouble()
                else -> return null
            }
            if (!d.isFinite()) return null
            return if (d == 0.0) 0.0 else d
        }

        /** Extracts validated `(lat, lng)` from `{ lat, lng }` / `{ lat, lon }` or GeoJSON Point. */
        fun extractGeoPoint(valItem: ZdbValue): Pair<Double, Double>? {
            val fields = (valItem as? ZdbValue.ObjectVal)?.fields ?: return null
            val latV = fields["lat"]
            if (latV != null && latV !is ZdbValue.Absent) {
                val lngV = fields["lng"]?.takeIf { it !is ZdbValue.Absent } ?: fields["lon"]
                if (lngV == null || lngV is ZdbValue.Absent) return null
                val lat = valueToFiniteDouble(latV) ?: return null
                val lng = valueToFiniteDouble(lngV) ?: return null
                if (lat < -90.0 || lat > 90.0 || lng < -180.0 || lng > 180.0) return null
                return lat to lng
            }
            val typeV = fields["type"] as? ZdbValue.Str
            if (typeV != null && typeV.value == "Point") {
                val coords = (fields["coordinates"] as? ZdbValue.ArrayVal)?.items ?: return null
                if (coords.size >= 2) {
                    val lng = valueToFiniteDouble(coords[0]) ?: return null
                    val lat = valueToFiniteDouble(coords[1]) ?: return null
                    if (lat < -90.0 || lat > 90.0 || lng < -180.0 || lng > 180.0) return null
                    return lat to lng
                }
            }
            return null
        }

        private fun isPrefix(prefix: String, path: String): Boolean {
            if (prefix == "/") return true
            if (path == prefix) return true
            return path.startsWith("$prefix/")
        }
    }
}
