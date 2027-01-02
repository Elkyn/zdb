import Foundation

public struct BoundaryRule: Sendable, Equatable {
    public enum Segment: Sendable, Equatable {
        case literal(String)
        case param(String)
    }

    public let pattern: String
    public let segments: [Segment]
    public let partitionSource: String
    public let partitionIsLiteral: Bool
    public let bucketVar: String?
    public let bucketCount: UInt32
    public let literalCount: Int

    public init(
        pattern: String,
        partitionSource: String,
        partitionIsLiteral: Bool = false,
        bucketVar: String? = nil,
        bucketCount: UInt32 = 0
    ) throws {
        let bytes = Array(pattern.utf8)
        guard bytes.count >= 2, bytes.first == UInt8(ascii: "/"), bytes.last != UInt8(ascii: "/") else {
            throw ZdbError(code: .invalidPath, message: "Invalid boundary pattern: \(pattern)")
        }
        var parsed: [Segment] = []
        var litCount = 0
        for rawSeg in pattern.dropFirst().split(separator: "/", omittingEmptySubsequences: false) {
            let seg = String(rawSeg)
            guard !seg.isEmpty, seg.utf8.count <= ZdbPath.maxSegmentBytes else {
                throw ZdbError(code: .invalidPath, message: "Invalid segment in boundary pattern: \(pattern)")
            }
            if seg.hasPrefix("$") {
                let name = String(seg.dropFirst())
                guard !name.isEmpty else {
                    throw ZdbError(code: .invalidPath, message: "Empty parameter name in pattern: \(pattern)")
                }
                parsed.append(.param(name))
            } else {
                litCount += 1
                parsed.append(.literal(seg))
            }
        }
        guard !parsed.isEmpty, parsed.count <= ZdbPath.maxDepth else {
            throw ZdbError(code: .invalidPath, message: "Invalid segment count in boundary pattern: \(pattern)")
        }
        self.pattern = pattern
        self.segments = parsed
        self.partitionSource = partitionSource
        self.partitionIsLiteral = partitionIsLiteral
        self.bucketVar = bucketVar
        self.bucketCount = bucketCount
        self.literalCount = litCount
    }
}

public struct ResolvedBoundary: Sendable, Equatable {
    public let partitionId: String
    public let boundaryPath: String
    public let subpath: String
    public let rulePattern: String
}

public final class BoundaryRegistry: @unchecked Sendable {
    private let lock = NSLock()
    private var rules: [BoundaryRule] = []
    private var _autoBoundary: Bool

    public var autoBoundary: Bool {
        get {
            lock.lock()
            defer { lock.unlock() }
            return _autoBoundary
        }
        set {
            lock.lock()
            _autoBoundary = newValue
            lock.unlock()
        }
    }

    public init(autoBoundary: Bool = false) {
        self._autoBoundary = autoBoundary
    }

    /// Creates a zero-config registry using uniform Firestore-style auto-boundaries
    /// (even depth = document record, odd depth >= 3 = field subpath, partitioned by root segment).
    /// Explicit boundary rules can be added opt-in for custom sharding or per-tenant partitioning.
    public static func autoRegistry() -> BoundaryRegistry {
        BoundaryRegistry(autoBoundary: true)
    }

    public func addRule(
        pattern: String,
        partitionSource: String,
        partitionIsLiteral: Bool = false,
        bucketVar: String? = nil,
        bucketCount: UInt32 = 0
    ) throws {
        let rule = try BoundaryRule(
            pattern: pattern,
            partitionSource: partitionSource,
            partitionIsLiteral: partitionIsLiteral,
            bucketVar: bucketVar,
            bucketCount: bucketCount
        )
        lock.lock()
        rules.append(rule)
        lock.unlock()
    }

    // Only a purely automatic registry maps a partition ID back to a
    // collection. Named and bucketed partitions require an observed scope.
    internal func implicitCollection(for id: String) -> String? {
        lock.lock()
        defer { lock.unlock() }
        guard _autoBoundary, rules.isEmpty, !id.isEmpty, !id.contains("/") else { return nil }
        return "/" + id
    }

    private func matchBestRule(for pathSegs: [String], in currentRules: [BoundaryRule]) -> BoundaryRule? {
        var best: BoundaryRule?
        for rule in currentRules {
            if pathSegs.count < rule.segments.count { continue }
            var matched = true
            for (idx, rseg) in rule.segments.enumerated() {
                if case .literal(let lit) = rseg, pathSegs[idx] != lit {
                    matched = false
                    break
                }
            }
            if !matched { continue }
            if let existingBest = best {
                if rule.segments.count > existingBest.segments.count ||
                    (rule.segments.count == existingBest.segments.count && rule.literalCount > existingBest.literalCount) {
                    best = rule
                }
            } else {
                best = rule
            }
        }
        return best
    }

    private func resolveMatchedRule(_ rule: BoundaryRule, pathSegs: [String]) -> ResolvedBoundary? {
        var basePartition: String? = rule.partitionIsLiteral ? rule.partitionSource : nil
        var bucketVal: String? = nil
        for (idx, rseg) in rule.segments.enumerated() {
            if case .param(let pname) = rseg {
                if !rule.partitionIsLiteral && pname == rule.partitionSource {
                    basePartition = pathSegs[idx]
                }
                if let bv = rule.bucketVar, pname == bv {
                    bucketVal = pathSegs[idx]
                }
            }
        }

        guard let partBase = basePartition else { return nil }
        let partitionId: String
        if rule.bucketVar != nil && rule.bucketCount > 1 {
            guard let bval = bucketVal else { return nil }
            partitionId = "\(partBase)#b\(ZdbValue.bucket(bval, n: rule.bucketCount))"
        } else {
            partitionId = partBase
        }

        let boundaryPath = "/" + pathSegs.prefix(rule.segments.count).joined(separator: "/")
        let subpath = pathSegs.dropFirst(rule.segments.count).joined(separator: "/")
        return ResolvedBoundary(
            partitionId: partitionId,
            boundaryPath: boundaryPath,
            subpath: subpath,
            rulePattern: rule.pattern
        )
    }

    public func resolve(_ path: String) -> ResolvedBoundary? {
        guard ZdbPath.isValid(path), path != "/" else { return nil }
        let pathSegs = path.dropFirst().split(separator: "/").map(String.init)

        lock.lock()
        let currentRules = rules
        let isAuto = _autoBoundary
        lock.unlock()

        if let rule = matchBestRule(for: pathSegs, in: currentRules) {
            return resolveMatchedRule(rule, pathSegs: pathSegs)
        }

        if isAuto && pathSegs.count >= 2 {
            let docDepth = (pathSegs.count % 2 == 0) ? pathSegs.count : (pathSegs.count - 1)
            let partitionId = pathSegs[0]
            let boundaryPath = "/" + pathSegs[0..<docDepth].joined(separator: "/")
            let subpath = (pathSegs.count > docDepth) ? pathSegs[docDepth] : ""
            return ResolvedBoundary(
                partitionId: partitionId,
                boundaryPath: boundaryPath,
                subpath: subpath,
                rulePattern: "/auto"
            )
        }
        return nil
    }

    /// Resolves the `partitionId` for a collection/subscription target path, matching Zig
    /// `BoundaryRegistry.resolveCollectionPartition`.
    public func resolveCollectionPartition(_ path: String) -> String? {
        guard ZdbPath.isValid(path), path != "/" else { return nil }
        let segs = path.dropFirst().split(separator: "/").map(String.init)
        guard !segs.isEmpty else { return nil }

        lock.lock()
        let currentRules = rules
        let isAuto = _autoBoundary
        lock.unlock()

        // 1. Explicit rule whose parent collection prefix matches `path`
        var bestPrefixRule: BoundaryRule?
        for rule in currentRules {
            if rule.segments.count != segs.count + 1 { continue }
            var matched = true
            for i in 0..<segs.count {
                if case .literal(let lit) = rule.segments[i], lit != segs[i] {
                    matched = false
                    break
                }
            }
            if !matched { continue }
            if let existing = bestPrefixRule {
                if rule.literalCount > existing.literalCount {
                    bestPrefixRule = rule
                }
            } else {
                bestPrefixRule = rule
            }
        }
        if let rule = bestPrefixRule {
            if rule.partitionIsLiteral { return rule.partitionSource }
            for i in 0..<segs.count {
                if case .param(let pname) = rule.segments[i], pname == rule.partitionSource {
                    return segs[i]
                }
            }
        }

        // 2. Explicit rule matching `path` directly (without auto-boundary fallback)
        if let rule = matchBestRule(for: segs, in: currentRules),
           let resolved = resolveMatchedRule(rule, pathSegs: segs) {
            return resolved.partitionId
        }

        // 3. Zero-config auto-boundary fallback: root segment
        return isAuto ? segs[0] : nil
    }

    /// Checks whether `path` is an exact record boundary (matching Zig `BoundaryRegistry.isRecordBoundary`).
    public func isRecordBoundary(_ path: String) -> Bool {
        guard ZdbPath.isValid(path), path != "/" else { return false }
        let segs = path.dropFirst().split(separator: "/").map(String.init)
        guard segs.count >= 2 else { return false }
        lock.lock()
        let currentRules = rules
        lock.unlock()
        for rule in currentRules where rule.segments.count == segs.count {
            var matched = true
            for (idx, rseg) in rule.segments.enumerated() {
                if case .literal(let lit) = rseg, segs[idx] != lit {
                    matched = false
                    break
                }
            }
            if matched { return true }
        }
        return (segs.count % 2) == 0
    }
}

public struct PendingMutation: Sendable, Equatable, Codable {
    public let clientId: String
    public let mutationId: String
    public let baseRevision: UInt64
    public let recordGeneration: UInt64?
    public let op: MutationOp
    public let path: String
    public let payload: ZdbValue
    public let casExpectedRevision: UInt64
    public let casExpectedGeneration: UInt64
    public let createdAtMs: Int64

    public init(
        clientId: String,
        mutationId: String,
        baseRevision: UInt64 = 0,
        recordGeneration: UInt64? = nil,
        op: MutationOp,
        path: String,
        payload: ZdbValue = .absent,
        casExpectedRevision: UInt64 = 0,
        casExpectedGeneration: UInt64 = 0,
        createdAtMs: Int64 = Int64(Date().timeIntervalSince1970 * 1000)
    ) {
        self.clientId = clientId
        self.mutationId = mutationId
        self.baseRevision = baseRevision
        self.recordGeneration = recordGeneration
        self.op = op
        self.path = path
        self.payload = payload
        self.casExpectedRevision = casExpectedRevision
        self.casExpectedGeneration = casExpectedGeneration
        self.createdAtMs = createdAtMs
    }

    public func toEnvelope() -> MutationEnvelope {
        MutationEnvelope(
            clientId: clientId,
            mutationId: mutationId,
            baseRevision: baseRevision,
            recordGeneration: recordGeneration,
            op: op,
            path: path,
            payload: payload,
            casExpectedRevision: casExpectedRevision,
            casExpectedGeneration: casExpectedGeneration
        )
    }
}

public struct RejectedMutation: Sendable, Equatable {
    public let mutation: PendingMutation
    public let error: ZdbError

    public init(mutation: PendingMutation, error: ZdbError) {
        self.mutation = mutation
        self.error = error
    }
}

public struct PendingConflict: Sendable, Equatable, Codable {
    public let mutation: PendingMutation
    public let statusCode: ZdbStatusCode
    public let message: String
    public let failedAtMs: Int64

    public init(
        mutation: PendingMutation,
        statusCode: ZdbStatusCode,
        message: String,
        failedAtMs: Int64 = Int64(Date().timeIntervalSince1970 * 1000)
    ) {
        self.mutation = mutation
        self.statusCode = statusCode
        self.message = message
        self.failedAtMs = failedAtMs
    }
}

public struct PartitionJournalCheckpoint: Sendable, Equatable, Codable {
    public let revision: UInt64
    public let ordinal: UInt32?

    public init(revision: UInt64, ordinal: UInt32? = nil) {
        self.revision = revision
        self.ordinal = (ordinal == UInt32.max) ? nil : ordinal
    }
}

public struct OfflineIdentityBinding: Sendable, Equatable, Codable {
    public let endpoint: String
    public let database: String
    public let issuer: String
    public let audience: String
    public let tenantId: String
    public let subject: String

    public init(
        endpoint: String = "",
        database: String = "",
        issuer: String = "",
        audience: String = "",
        tenantId: String = "",
        subject: String = ""
    ) {
        self.endpoint = Self.normalizeEndpoint(endpoint)
        self.database = database.trimmingCharacters(in: .whitespacesAndNewlines)
        self.issuer = issuer.trimmingCharacters(in: .whitespacesAndNewlines)
        self.audience = audience.trimmingCharacters(in: .whitespacesAndNewlines)
        self.tenantId = tenantId.trimmingCharacters(in: .whitespacesAndNewlines)
        self.subject = subject.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    public var isBound: Bool {
        !endpoint.isEmpty || !database.isEmpty || !issuer.isEmpty || !audience.isEmpty || !tenantId.isEmpty || !subject.isEmpty
    }

    public func conflicts(with candidate: OfflineIdentityBinding) -> Bool {
        if !candidate.endpoint.isEmpty && candidate.endpoint != endpoint { return true }
        if !candidate.database.isEmpty && candidate.database != database { return true }
        if !candidate.issuer.isEmpty && candidate.issuer != issuer { return true }
        if !candidate.audience.isEmpty && candidate.audience != audience { return true }
        if !candidate.tenantId.isEmpty && candidate.tenantId != tenantId { return true }
        if !candidate.subject.isEmpty && candidate.subject != subject { return true }
        return false
    }

    public static func normalizeEndpoint(_ raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return "" }
        if var comps = URLComponents(string: trimmed), let scheme = comps.scheme, let host = comps.host {
            comps.scheme = scheme.lowercased()
            comps.host = host.lowercased()
            let cleanPath = comps.path.replacingOccurrences(of: "/+$", with: "", options: .regularExpression)
            comps.path = cleanPath
            if let s = comps.string {
                return s
            }
        }
        return trimmed.replacingOccurrences(of: "/+$", with: "", options: .regularExpression)
    }

    public static func decodeJwtClaims(_ token: String?) -> (issuer: String, audience: String, tenantId: String, subject: String) {
        guard let token = token?.trimmingCharacters(in: .whitespacesAndNewlines), !token.isEmpty else {
            return ("", "", "", "")
        }
        let parts = token.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3 else { return ("", "", "", "") }
        var b64 = String(parts[1])
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let rem = b64.count % 4
        if rem == 2 { b64 += "==" }
        else if rem == 3 { b64 += "=" }
        else if rem != 0 { return ("", "", "", "") }

        guard let payloadData = Data(base64Encoded: b64),
              let jsonObj = try? JSONSerialization.jsonObject(with: payloadData) as? [String: Any] else {
            return ("", "", "", "")
        }

        let iss = (jsonObj["iss"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let aud: String
        if let audStr = jsonObj["aud"] as? String {
            aud = audStr.trimmingCharacters(in: .whitespacesAndNewlines)
        } else if let audArr = jsonObj["aud"] as? [Any] {
            aud = audArr.compactMap { ($0 as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) }
                .filter { !$0.isEmpty }
                .sorted()
                .joined(separator: ",")
        } else {
            aud = ""
        }

        var tenant = ""
        for key in ["tenant_id", "tenant", "org_id", "tid"] {
            if let t = (jsonObj[key] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines), !t.isEmpty {
                tenant = t
                break
            }
        }
        let sub = (jsonObj["sub"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        return (iss, aud, tenant, sub)
    }

    public static func derive(
        endpoint: String = "",
        database: String = "",
        base: OfflineIdentityBinding? = nil,
        token: String? = nil,
        authResp: AuthResp? = nil
    ) -> OfflineIdentityBinding {
        let claims = decodeJwtClaims(token)
        let ep = !endpoint.isEmpty ? endpoint : (base?.endpoint ?? "")
        let db = !database.isEmpty ? database : (base?.database ?? "")
        let iss = (base?.issuer.isEmpty == false) ? base!.issuer : claims.issuer
        let aud = (base?.audience.isEmpty == false) ? base!.audience : claims.audience
        let tid = (base?.tenantId.isEmpty == false) ? base!.tenantId : claims.tenantId
        let authSub = (authResp?.authenticated == true) ? authResp!.subject.trimmingCharacters(in: .whitespacesAndNewlines) : ""
        let sub = !authSub.isEmpty ? authSub : ((base?.subject.isEmpty == false) ? base!.subject : claims.subject)
        return OfflineIdentityBinding(
            endpoint: ep,
            database: db,
            issuer: iss,
            audience: aud,
            tenantId: tid,
            subject: sub
        )
    }
}

public struct QuarantinedOutboxBatch: Sendable, Equatable, Codable {
    public let previousIdentity: OfflineIdentityBinding?
    public let newIdentity: OfflineIdentityBinding?
    public let quarantinedAtMs: Int64
    public let entries: [PendingMutation]

    public init(
        previousIdentity: OfflineIdentityBinding?,
        newIdentity: OfflineIdentityBinding?,
        quarantinedAtMs: Int64 = Int64(Date().timeIntervalSince1970 * 1000),
        entries: [PendingMutation]
    ) {
        self.previousIdentity = previousIdentity
        self.newIdentity = newIdentity
        self.quarantinedAtMs = quarantinedAtMs
        self.entries = entries
    }
}

public struct OfflineSyncMetadata: Sendable, Equatable, Codable {
    public var databaseEpoch: UInt64
    public var securityVersion: UInt64
    public var partitionRevisions: [String: UInt64]
    public var partitionCheckpoints: [String: PartitionJournalCheckpoint]
    public var identity: OfflineIdentityBinding?

    enum CodingKeys: String, CodingKey {
        case databaseEpoch, securityVersion, partitionRevisions, partitionCheckpoints, identity
    }

    public init(
        databaseEpoch: UInt64 = 0,
        securityVersion: UInt64 = 0,
        partitionRevisions: [String: UInt64] = [:],
        partitionCheckpoints: [String: PartitionJournalCheckpoint] = [:],
        identity: OfflineIdentityBinding? = nil
    ) {
        self.databaseEpoch = databaseEpoch
        self.securityVersion = securityVersion
        self.partitionRevisions = partitionRevisions
        self.partitionCheckpoints = partitionCheckpoints
        self.identity = identity
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.databaseEpoch = try c.decodeIfPresent(UInt64.self, forKey: .databaseEpoch) ?? 0
        self.securityVersion = try c.decodeIfPresent(UInt64.self, forKey: .securityVersion) ?? 0
        self.partitionRevisions = try c.decodeIfPresent([String: UInt64].self, forKey: .partitionRevisions) ?? [:]
        self.partitionCheckpoints = try c.decodeIfPresent([String: PartitionJournalCheckpoint].self, forKey: .partitionCheckpoints) ?? [:]
        self.identity = try c.decodeIfPresent(OfflineIdentityBinding.self, forKey: .identity)
    }
}

private struct PersistedSnapshot: Codable {
    var records: [String: RecordEnvelope]
    var outbox: [PendingMutation]
    var meta: OfflineSyncMetadata
    var quarantinedOutbox: [QuarantinedOutboxBatch]
    var pendingConflicts: [PendingConflict]
    var recovery: [String: Set<String>]

    enum CodingKeys: String, CodingKey {
        case records, outbox, meta, quarantinedOutbox, pendingConflicts, recovery
    }

    init(
        records: [String: RecordEnvelope],
        outbox: [PendingMutation],
        meta: OfflineSyncMetadata,
        quarantinedOutbox: [QuarantinedOutboxBatch] = [],
        pendingConflicts: [PendingConflict] = [],
        recovery: [String: Set<String>] = [:]
    ) {
        self.records = records
        self.outbox = outbox
        self.meta = meta
        self.quarantinedOutbox = quarantinedOutbox
        self.pendingConflicts = pendingConflicts
        self.recovery = recovery
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.records = try c.decode([String: RecordEnvelope].self, forKey: .records)
        self.outbox = try c.decode([PendingMutation].self, forKey: .outbox)
        self.meta = try c.decode(OfflineSyncMetadata.self, forKey: .meta)
        self.quarantinedOutbox = try c.decodeIfPresent([QuarantinedOutboxBatch].self, forKey: .quarantinedOutbox) ?? []
        self.pendingConflicts = try c.decodeIfPresent([PendingConflict].self, forKey: .pendingConflicts) ?? []
        self.recovery = try c.decodeIfPresent([String: Set<String>].self, forKey: .recovery) ?? [:]
    }
}

public struct OfflineSessionToken: Sendable, Equatable {
    public let authGeneration: UInt64
    public let identity: OfflineIdentityBinding?

    public init(authGeneration: UInt64, identity: OfflineIdentityBinding? = nil) {
        self.authGeneration = authGeneration
        self.identity = identity
    }
}

public final class OfflineStore: @unchecked Sendable {
    private struct CoverageRecord {
        let snapshotRevision: UInt64
        let partitionId: String
    }

    private let lock = NSLock()
    private let storageDir: URL?
    private let stateFileURL: URL?
    public let boundaries: BoundaryRegistry

    private static let maxCompletedCoverageKeys = 256
    private var records: [String: RecordEnvelope] = [:]
    // An empty set still names a partition whose journal must be read.
    private var recovery: [String: Set<String>] = [:]
    private var completedCoverageKeys: [String: CoverageRecord] = [:]
    private var completedCoverageOrder: [String] = []
    private var outbox: [PendingMutation] = []
    private var quarantinedBatches: [QuarantinedOutboxBatch] = []
    private var conflicts: [PendingConflict] = []
    private var meta = OfflineSyncMetadata()
    private var identityLocked: Bool = false
    private var authTransitionInProgress: Bool = false
    private var hadPersistedDataOnInit: Bool = false
    private var _authGeneration: UInt64 = 1

    public init(
        storageDir: URL? = nil,
        boundaries: BoundaryRegistry = .autoRegistry(),
        expectedIdentity: OfflineIdentityBinding? = nil
    ) throws {
        self.storageDir = storageDir
        self.boundaries = boundaries
        if let dir = storageDir {
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            let file = dir.appendingPathComponent("zdb_offline_state.json")
            self.stateFileURL = file
            if FileManager.default.fileExists(atPath: file.path) {
                let data = try Data(contentsOf: file)
                let decoded = try JSONDecoder().decode(PersistedSnapshot.self, from: data)
                self.records = decoded.records
                self.outbox = decoded.outbox
                self.meta = decoded.meta
                self.quarantinedBatches = decoded.quarantinedOutbox
                self.conflicts = decoded.pendingConflicts
                self.recovery = decoded.recovery
                self.hadPersistedDataOnInit = !decoded.records.isEmpty || !decoded.outbox.isEmpty || !decoded.pendingConflicts.isEmpty || !decoded.recovery.isEmpty
            }
        } else {
            self.stateFileURL = nil
        }

        let persisted = self.meta.identity?.isBound == true ? self.meta.identity : nil
        let expected = expectedIdentity?.isBound == true ? expectedIdentity : nil

        if let p = persisted {
            if let e = expected {
                if p == e {
                    self.identityLocked = false
                } else if p.conflicts(with: e) {
                    try isolateForIdentityMismatchLocked(previous: p, next: e)
                } else {
                    self.identityLocked = true
                }
            } else {
                // Persisted store is bound to an identity, but caller did not supply matching identity yet
                self.identityLocked = true
            }
        } else if let e = expected {
            if self.hadPersistedDataOnInit {
                try isolateForIdentityMismatchLocked(previous: nil, next: e)
            } else {
                self.meta.identity = e
                self.identityLocked = false
                try persistLocked()
            }
        }
    }

    private func persistLocked() throws {
        guard let file = stateFileURL else { return }
        let snap = PersistedSnapshot(
            records: records,
            outbox: outbox,
            meta: meta,
            quarantinedOutbox: quarantinedBatches,
            pendingConflicts: conflicts,
            recovery: recovery
        )
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let data = try encoder.encode(snap)
        try data.write(to: file, options: [.atomic])
    }

    private var isLockedLocked: Bool {
        identityLocked || authTransitionInProgress
    }

    @discardableResult
    private func advanceAuthGenerationLocked() -> UInt64 {
        _authGeneration &+= 1
        if _authGeneration == 0 {
            _authGeneration = 1
        }
        return _authGeneration
    }

    private func isSessionCurrentLocked(_ session: OfflineSessionToken) -> Bool {
        guard !isLockedLocked, _authGeneration == session.authGeneration else {
            return false
        }
        let currentId = meta.identity?.isBound == true ? meta.identity : nil
        let expectedId = session.identity?.isBound == true ? session.identity : nil
        return currentId == expectedId
    }

    private func assertGenerationLocked(_ expectedGeneration: UInt64?) throws {
        if authTransitionInProgress {
            throw ZdbError(
                code: .permissionDenied,
                message: "Offline store authentication transition is in progress; refusing offline store mutation"
            )
        }
        if let expectedGen = expectedGeneration {
            if identityLocked || _authGeneration != expectedGen {
                throw ZdbError(
                    code: .permissionDenied,
                    message: "Stale auth generation (\(expectedGen) != \(_authGeneration)); refusing offline store mutation"
                )
            }
        }
        if identityLocked {
            throw ZdbError(
                code: .permissionDenied,
                message: "Offline store identity is locked; authenticate before mutating offline store"
            )
        }
    }

    public var authGeneration: UInt64 {
        lock.lock()
        defer { lock.unlock() }
        return _authGeneration
    }

    @discardableResult
    public func advanceAuthGeneration() -> UInt64 {
        lock.lock()
        defer { lock.unlock() }
        return advanceAuthGenerationLocked()
    }

    /// Atomically advances `authGeneration` AND locks the store before `transport.authenticate()` starts.
    /// While in flight, all cached reads, offline writes, outbox peeks/drains, and session acquisitions
    /// fail closed until `reconcileAuthenticatedIdentity()` verifies and reconciles the new identity.
    @discardableResult
    public func beginAuthTransition() -> UInt64 {
        lock.lock()
        defer { lock.unlock() }
        authTransitionInProgress = true
        return advanceAuthGenerationLocked()
    }

    /// Marks an in-flight auth transition as failed without unlocking the store.
    /// Because `transport.authenticate()` may have already mutated or invalidated the server-side
    /// session before failing, the store remains locked (`identityLocked = true`) until a subsequent
    /// `authenticate()` succeeds and reconciles identity.
    public func failAuthTransition(expectedTransitionGeneration: UInt64) {
        lock.lock()
        defer { lock.unlock() }
        if _authGeneration == expectedTransitionGeneration {
            authTransitionInProgress = false
            identityLocked = true
        }
    }

    public func captureSession() -> OfflineSessionToken {
        lock.lock()
        defer { lock.unlock() }
        let currentId = meta.identity?.isBound == true ? meta.identity : nil
        return OfflineSessionToken(authGeneration: _authGeneration, identity: currentId)
    }

    public func requireUnlockedSession(_ operation: String) throws -> OfflineSessionToken {
        lock.lock()
        defer { lock.unlock() }
        if authTransitionInProgress {
            throw ZdbError(
                code: .permissionDenied,
                message: "Offline store authentication transition is in progress; wait for authenticate() before \(operation)"
            )
        }
        if identityLocked {
            throw ZdbError(
                code: .permissionDenied,
                message: "Offline store identity is locked; authenticate before \(operation)"
            )
        }
        let currentId = meta.identity?.isBound == true ? meta.identity : nil
        return OfflineSessionToken(authGeneration: _authGeneration, identity: currentId)
    }

    public func isSessionCurrent(_ session: OfflineSessionToken) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return isSessionCurrentLocked(session)
    }

    public func assertSessionCurrent(_ session: OfflineSessionToken, operation: String) throws {
        lock.lock()
        defer { lock.unlock() }
        if !isSessionCurrentLocked(session) {
            throw ZdbError(
                code: .permissionDenied,
                message: "Offline store session identity changed during \(operation); discarding stale completion"
            )
        }
    }

    private func clearCompletedCoverageLocked() {
        completedCoverageKeys.removeAll()
        completedCoverageOrder.removeAll()
    }

    private func isolateForIdentityMismatchLocked(
        previous: OfflineIdentityBinding?,
        next: OfflineIdentityBinding?
    ) throws {
        _ = advanceAuthGenerationLocked()
        if !outbox.isEmpty {
            quarantinedBatches.append(QuarantinedOutboxBatch(
                previousIdentity: previous,
                newIdentity: next,
                entries: outbox
            ))
            outbox.removeAll()
        }
        records.removeAll()
        recovery.removeAll()
        clearCompletedCoverageLocked()
        conflicts.removeAll()
        meta.partitionRevisions.removeAll()
        meta.partitionCheckpoints.removeAll()
        meta.databaseEpoch = 0
        meta.securityVersion = 0
        meta.identity = next?.isBound == true ? next : nil
        hadPersistedDataOnInit = false
        try persistLocked()
        identityLocked = false
        authTransitionInProgress = false
    }

    public var isIdentityLocked: Bool {
        lock.lock()
        defer { lock.unlock() }
        return isLockedLocked
    }

    public var isAuthTransitionInProgress: Bool {
        lock.lock()
        defer { lock.unlock() }
        return authTransitionInProgress
    }

    public func boundIdentity() -> OfflineIdentityBinding? {
        lock.lock()
        defer { lock.unlock() }
        return meta.identity
    }

    public func quarantinedOutbox() -> [QuarantinedOutboxBatch] {
        lock.lock()
        defer { lock.unlock() }
        return quarantinedBatches
    }

    /// Verifies or binds the store against an authenticated identity.
    /// Returns `true` if a mismatch was detected and prior cache/outbox were isolated.
    @discardableResult
    public func reconcileAuthenticatedIdentity(
        _ authResp: AuthResp,
        endpoint: String = "",
        database: String = "",
        baseIdentity: OfflineIdentityBinding? = nil,
        token: String? = nil,
        expectedTransitionGeneration: UInt64? = nil
    ) throws -> Bool {
        lock.lock()
        defer { lock.unlock() }

        if let expectedGen = expectedTransitionGeneration, _authGeneration != expectedGen {
            throw ZdbError(
                code: .permissionDenied,
                message: "Concurrent identity transition superseded reconcileAuthenticatedIdentity"
            )
        }
        _ = advanceAuthGenerationLocked()
        do {
            let persisted = meta.identity?.isBound == true ? meta.identity : nil
            guard authResp.authenticated else {
                authTransitionInProgress = false
                identityLocked = true
                throw ZdbError(code: .permissionDenied, message: "Authentication failed; refusing access to offline store")
            }

            let derived = OfflineIdentityBinding.derive(
                endpoint: endpoint,
                database: database,
                base: baseIdentity,
                token: token,
                authResp: authResp
            )

            if persisted == nil {
                if hadPersistedDataOnInit {
                    try isolateForIdentityMismatchLocked(previous: nil, next: derived.isBound ? derived : nil)
                    return true
                }
                meta.identity = derived.isBound ? derived : nil
                try persistLocked()
                identityLocked = false
                authTransitionInProgress = false
                return false
            }

            if persisted == derived {
                identityLocked = false
                authTransitionInProgress = false
                return false
            }

            if !hadPersistedDataOnInit && !persisted!.conflicts(with: derived) {
                meta.identity = derived.isBound ? derived : nil
                try persistLocked()
                identityLocked = false
                authTransitionInProgress = false
                return false
            }

            try isolateForIdentityMismatchLocked(previous: persisted, next: derived.isBound ? derived : nil)
            return true
        } catch {
            authTransitionInProgress = false
            identityLocked = true
            throw error
        }
    }

    // MARK: - Metadata & Epoch Reset

    public func metadata() -> OfflineSyncMetadata {
        lock.lock()
        defer { lock.unlock() }
        return meta
    }

    internal func recoveryPartitions() -> Set<String> {
        lock.lock()
        defer { lock.unlock() }
        return Set(recovery.keys)
    }

    // The new epoch and the exact paths to recover are one snapshot.
    // No payload, checkpoint or query coverage crosses an epoch boundary.
    private func startRecoveryLocked(_ extra: Set<String> = []) {
        let ids = Set(meta.partitionRevisions.keys).union(meta.partitionCheckpoints.keys).union(extra)
        for id in ids where !id.isEmpty && recovery[id] == nil { recovery[id] = [] }
        for row in records.values where !row.deleted && !row.partitionId.isEmpty {
            recovery[row.partitionId, default: []].insert(row.path)
        }
        records.removeAll()
        clearCompletedCoverageLocked()
        meta.partitionRevisions.removeAll()
        meta.partitionCheckpoints.removeAll()
    }

    internal func resetForReconnect(epoch: UInt64, targets: Set<String>, expectedGeneration: UInt64) throws {
        lock.lock()
        defer { lock.unlock() }
        try assertGenerationLocked(expectedGeneration)
        startRecoveryLocked(targets)
        meta.databaseEpoch = epoch
        try persistLocked()
    }

    /// Returns true if an epoch change was detected and the cache was reset.
    @discardableResult
    public func checkAndResetOnEpochChange(_ serverEpoch: UInt64, expectedGeneration: UInt64? = nil) throws -> Bool {
        lock.lock()
        defer { lock.unlock() }
        try assertGenerationLocked(expectedGeneration)
        if meta.databaseEpoch != 0 && serverEpoch != 0 && meta.databaseEpoch != serverEpoch {
            startRecoveryLocked()
            meta.databaseEpoch = serverEpoch
            try persistLocked()
            return true
        }
        if meta.databaseEpoch == 0 && serverEpoch != 0 {
            meta.databaseEpoch = serverEpoch
            try persistLocked()
        }
        return false
    }

    public func resetCache(newEpoch: UInt64? = nil, expectedGeneration: UInt64? = nil) throws {
        lock.lock()
        defer { lock.unlock() }
        try assertGenerationLocked(expectedGeneration)
        recovery.removeAll()
        records.removeAll()
        clearCompletedCoverageLocked()
        meta.partitionRevisions.removeAll()
        meta.partitionCheckpoints.removeAll()
        if let e = newEpoch {
            meta.databaseEpoch = e
        }
        try persistLocked()
    }

    /// Clears cached records for `partitionId`, resets its revision cursor, and returns the previously cached paths.
    @discardableResult
    public func resetPartitionCache(_ partitionId: String, expectedGeneration: UInt64? = nil) throws -> [String] {
        lock.lock()
        defer { lock.unlock() }
        try assertGenerationLocked(expectedGeneration)
        var clearedPaths: [String] = []
        for (path, env) in records where env.partitionId == partitionId {
            clearedPaths.append(path)
        }
        for path in clearedPaths {
            records.removeValue(forKey: path)
        }
        completedCoverageKeys = completedCoverageKeys.filter { !$0.value.partitionId.isEmpty && $0.value.partitionId != partitionId }
        completedCoverageOrder.removeAll { completedCoverageKeys[$0] == nil }
        meta.partitionRevisions.removeValue(forKey: partitionId)
        meta.partitionCheckpoints.removeValue(forKey: partitionId)
        try persistLocked()
        return clearedPaths.sorted()
    }

    // The network phase holds no store lock. Compare this partition again at
    // publication so a concurrent pull, local read or auth change wins the race.
    internal struct PartitionRefresh: Sendable {
        let partitionId: String
        let epoch: UInt64
        let securityVersion: UInt64
        let revision: UInt64?
        let checkpoint: PartitionJournalCheckpoint?
        let records: [String: RecordEnvelope]
        let retryPaths: Set<String>?
    }

    internal func beginPartitionRefresh(_ id: String, expectedGeneration: UInt64) throws -> PartitionRefresh {
        lock.lock()
        defer { lock.unlock() }
        try assertGenerationLocked(expectedGeneration)
        return PartitionRefresh(
            partitionId: id, epoch: meta.databaseEpoch, securityVersion: meta.securityVersion,
            revision: meta.partitionRevisions[id], checkpoint: meta.partitionCheckpoints[id],
            records: records.filter { $0.value.partitionId == id },
            retryPaths: recovery[id]
        )
    }

    internal func commitPartitionRefresh(
        _ seed: PartitionRefresh,
        replacements: [String: RecordEnvelope],
        epoch: UInt64,
        revision: UInt64,
        coverage: [(QueryRequest, UInt64)],
        expectedGeneration: UInt64
    ) throws -> Bool {
        lock.lock()
        defer { lock.unlock() }
        try assertGenerationLocked(expectedGeneration)
        let id = seed.partitionId
        guard meta.databaseEpoch == seed.epoch, seed.epoch == 0 || epoch == seed.epoch,
              meta.securityVersion == seed.securityVersion,
              meta.partitionRevisions[id] == seed.revision,
              meta.partitionCheckpoints[id] == seed.checkpoint, recovery[id] == seed.retryPaths,
              records.filter({ $0.value.partitionId == id }) == seed.records,
              replacements.allSatisfy({ row in
                  row.value.partitionId == id && row.key == row.value.path &&
                      (records[row.key] == nil || seed.records[row.key] != nil)
              }) else {
            return false
        }

        let previousRecords = records
        let previousMeta = meta
        // The retained cursor may replay a split revision. Preserve its
        // per-record deletion floor and reject an older staged row.
        if seed.epoch == epoch {
            for (path, prior) in seed.records where prior.deleted {
                if let replacement = replacements[path], replacement.revision <= prior.revision { return false }
            }
        }
        for (path, prior) in seed.records where seed.epoch != epoch || !prior.deleted {
            records.removeValue(forKey: path)
        }
        meta.databaseEpoch = epoch
        // Earlier pulls have already applied this checkpoint. Never
        // lose a split revision's ordinal to a masked empty page.
        let previous = seed.checkpoint ?? (seed.retryPaths == nil ? seed.revision.map { PartitionJournalCheckpoint(revision: $0) } : nil)
        if seed.epoch == epoch, let previous, previous.revision >= revision {
            meta.partitionCheckpoints[id] = previous
            meta.partitionRevisions[id] = previous.revision
        } else {
            meta.partitionCheckpoints[id] = PartitionJournalCheckpoint(revision: revision)
            meta.partitionRevisions[id] = revision
        }
        for record in replacements.values { putEnvelopeLocked(record) }
        recovery.removeValue(forKey: id)
        do {
            try persistLocked()
        } catch {
            recovery[id] = seed.retryPaths
            records = previousRecords
            meta = previousMeta
            throw error
        }

        // Coverage is memory-only. Publish it only after the atomic disk write.
        completedCoverageKeys = completedCoverageKeys.filter { !$0.value.partitionId.isEmpty && $0.value.partitionId != id }
        completedCoverageOrder.removeAll { completedCoverageKeys[$0] == nil }
        for (request, snapshot) in coverage {
            markCoverageLocked(req: request, snapshotRevision: snapshot, partitionIdHint: id)
        }
        return true
    }

    public func setPartitionRevision(
        _ partitionId: String,
        revision: UInt64,
        databaseEpoch: UInt64? = nil,
        expectedGeneration: UInt64? = nil
    ) throws {
        lock.lock()
        defer { lock.unlock() }
        try assertGenerationLocked(expectedGeneration)
        if let e = databaseEpoch, e != 0 {
            meta.databaseEpoch = e
        }
        let prev = meta.partitionRevisions[partitionId] ?? 0
        if revision > prev {
            meta.partitionRevisions[partitionId] = revision
        }
        let candidate = PartitionJournalCheckpoint(revision: revision, ordinal: nil)
        if Self.isCheckpointAhead(candidate, of: meta.partitionCheckpoints[partitionId]) {
            meta.partitionCheckpoints[partitionId] = candidate
        }
        try persistLocked()
    }

    public func partitionCheckpoint(for partitionId: String) -> PartitionJournalCheckpoint {
        lock.lock()
        defer { lock.unlock() }
        if let cp = meta.partitionCheckpoints[partitionId] {
            return cp
        }
        let revision = recovery[partitionId] == nil ? meta.partitionRevisions[partitionId] ?? 0 : 0
        return PartitionJournalCheckpoint(revision: revision, ordinal: nil)
    }

    internal static func isCheckpointAhead(
        _ candidate: PartitionJournalCheckpoint,
        of prev: PartitionJournalCheckpoint?
    ) -> Bool {
        guard let prev = prev else { return true }
        if candidate.revision > prev.revision { return true }
        if candidate.revision < prev.revision { return false }
        if prev.ordinal == nil { return false }
        if candidate.ordinal == nil { return true }
        return candidate.ordinal! > prev.ordinal!
    }

    public func resolvePartitionId(for path: String) -> String? {
        if let res = boundaries.resolve(path) {
            return res.partitionId
        }
        if let pid = boundaries.resolveCollectionPartition(path) {
            return pid
        }
        lock.lock()
        defer { lock.unlock() }
        if let p = findParentRecordPathLocked(path: path, records: records) {
            let pid = records[p]?.partitionId
            return (pid?.isEmpty == false) ? pid : nil
        }
        return nil
    }

    // MARK: - Outbox Operations

    public func enqueueMutation(_ mutation: PendingMutation, expectedGeneration: UInt64? = nil) throws {
        lock.lock()
        defer { lock.unlock() }
        if isLockedLocked {
            throw ZdbError(code: .permissionDenied, message: "Offline store identity is locked; authenticate before mutating")
        }
        try assertGenerationLocked(expectedGeneration)
        if !outbox.contains(where: { $0.clientId == mutation.clientId && $0.mutationId == mutation.mutationId }) {
            outbox.append(mutation)
            try persistLocked()
        }
    }

    public func pendingOutbox() -> [PendingMutation] {
        lock.lock()
        defer { lock.unlock() }
        if isLockedLocked { return [] }
        return outbox
    }

    public func pendingCount() -> Int {
        lock.lock()
        defer { lock.unlock() }
        if isLockedLocked { return 0 }
        return outbox.count
    }

    public func removeOutboxMutation(
        clientId: String,
        mutationId: String,
        expectedGeneration: UInt64? = nil
    ) throws {
        lock.lock()
        defer { lock.unlock() }
        if isLockedLocked {
            throw ZdbError(code: .permissionDenied, message: "Offline store identity is locked")
        }
        try assertGenerationLocked(expectedGeneration)
        let before = outbox.count
        outbox.removeAll { $0.clientId == clientId && $0.mutationId == mutationId }
        if outbox.count != before {
            try persistLocked()
        }
    }

    /// Moves an unresolved conflicted/rejected mutation out of the active FIFO outbox into a
    /// durable conflict list accessible via `pendingConflicts()`, instead of silently discarding it.
    public func recordConflict(_ conflict: PendingConflict, expectedGeneration: UInt64? = nil) throws {
        lock.lock()
        defer { lock.unlock() }
        if isLockedLocked {
            throw ZdbError(code: .permissionDenied, message: "Offline store identity is locked")
        }
        try assertGenerationLocked(expectedGeneration)
        outbox.removeAll {
            $0.clientId == conflict.mutation.clientId && $0.mutationId == conflict.mutation.mutationId
        }
        if !conflicts.contains(where: {
            $0.mutation.clientId == conflict.mutation.clientId &&
            $0.mutation.mutationId == conflict.mutation.mutationId
        }) {
            conflicts.append(conflict)
        }
        try persistLocked()
    }

    public func pendingConflicts() -> [PendingConflict] {
        lock.lock()
        defer { lock.unlock() }
        if isLockedLocked { return [] }
        return conflicts
    }

    public func removePendingConflict(
        clientId: String,
        mutationId: String,
        expectedGeneration: UInt64? = nil
    ) throws {
        lock.lock()
        defer { lock.unlock() }
        if isLockedLocked {
            throw ZdbError(code: .permissionDenied, message: "Offline store identity is locked")
        }
        try assertGenerationLocked(expectedGeneration)
        let before = conflicts.count
        conflicts.removeAll { $0.mutation.clientId == clientId && $0.mutation.mutationId == mutationId }
        if conflicts.count != before {
            try persistLocked()
        }
    }

    public func clearPendingConflicts(expectedGeneration: UInt64? = nil) throws {
        lock.lock()
        defer { lock.unlock() }
        if isLockedLocked {
            throw ZdbError(code: .permissionDenied, message: "Offline store identity is locked")
        }
        try assertGenerationLocked(expectedGeneration)
        if !conflicts.isEmpty {
            conflicts.removeAll()
            try persistLocked()
        }
    }

    public func hasPendingWrites(at path: String) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        if isLockedLocked { return false }
        let targetBoundary = boundaries.resolve(path)?.boundaryPath ?? path
        return outbox.contains { mut in
            let mutBoundary = boundaries.resolve(mut.path)?.boundaryPath ?? mut.path
            return mut.path == path
                || mutBoundary == targetBoundary
                || Self.isPrefix(mut.path, of: path)
                || Self.isPrefix(path, of: mut.path)
        }
    }

    // MARK: - Cache Operations

    public func putRecord(
        _ envelope: RecordEnvelope,
        databaseEpoch: UInt64? = nil,
        expectedGeneration: UInt64? = nil
    ) throws {
        lock.lock()
        defer { lock.unlock() }
        try assertGenerationLocked(expectedGeneration)
        try updateEpochLocked(databaseEpoch)
        putEnvelopeLocked(envelope)
        try persistLocked()
    }

    public func putRecords(
        _ envelopes: [RecordEnvelope],
        databaseEpoch: UInt64? = nil,
        expectedGeneration: UInt64? = nil
    ) throws {
        lock.lock()
        defer { lock.unlock() }
        try assertGenerationLocked(expectedGeneration)
        try updateEpochLocked(databaseEpoch)
        for envelope in envelopes {
            putEnvelopeLocked(envelope)
        }
        try persistLocked()
    }

    /// Evicts or tombstones a cached record/subpath when the server reports `.absent`.
    public func markAbsentFromServer(
        path: String,
        revision: UInt64,
        databaseEpoch: UInt64? = nil,
        expectedGeneration: UInt64? = nil
    ) throws {
        lock.lock()
        defer { lock.unlock() }
        try assertGenerationLocked(expectedGeneration)
        try updateEpochLocked(databaseEpoch)
        if let resolved = boundaries.resolve(path) {
            if resolved.subpath.isEmpty {
                if let existing = records[resolved.boundaryPath] {
                    records[resolved.boundaryPath] = RecordEnvelope(
                        partitionId: existing.partitionId.isEmpty ? resolved.partitionId : existing.partitionId,
                        path: resolved.boundaryPath,
                        revision: max(existing.revision, revision),
                        generation: max(existing.generation, 1),
                        deleted: true,
                        payload: .absent
                    )
                }
            } else if let existing = records[resolved.boundaryPath], !existing.deleted {
                let updated = Self.applySubpathOp(
                    root: existing.payload,
                    segments: resolved.subpath.split(separator: "/").map(String.init),
                    op: .delete,
                    payload: .absent
                )
                records[resolved.boundaryPath] = RecordEnvelope(
                    partitionId: existing.partitionId,
                    path: existing.path,
                    revision: max(existing.revision, revision),
                    generation: existing.generation,
                    deleted: false,
                    payload: updated
                )
            }
        } else if let existing = records[path] {
            records[path] = RecordEnvelope(
                partitionId: existing.partitionId,
                path: path,
                revision: max(existing.revision, revision),
                generation: max(existing.generation, 1),
                deleted: true,
                payload: .absent
            )
        }
        try persistLocked()
    }

    private func updateEpochLocked(_ databaseEpoch: UInt64?) throws {
        if let e = databaseEpoch, meta.databaseEpoch != 0 && e != 0 && e != meta.databaseEpoch {
            startRecoveryLocked()
            meta.databaseEpoch = e
        } else if let e = databaseEpoch, e != 0 {
            meta.databaseEpoch = e
        }
    }

    private func putEnvelopeLocked(_ envelope: RecordEnvelope) {
        if envelope.deleted {
            let prevGen = records[envelope.path]?.generation ?? 0
            let gen = max(envelope.generation, max(prevGen, 1))
            records[envelope.path] = RecordEnvelope(
                partitionId: envelope.partitionId,
                path: envelope.path,
                revision: envelope.revision,
                generation: gen,
                deleted: true,
                payload: .absent
            )
        } else {
            records[envelope.path] = envelope
        }
        if !envelope.partitionId.isEmpty {
            let prevRev = meta.partitionRevisions[envelope.partitionId] ?? 0
            if envelope.revision > prevRev {
                meta.partitionRevisions[envelope.partitionId] = envelope.revision
            }
        }
    }

    public func applySyncPull(
        _ resp: SyncPullResp,
        partitionId: String,
        expectedGeneration: UInt64? = nil
    ) throws {
        lock.lock()
        defer { lock.unlock() }
        try assertGenerationLocked(expectedGeneration)
        if meta.databaseEpoch != 0 && resp.databaseEpoch != 0 && meta.databaseEpoch != resp.databaseEpoch {
            startRecoveryLocked()
        }
        if resp.databaseEpoch != 0 {
            meta.databaseEpoch = resp.databaseEpoch
        }
        if resp.securityVersion != 0 {
            meta.securityVersion = resp.securityVersion
        }
        for ev in resp.events {
            applyChangeEventLocked(ev)
        }
        // Only clear ordinal to nil when resp.lastOrdinal == nil (0xFFFFFFFF complete revision).
        let candidate = PartitionJournalCheckpoint(revision: resp.currentRevision, ordinal: resp.lastOrdinal)
        if Self.isCheckpointAhead(candidate, of: meta.partitionCheckpoints[partitionId]) {
            meta.partitionCheckpoints[partitionId] = candidate
        }
        let prev = meta.partitionRevisions[partitionId] ?? 0
        if resp.currentRevision > prev {
            meta.partitionRevisions[partitionId] = resp.currentRevision
        }
        let previous = recovery[partitionId]
        if !resp.hasMore && !resp.snapshotRequired { recovery.removeValue(forKey: partitionId) }
        do {
            try persistLocked()
        } catch {
            recovery[partitionId] = previous
            throw error
        }
    }

    public func applyChangeEvents(
        _ events: [ChangeEvent],
        databaseEpoch: UInt64? = nil,
        securityVersion: UInt64? = nil,
        expectedGeneration: UInt64? = nil
    ) throws {
        lock.lock()
        defer { lock.unlock() }
        try assertGenerationLocked(expectedGeneration)
        if let e = databaseEpoch, meta.databaseEpoch != 0 && e != 0 && e != meta.databaseEpoch {
            startRecoveryLocked()
        }
        if let e = databaseEpoch, e != 0 {
            meta.databaseEpoch = e
        }
        if let sv = securityVersion, sv != 0 {
            meta.securityVersion = sv
        }
        for ev in events {
            applyChangeEventLocked(ev)
        }
        try persistLocked()
    }

    private func applyChangeEventLocked(_ ev: ChangeEvent) {
        let existing = records[ev.recordPath]
        // A multi-read snapshot resumes at the earliest observation.
        if let existing, existing.revision > ev.revision { return }
        switch ev.op {
        case .delete:
            let keptGen = ev.generation ?? existing?.generation ?? 0
            records[ev.recordPath] = RecordEnvelope(
                partitionId: ev.partitionId,
                path: ev.recordPath,
                revision: ev.revision,
                generation: keptGen,
                deleted: true,
                payload: .absent
            )
        case .viewExit:
            // Record exited a filtered view only; NEVER tombstone/delete in shared offline cache.
            if !ev.afterOrDelta.isAbsent {
                records[ev.recordPath] = RecordEnvelope(
                    partitionId: ev.partitionId,
                    path: ev.recordPath,
                    revision: ev.revision,
                    generation: ev.generation ?? existing?.generation ?? 0,
                    deleted: false,
                    payload: ev.afterOrDelta
                )
            }
            return
        case .viewInvalidate:
            // Single-view invalidation hint; never mutate shared records or reset epoch.
            return
        case .insert, .update:
            let prior = existing?.generation ?? 0
            let newGen: UInt64
            if let generation = ev.generation {
                newGen = generation
            } else if ev.op == .insert, existing?.deleted == true {
                newGen = prior > 0 && prior < UInt64.max ? prior + 1 : 0
            } else {
                newGen = prior
            }
            // PartitionEngine emits the full post-mutation record payload in `afterOrDelta`.
            records[ev.recordPath] = RecordEnvelope(
                partitionId: ev.partitionId,
                path: ev.recordPath,
                revision: ev.revision,
                generation: newGen,
                deleted: false,
                payload: ev.afterOrDelta
            )
        }
        if !ev.partitionId.isEmpty {
            let prevRev = meta.partitionRevisions[ev.partitionId] ?? 0
            if ev.revision > prevRev {
                meta.partitionRevisions[ev.partitionId] = ev.revision
            }
        }
    }

    public func cachedRecord(at path: String) -> RecordEnvelope? {
        lock.lock()
        defer { lock.unlock() }
        if isLockedLocked { return nil }
        guard let rec = records[path], !rec.deleted else { return nil }
        return rec
    }

    public func cachedEnvelopeIncludingTombstone(at path: String) -> RecordEnvelope? {
        lock.lock()
        defer { lock.unlock() }
        if isLockedLocked { return nil }
        return records[path]
    }

    // MARK: - Optimistic Overlay Read & Query

    public func readWithOverlay(at path: String, includeRefs: [String] = []) -> ResultEnvelope<ZdbValue> {
        lock.lock()
        defer { lock.unlock() }
        if isLockedLocked {
            return ResultEnvelope(
                data: .absent,
                source: .cache,
                complete: false,
                pendingWrites: false,
                revision: 0,
                databaseEpoch: 0,
                includedRefs: []
            )
        }

        let overlaidRecords = buildOverlaidRecordsLocked(startingFrom: records)
        let resolvedEnv = resolveBoundaryEnvelopeLocked(path: path, records: overlaidRecords)
        let val = resolvePathValueLocked(path: path, records: overlaidRecords)
        let pending = hasPendingWritesLocked(at: path)
        let rev = resolvedEnv?.revision ?? maxRevisionLocked()
        let refs = (!val.isAbsent && !includeRefs.isEmpty)
            ? resolveIncludedRefsLocked(items: [RecordEnvelope(
                partitionId: resolvedEnv?.partitionId ?? "",
                path: resolvedEnv?.path ?? path,
                revision: rev,
                generation: resolvedEnv?.generation ?? 1,
                deleted: false,
                payload: val
            )], includeRefs: includeRefs, records: overlaidRecords)
            : []

        return ResultEnvelope(
            data: val,
            source: .cache,
            complete: !pending && includeRefs.isEmpty,
            pendingWrites: pending,
            revision: rev,
            databaseEpoch: meta.databaseEpoch,
            includedRefs: refs
        )
    }

    public func queryWithOverlay(_ req: QueryRequest) throws -> ResultEnvelope<[RecordEnvelope]> {
        if req.hybrid != nil {
            throw ZdbError(code: .invalidArgument, message: "Hybrid queries are not supported offline")
        }
        if req.vector != nil {
            throw ZdbError(code: .invalidArgument, message: "Vector queries are not supported offline")
        }
        if req.aggregate != nil {
            throw ZdbError(code: .invalidArgument, message: "Aggregate queries are not supported offline")
        }
        lock.lock()
        defer { lock.unlock() }
        if isLockedLocked {
            return ResultEnvelope(
                data: [],
                source: .cache,
                complete: false,
                pendingWrites: false,
                revision: 0,
                databaseEpoch: 0,
                includedRefs: []
            )
        }

        let overlaidRecords = buildOverlaidRecordsLocked(startingFrom: records)
        let rev = maxRevisionLocked()
        let eval = filterSortLimitRecordsWithGeo(
            overlaidRecords.values,
            req: req,
            databaseEpoch: meta.databaseEpoch,
            snapshotRevision: rev
        )
        let scopePath = req.collectionGroup?.scopePrefix ?? (req.collectionGroup != nil ? "/" : req.path)
        let pending = hasPendingWritesLocked(at: scopePath)
        let refs = req.includeRefs.isEmpty
            ? []
            : resolveIncludedRefsLocked(items: eval.items, includeRefs: req.includeRefs, records: overlaidRecords)

        return ResultEnvelope(
            data: eval.items,
            source: .cache,
            complete: false,
            pendingWrites: pending,
            revision: rev,
            databaseEpoch: meta.databaseEpoch,
            nextPageCursor: eval.nextPageCursor,
            includedRefs: refs,
            geoDistances: eval.geoDistances
        )
    }

    /// Evaluates matching count over local cache + pending outbox BEFORE `limit` truncation.
    public func countWithOverlay(_ req: QueryRequest) throws -> ResultEnvelope<UInt64> {
        if req.hybrid != nil {
            throw ZdbError(code: .invalidArgument, message: "Hybrid queries are not supported offline")
        }
        if req.vector != nil {
            throw ZdbError(code: .invalidArgument, message: "Vector queries are not supported offline")
        }
        if req.aggregate != nil {
            throw ZdbError(code: .invalidArgument, message: "Aggregate queries are not supported offline")
        }
        lock.lock()
        defer { lock.unlock() }
        if isLockedLocked {
            return ResultEnvelope(
                data: 0,
                source: .cache,
                complete: false,
                pendingWrites: false,
                revision: 0,
                databaseEpoch: 0
            )
        }

        let overlaidRecords = buildOverlaidRecordsLocked(startingFrom: records)
        let rev = maxRevisionLocked()
        let eval = filterSortLimitRecordsWithGeo(
            overlaidRecords.values,
            req: req,
            databaseEpoch: meta.databaseEpoch,
            snapshotRevision: rev,
            ignoreLimit: true
        )
        let scopePath = req.collectionGroup?.scopePrefix ?? (req.collectionGroup != nil ? "/" : req.path)
        let pending = hasPendingWritesLocked(at: scopePath)

        return ResultEnvelope(
            data: UInt64(eval.totalCount),
            source: .cache,
            complete: false,
            pendingWrites: pending,
            revision: rev,
            databaseEpoch: meta.databaseEpoch
        )
    }

    private func canonicalCoverageKey(_ req: QueryRequest) -> String? {
        if req.exactGet || req.collectionGroup != nil || req.pageCursor != nil { return nil }
        if req.hybrid != nil || req.vector != nil || req.aggregate != nil || req.fulltext != nil { return nil }
        let normalized = QueryRequest(
            path: req.path,
            shallow: req.shallow,
            depth: req.depth,
            filters: req.filters,
            orGroups: req.orGroups,
            geo: req.geo
        )
        return (try? WireCodec.encodeQueryReq(requestId: 0, req: normalized))?.base64EncodedString()
    }

    /// Records complete query coverage ONLY for full, un-truncated, non-`countOnly`,
    /// non-`collectionGroup`, non-projected collection queries.
    public func markQueryCoverageComplete(
        req: QueryRequest,
        snapshotRevision: UInt64,
        partitionIdHint: String? = nil,
        expectedGeneration: UInt64? = nil
    ) throws {
        lock.lock()
        defer { lock.unlock() }
        try assertGenerationLocked(expectedGeneration)
        markCoverageLocked(req: req, snapshotRevision: snapshotRevision, partitionIdHint: partitionIdHint)
    }

    private func markCoverageLocked(req: QueryRequest, snapshotRevision: UInt64, partitionIdHint: String?) {
        guard !req.countOnly && req.limit == nil && req.projection.isEmpty else { return }
        guard let key = canonicalCoverageKey(req) else { return }
        let pid = boundaries.resolveCollectionPartition(req.path) ?? partitionIdHint ?? ""
        if completedCoverageKeys[key] != nil {
            completedCoverageOrder.removeAll { $0 == key }
        } else if completedCoverageKeys.count >= Self.maxCompletedCoverageKeys {
            while completedCoverageKeys.count >= Self.maxCompletedCoverageKeys, !completedCoverageOrder.isEmpty {
                let oldest = completedCoverageOrder.removeFirst()
                completedCoverageKeys.removeValue(forKey: oldest)
            }
        }
        completedCoverageKeys[key] = CoverageRecord(snapshotRevision: snapshotRevision, partitionId: pid)
        completedCoverageOrder.append(key)
    }

    public func hasCompleteCoverage(_ req: QueryRequest, serverSnapshotRevision: UInt64 = 0) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        if isLockedLocked { return false }
        return hasCompleteCoverageLocked(req, serverSnapshotRevision: serverSnapshotRevision)
    }

    private func hasCompleteCoverageLocked(_ req: QueryRequest, serverSnapshotRevision: UInt64 = 0) -> Bool {
        guard let key = canonicalCoverageKey(req), let entry = completedCoverageKeys[key] else {
            return false
        }
        if serverSnapshotRevision > 0 && entry.snapshotRevision < serverSnapshotRevision {
            return false
        }
        return true
    }

    /// Computes overlaid count for an online `countOnly` query ONLY when:
    /// 1. The local store holds a complete, non-stale coverage baseline for `req`
    ///    (`hasCompleteCoverageLocked(req, serverSnapshotRevision:)`), AND
    /// 2. The un-overlaid local cache matches the authoritative server baseline
    ///    (`baseCount == serverCount`).
    /// Returns `nil` when local cache coverage is incomplete or stale so callers preserve
    /// the authoritative server count.
    public func countOverlayIfComplete(
        serverCount: UInt64,
        req: QueryRequest,
        serverSnapshotRevision: UInt64 = 0
    ) -> UInt64? {
        lock.lock()
        defer { lock.unlock() }
        if isLockedLocked { return nil }
        guard hasCompleteCoverageLocked(req, serverSnapshotRevision: serverSnapshotRevision) else {
            return nil
        }
        let baseEval = filterSortLimitRecordsWithGeo(
            records.values,
            req: req,
            databaseEpoch: meta.databaseEpoch,
            snapshotRevision: maxRevisionLocked(),
            ignoreLimit: true
        )
        guard UInt64(baseEval.totalCount) == serverCount else {
            return nil
        }
        let overlaid = buildOverlaidRecordsLocked(startingFrom: records)
        let overlaidEval = filterSortLimitRecordsWithGeo(
            overlaid.values,
            req: req,
            databaseEpoch: meta.databaseEpoch,
            snapshotRevision: maxRevisionLocked(),
            ignoreLimit: true
        )
        return UInt64(overlaidEval.totalCount)
    }

    /// Overlays pending outbox mutations on top of server-returned query results, recomputing
    /// aligned `geoDistances` when `req.geo` is set.
    public func overlayServerListWithGeo(
        _ serverItems: [RecordEnvelope],
        req: QueryRequest
    ) -> (items: [RecordEnvelope], geoDistances: [Float]) {
        lock.lock()
        defer { lock.unlock() }
        if isLockedLocked { return ([], []) }

        var base = records
        for item in serverItems {
            base[item.path] = item
        }
        let overlaid = buildOverlaidRecordsLocked(startingFrom: base)
        let eval = filterSortLimitRecordsWithGeo(
            overlaid.values,
            req: req,
            databaseEpoch: meta.databaseEpoch,
            snapshotRevision: maxRevisionLocked()
        )
        return (eval.items, eval.geoDistances)
    }

    /// Overlays pending outbox mutations on top of server-returned query results.
    public func overlayServerList(_ serverItems: [RecordEnvelope], req: QueryRequest) -> [RecordEnvelope] {
        overlayServerListWithGeo(serverItems, req: req).items
    }

    private struct LocalEvalResult {
        let totalCount: Int
        let items: [RecordEnvelope]
        let geoDistances: [Float]
        let nextPageCursor: PageCursor?
    }

    private static func compareUtf8(_ a: String, _ b: String) -> ComparisonResult {
        if a == b { return .orderedSame }
        return a.utf8.lexicographicallyPrecedes(b.utf8) ? .orderedAscending : .orderedDescending
    }

    private static func isAfterCursor(
        env: RecordEnvelope,
        geoDist: Double?,
        sortByGeoDistance: Bool,
        orderBy: [QueryOrderBy],
        pc: PageCursor
    ) -> Bool {
        if sortByGeoDistance {
            if pc.lastSortTuple.isEmpty {
                return compareUtf8(env.path, pc.lastPath) == .orderedDescending
            }
            guard let cDist = valueToFiniteDouble(pc.lastSortTuple[0]) else {
                return true
            }
            let d = geoDist ?? Double.greatestFiniteMagnitude
            if d > cDist { return true }
            if d < cDist { return false }
            return compareUtf8(env.path, pc.lastPath) == .orderedDescending
        }
        let len = min(orderBy.count, pc.lastSortTuple.count)
        for i in 0..<len {
            let ob = orderBy[i]
            let va: ZdbValue = (ob.field == "__path__")
                ? .string(env.path)
                : extractField(from: env.payload, fieldPath: ob.field)
            let vb = pc.lastSortTuple[i]
            let ord = ZdbValue.compare(va, vb)
            if ord != .orderedSame {
                return ob.direction == .asc ? (ord == .orderedDescending) : (ord == .orderedAscending)
            }
        }
        return compareUtf8(env.path, pc.lastPath) == .orderedDescending
    }

    private static let maxFulltextTokenBytes = 128

    /// UTF-8 byte tokenizer used for offline search.
    /// - Token bytes: ASCII alphanumeric (`a-z`, `A-Z`, `0-9`), `_`, or any byte `>= 0x80`.
    /// - Case folding: ASCII-only (`A-Z` -> `a-z`); non-ASCII bytes `>= 0x80` stay untouched.
    /// - Max token length: 128 UTF-8 bytes (bytes beyond 128 in the same token are truncated).
    internal static func tokenizeFulltext(_ text: String) -> [[UInt8]] {
        var tokens: [[UInt8]] = []
        var cur: [UInt8] = []
        cur.reserveCapacity(32)
        for c in text.utf8 {
            let isAlnum = (c >= 0x61 && c <= 0x7A)
                || (c >= 0x41 && c <= 0x5A)
                || (c >= 0x30 && c <= 0x39)
                || c == 0x5F
                || c >= 0x80
            if isAlnum {
                let lc: UInt8 = (c >= 0x41 && c <= 0x5A) ? (c + 32) : c
                if cur.count < maxFulltextTokenBytes {
                    cur.append(lc)
                }
            } else if !cur.isEmpty {
                tokens.append(cur)
                cur.removeAll(keepingCapacity: true)
            }
        }
        if !cur.isEmpty {
            tokens.append(cur)
        }
        return tokens
    }

    private static func collectValueTokens(from val: ZdbValue, into set: inout Set<[UInt8]>) {
        switch val {
        case .string(let s):
            for tok in tokenizeFulltext(s) {
                set.insert(tok)
            }
        case .array(let items):
            for item in items {
                collectValueTokens(from: item, into: &set)
            }
        case .object(let fields):
            for (_, v) in fields {
                collectValueTokens(from: v, into: &set)
            }
        default:
            break
        }
    }

    internal static func matchesFulltext(payload: ZdbValue, ft: FulltextQuery) -> Bool {
        let queryTokens = tokenizeFulltext(ft.query)
        guard !queryTokens.isEmpty else { return false }
        let targetVal = ft.field.isEmpty ? payload : extractField(from: payload, fieldPath: ft.field)
        guard !targetVal.isAbsent else { return false }
        var docTokens = Set<[UInt8]>()
        collectValueTokens(from: targetVal, into: &docTokens)
        guard !docTokens.isEmpty else { return false }
        return queryTokens.allSatisfy { docTokens.contains($0) }
    }

    private func filterSortLimitRecordsWithGeo<S: Sequence>(
        _ items: S,
        req: QueryRequest,
        databaseEpoch: UInt64 = 0,
        snapshotRevision: UInt64 = 0,
        ignoreLimit: Bool = false
    ) -> LocalEvalResult where S.Element == RecordEnvelope {
        var candidates: [(env: RecordEnvelope, geoDist: Double?)] = []
        for env in items where !env.deleted {
            if let cg = req.collectionGroup {
                if !matchesCollectionGroupPath(cg, recordPath: env.path) { continue }
            } else {
                if !Self.matchesCollectionScope(recordPath: env.path, queryPath: req.path, shallow: req.shallow, depth: req.depth) {
                    continue
                }
            }
            if !Self.matchesFilters(env: env, filters: req.filters) { continue }
            if !req.orGroups.isEmpty {
                let anyOrMatched = req.orGroups.contains { grp in
                    Self.matchesFilters(env: env, filters: grp)
                }
                if !anyOrMatched { continue }
            }
            if let ft = req.fulltext {
                if !Self.matchesFulltext(payload: env.payload, ft: ft) { continue }
            }
            var geoDist: Double? = nil
            if let gq = req.geo {
                let fval = Self.extractField(from: env.payload, fieldPath: gq.field)
                guard let pt = Self.extractGeoPoint(from: fval) else { continue }
                switch gq.kind {
                case .near:
                    guard let gn = gq.near else { continue }
                    let d = Self.haversineMeters(lat1: gn.lat, lng1: gn.lng, lat2: pt.lat, lng2: pt.lng)
                    if d > gn.radiusMeters { continue }
                    geoDist = d
                case .withinBox:
                    guard let gb = gq.box else { continue }
                    if !Self.pointInGeoBox(lat: pt.lat, lng: pt.lng, box: gb) { continue }
                }
            }
            candidates.append((env, geoDist))
        }

        let sortByGeoDistance = (req.geo?.kind == .near && req.orderBy.isEmpty)
        if let pc = req.pageCursor {
            candidates = candidates.filter { cand in
                Self.isAfterCursor(
                    env: cand.env,
                    geoDist: cand.geoDist,
                    sortByGeoDistance: sortByGeoDistance,
                    orderBy: req.orderBy,
                    pc: pc
                )
            }
        }

        let totalCount = candidates.count
        if ignoreLimit || req.countOnly {
            return LocalEvalResult(totalCount: totalCount, items: [], geoDistances: [], nextPageCursor: nil)
        }

        candidates.sort { a, b in
            if sortByGeoDistance {
                let da = a.geoDist ?? Double.greatestFiniteMagnitude
                let db = b.geoDist ?? Double.greatestFiniteMagnitude
                if da != db { return da < db }
                return Self.compareUtf8(a.env.path, b.env.path) == .orderedAscending
            }
            for ob in req.orderBy {
                let va: ZdbValue = (ob.field == "__path__")
                    ? .string(a.env.path)
                    : Self.extractField(from: a.env.payload, fieldPath: ob.field)
                let vb: ZdbValue = (ob.field == "__path__")
                    ? .string(b.env.path)
                    : Self.extractField(from: b.env.payload, fieldPath: ob.field)
                let ord = ZdbValue.compare(va, vb)
                if ord != .orderedSame {
                    return ob.direction == .asc ? (ord == .orderedAscending) : (ord == .orderedDescending)
                }
            }
            return Self.compareUtf8(a.env.path, b.env.path) == .orderedAscending
        }

        let hasMore: Bool
        if let limit = req.limit, candidates.count > Int(limit) {
            hasMore = true
            candidates = Array(candidates.prefix(Int(limit)))
        } else {
            hasMore = false
        }

        var nextCursor: PageCursor? = nil
        if hasMore, let last = candidates.last {
            let tuple: [ZdbValue]
            if sortByGeoDistance, let d = last.geoDist {
                tuple = [.float64(d)]
            } else {
                tuple = req.orderBy.map { ob in
                    (ob.field == "__path__")
                        ? .string(last.env.path)
                        : Self.extractField(from: last.env.payload, fieldPath: ob.field)
                }
            }
            nextCursor = PageCursor(
                databaseEpoch: req.pageCursor?.databaseEpoch ?? databaseEpoch,
                queryHash: 0,
                securityVersion: req.pageCursor?.securityVersion ?? 0,
                snapshotRevision: snapshotRevision > 0 ? snapshotRevision : last.env.revision,
                lastSortTuple: tuple,
                lastPath: last.env.path
            )
        }

        let outItems = candidates.map { $0.env }
        let outDists: [Float] = (req.geo?.kind == .near) ? candidates.compactMap { $0.geoDist.map(Float.init) } : []
        return LocalEvalResult(totalCount: totalCount, items: outItems, geoDistances: outDists, nextPageCursor: nextCursor)
    }

    internal func matchesCollectionGroupPath(_ cg: CollectionGroupSpec, recordPath: String) -> Bool {
        guard ZdbPath.isValid(recordPath), recordPath != "/" else { return false }
        let segs = recordPath.dropFirst().split(separator: "/").map(String.init)
        guard segs.count >= 2 else { return false }
        // Direct parent basename must equal collectionId (and parent is non-root since segs.count >= 2)
        guard segs[segs.count - 2] == cg.collectionId else { return false }
        guard boundaries.isRecordBoundary(recordPath) else { return false }
        if let sp = cg.scopePrefix, sp != "/" {
            guard Self.isPrefix(sp, of: recordPath), recordPath != sp else { return false }
        }
        let d = UInt16(segs.count)
        if let minD = cg.minDepth, d < minD { return false }
        if let maxD = cg.maxDepth, d > maxD { return false }
        return true
    }

    private func resolveIncludedRefsLocked(
        items: [RecordEnvelope],
        includeRefs: [String],
        records: [String: RecordEnvelope]
    ) -> [RefResult] {
        var seen = Set<String>()
        var targetPaths: [String] = []
        for item in items where !item.deleted {
            for refField in includeRefs {
                let v = Self.extractField(from: item.payload, fieldPath: refField)
                if case .reference(let targetPath) = v {
                    if seen.insert(targetPath).inserted {
                        targetPaths.append(targetPath)
                    }
                }
            }
        }
        targetPaths.sort()

        return targetPaths.map { targetPath in
            if let resolved = boundaries.resolve(targetPath),
               let env = records[resolved.boundaryPath],
               !env.deleted {
                if resolved.subpath.isEmpty {
                    return RefResult(path: targetPath, status: .ok, record: env)
                }
                let projected = Self.extractField(
                    from: env.payload,
                    fieldPath: resolved.subpath.replacingOccurrences(of: "/", with: ".")
                )
                if !projected.isAbsent {
                    return RefResult(
                        path: targetPath,
                        status: .ok,
                        record: RecordEnvelope(
                            partitionId: env.partitionId,
                            path: targetPath,
                            revision: env.revision,
                            generation: env.generation,
                            deleted: false,
                            payload: projected
                        )
                    )
                }
            } else if let env = records[targetPath], !env.deleted {
                return RefResult(path: targetPath, status: .ok, record: env)
            }
            return RefResult(path: targetPath, status: .notFound, record: nil)
        }
    }

    private func hasPendingWritesLocked(at path: String) -> Bool {
        let targetBoundary = boundaries.resolve(path)?.boundaryPath ?? path
        return outbox.contains { mut in
            let mutBoundary = boundaries.resolve(mut.path)?.boundaryPath ?? mut.path
            return mut.path == path
                || mutBoundary == targetBoundary
                || Self.isPrefix(mut.path, of: path)
                || Self.isPrefix(path, of: mut.path)
        }
    }

    private func maxRevisionLocked() -> UInt64 {
        meta.partitionRevisions.values.max() ?? 0
    }

    private func buildOverlaidRecordsLocked(startingFrom base: [String: RecordEnvelope]) -> [String: RecordEnvelope] {
        var overlaid = base
        for mut in outbox {
            applyMutationToOverlayLocked(mut, records: &overlaid)
        }
        return overlaid
    }

    private func applyMutationToOverlayLocked(_ mut: PendingMutation, records: inout [String: RecordEnvelope]) {
        let resolved = boundaries.resolve(mut.path)
        let boundaryPath: String
        let subpathSegs: [String]
        let partitionId: String

        if let res = resolved {
            boundaryPath = res.boundaryPath
            subpathSegs = res.subpath.isEmpty ? [] : res.subpath.split(separator: "/").map(String.init)
            partitionId = res.partitionId
        } else if let parentPath = findParentRecordPathLocked(path: mut.path, records: records), parentPath != mut.path {
            boundaryPath = parentPath
            let rel = String(mut.path.dropFirst(parentPath.count + 1))
            subpathSegs = rel.split(separator: "/").map(String.init)
            partitionId = records[parentPath]?.partitionId ?? ""
        } else {
            boundaryPath = mut.path
            subpathSegs = []
            partitionId = ""
        }

        let isBoundary = subpathSegs.isEmpty
        let existing = records[boundaryPath]
        let prevLive = (existing != nil && !existing!.deleted)
        let prevPayload = prevLive ? existing!.payload : .object([:])

        // Enforce generation preconditions (matching PartitionEngine)
        if mut.op != .compareAndSet, let expectedGen = mut.recordGeneration {
            if expectedGen == 0 {
                if prevLive { return }
            } else {
                guard let ex = existing, !ex.deleted, ex.generation == expectedGen else {
                    return
                }
            }
        }

        // Enforce CAS preconditions
        if mut.op == .compareAndSet {
            if existing?.deleted == true {
                return
            }
            let curRev = existing?.revision ?? 0
            let curGen = existing?.generation ?? 0
            if curRev != mut.casExpectedRevision || curGen != mut.casExpectedGeneration {
                return
            }
        }

        switch mut.op {
        case .set, .compareAndSet:
            let nextGen = existing != nil ? (existing!.deleted ? existing!.generation + 1 : existing!.generation) : 1
            let newPayload: ZdbValue
            if isBoundary {
                guard case .object(let fields) = mut.payload else { return }
                var canonical: [String: ZdbValue] = [:]
                for (k, v) in fields where !v.isAbsent {
                    canonical[k] = v
                }
                newPayload = .object(canonical)
            } else {
                guard let updated = Self.applySubpathOpChecked(root: prevPayload, segments: subpathSegs, op: .set, payload: mut.payload) else {
                    return
                }
                newPayload = updated
            }
            records[boundaryPath] = RecordEnvelope(
                partitionId: existing?.partitionId.isEmpty == false ? existing!.partitionId : partitionId,
                path: boundaryPath,
                revision: existing?.revision ?? mut.baseRevision,
                generation: nextGen,
                deleted: false,
                payload: newPayload
            )

        case .patch:
            guard prevLive else { return }
            guard let updated = Self.applySubpathOpChecked(root: prevPayload, segments: subpathSegs, op: .patch, payload: mut.payload) else {
                return
            }
            records[boundaryPath] = RecordEnvelope(
                partitionId: existing!.partitionId.isEmpty ? partitionId : existing!.partitionId,
                path: boundaryPath,
                revision: existing!.revision,
                generation: existing!.generation,
                deleted: false,
                payload: updated
            )

        case .increment:
            guard !isBoundary else { return }
            guard let updated = Self.applySubpathOpChecked(root: prevPayload, segments: subpathSegs, op: .increment, payload: mut.payload) else {
                return
            }
            let nextGen = existing != nil ? (existing!.deleted ? existing!.generation + 1 : existing!.generation) : 1
            records[boundaryPath] = RecordEnvelope(
                partitionId: existing?.partitionId.isEmpty == false ? existing!.partitionId : partitionId,
                path: boundaryPath,
                revision: existing?.revision ?? mut.baseRevision,
                generation: nextGen,
                deleted: false,
                payload: updated
            )

        case .delete:
            if isBoundary {
                let keptGen = existing?.generation ?? 1
                records[boundaryPath] = RecordEnvelope(
                    partitionId: existing?.partitionId.isEmpty == false ? existing!.partitionId : partitionId,
                    path: boundaryPath,
                    revision: existing?.revision ?? mut.baseRevision,
                    generation: keptGen,
                    deleted: true,
                    payload: .absent
                )
            } else {
                guard prevLive else { return }
                let updated = Self.applySubpathOp(root: prevPayload, segments: subpathSegs, op: .delete, payload: .absent)
                records[boundaryPath] = RecordEnvelope(
                    partitionId: existing!.partitionId.isEmpty ? partitionId : existing!.partitionId,
                    path: boundaryPath,
                    revision: existing!.revision,
                    generation: existing!.generation,
                    deleted: false,
                    payload: updated
                )
            }

        case .tx:
            break
        }
    }

    private static func applySubpathOpChecked(root: ZdbValue, segments: [String], op: MutationOp, payload: ZdbValue) -> ZdbValue? {
        guard let first = segments.first else {
            switch op {
            case .set, .compareAndSet:
                return payload
            case .patch:
                guard case .object(var obj) = root, case .object(let fields) = payload else { return nil }
                for (k, v) in fields {
                    if v.isAbsent { obj.removeValue(forKey: k) } else { obj[k] = v }
                }
                return .object(obj)
            case .increment:
                return addNumericChecked(root, delta: payload)
            case .delete:
                return .absent
            case .tx:
                return root
            }
        }
        guard case .object(var map) = root else { return nil }
        if segments.count == 1 && op == .delete {
            map.removeValue(forKey: first)
            return .object(map)
        }
        let child = map[first] ?? .object([:])
        let nextRoot: ZdbValue
        if segments.count == 1 {
            nextRoot = map[first] ?? .absent
        } else {
            if case .absent = (map[first] ?? .absent) {
                nextRoot = .object([:])
            } else {
                nextRoot = child
            }
        }
        guard let updatedChild = applySubpathOpChecked(root: nextRoot, segments: Array(segments.dropFirst()), op: op, payload: payload) else {
            return nil
        }
        if updatedChild.isAbsent {
            map.removeValue(forKey: first)
        } else {
            map[first] = updatedChild
        }
        return .object(map)
    }

    private static func applySubpathOp(root: ZdbValue, segments: [String], op: MutationOp, payload: ZdbValue) -> ZdbValue {
        applySubpathOpChecked(root: root, segments: segments, op: op, payload: payload) ?? root
    }

    private static func addNumericChecked(_ current: ZdbValue, delta: ZdbValue) -> ZdbValue? {
        let base: ZdbValue = current.isAbsent ? .int64(0) : current
        switch (base, delta) {
        case (.int64(let a), .int64(let b)):
            let (res, overflow) = a.addingReportingOverflow(b)
            return overflow ? nil : .int64(res)
        case (.int64(let a), .float64(let b)):
            return .float64(Double(a) + b)
        case (.float64(let a), .int64(let b)):
            return .float64(a + Double(b))
        case (.float64(let a), .float64(let b)):
            return .float64(a + b)
        default:
            return nil
        }
    }

    private func findParentRecordPathLocked(path: String, records: [String: RecordEnvelope]) -> String? {
        if records[path] != nil { return path }
        var cur = path
        while let slash = cur.lastIndex(of: "/"), slash != cur.startIndex {
            cur = String(cur[..<slash])
            if records[cur] != nil {
                return cur
            }
        }
        return nil
    }

    private func resolveBoundaryEnvelopeLocked(path: String, records: [String: RecordEnvelope]) -> RecordEnvelope? {
        if let res = boundaries.resolve(path) {
            return records[res.boundaryPath]
        }
        if let exact = records[path] {
            return exact
        }
        guard let p = findParentRecordPathLocked(path: path, records: records) else { return nil }
        return records[p]
    }

    private func resolvePathValueLocked(path: String, records: [String: RecordEnvelope]) -> ZdbValue {
        if let res = boundaries.resolve(path) {
            guard let env = records[res.boundaryPath], !env.deleted else {
                return .absent
            }
            if res.subpath.isEmpty {
                return env.payload
            }
            return Self.extractField(from: env.payload, fieldPath: res.subpath.replacingOccurrences(of: "/", with: "."))
        }
        if let exact = records[path] {
            return exact.deleted ? .absent : exact.payload
        }
        guard let parentPath = findParentRecordPathLocked(path: path, records: records),
              let parentEnv = records[parentPath], !parentEnv.deleted else {
            return .absent
        }
        let rel = String(path.dropFirst(parentPath.count + 1))
        return Self.extractField(from: parentEnv.payload, fieldPath: rel.replacingOccurrences(of: "/", with: "."))
    }

    private static func extractField(from val: ZdbValue, fieldPath: String) -> ZdbValue {
        var cur = val
        for seg in fieldPath.split(separator: ".") {
            guard case .object(let map) = cur, let next = map[String(seg)] else {
                return .absent
            }
            cur = next
        }
        return cur
    }

    private static func matchesCollectionScope(recordPath: String, queryPath: String, shallow: Bool, depth: UInt16?) -> Bool {
        if queryPath == "/" {
            if recordPath == "/" { return false }
            let segs = recordPath.dropFirst().split(separator: "/")
            if shallow { return segs.count == 1 }
            if let d = depth { return segs.count <= Int(d) }
            return true
        }
        guard isPrefix(queryPath, of: recordPath), recordPath != queryPath else { return false }
        let rel = recordPath.dropFirst(queryPath.count + 1)
        let relSegs = rel.split(separator: "/")
        if shallow { return relSegs.count == 1 }
        if let d = depth { return relSegs.count <= Int(d) }
        return true
    }

    private static func matchesFilters(env: RecordEnvelope, filters: [QueryFilter]) -> Bool {
        for f in filters {
            let fieldVal: ZdbValue = (f.field == "__path__")
                ? .string(env.path)
                : extractField(from: env.payload, fieldPath: f.field)
            // MUST check `.exists` BEFORE checking `.absent`
            if f.op == .exists {
                guard case .bool(let expected) = f.value else { return false }
                let present = !fieldVal.isAbsent
                if present != expected { return false }
                continue
            }
            if fieldVal.isAbsent { return false }
            let cmp = ZdbValue.compare(fieldVal, f.value)
            switch f.op {
            case .eq: if cmp != .orderedSame { return false }
            case .ne: if cmp == .orderedSame { return false }
            case .lt: if cmp != .orderedAscending { return false }
            case .le: if cmp == .orderedDescending { return false }
            case .gt: if cmp != .orderedDescending { return false }
            case .ge: if cmp == .orderedAscending { return false }
            case .in:
                guard case .array(let items) = f.value else { return false }
                if !items.contains(where: { ZdbValue.compare(fieldVal, $0) == .orderedSame }) { return false }
            case .arrayContains:
                guard case .array(let items) = fieldVal else { return false }
                if !items.contains(where: { ZdbValue.compare($0, f.value) == .orderedSame }) { return false }
            case .startsWith:
                guard case .string(let s) = fieldVal, case .string(let prefix) = f.value else { return false }
                if !s.utf8.starts(with: prefix.utf8) { return false }
            case .arrayContainsAny:
                guard case .array(let items) = fieldVal,
                      case .array(let cands) = f.value,
                      !cands.isEmpty else { return false }
                let matched = items.contains { elem in
                    cands.contains { ZdbValue.compare(elem, $0) == .orderedSame }
                }
                if !matched { return false }
            case .notIn:
                guard case .array(let cands) = f.value else { return false }
                if cands.contains(where: { ZdbValue.compare(fieldVal, $0) == .orderedSame }) { return false }
            case .exists:
                break
            }
        }
        return true
    }

    /// WGS-84 mean spherical Earth radius in meters.
    public static let earthRadiusMeters: Double = 6_371_000.0

    /// Exact WGS-84 spherical Haversine distance in meters.
    public static func haversineMeters(lat1: Double, lng1: Double, lat2: Double, lng2: Double) -> Double {
        let rad = Double.pi / 180.0
        let rLat1 = lat1 * rad
        let rLat2 = lat2 * rad
        let dLat = (lat2 - lat1) * rad
        let dLng = (lng2 - lng1) * rad
        let sinDLat = sin(dLat * 0.5)
        let sinDLng = sin(dLng * 0.5)
        let a = sinDLat * sinDLat + cos(rLat1) * cos(rLat2) * sinDLng * sinDLng
        let aClamped = min(1.0, max(0.0, a))
        let c = 2.0 * atan2(sqrt(aClamped), sqrt(1.0 - aClamped))
        return earthRadiusMeters * c
    }

    /// Exact bounding box check supporting anti-meridian wrap (`minLng > maxLng`).
    public static func pointInGeoBox(lat: Double, lng: Double, box: GeoBox) -> Bool {
        if lat < box.minLat || lat > box.maxLat { return false }
        if box.minLng <= box.maxLng {
            return lng >= box.minLng && lng <= box.maxLng
        }
        return lng >= box.minLng || lng <= box.maxLng
    }

    private static func valueToFiniteDouble(_ v: ZdbValue) -> Double? {
        let d: Double
        switch v {
        case .float64(let f): d = f
        case .int64(let i): d = Double(i)
        default: return nil
        }
        guard d.isFinite else { return nil }
        return d == 0.0 ? 0.0 : d
    }

    /// Extracts a validated `(lat, lng)` from `{ lat, lng }` / `{ lat, lon }` or GeoJSON Point `{ type: "Point", coordinates: [lng, lat] }`.
    public static func extractGeoPoint(from val: ZdbValue) -> (lat: Double, lng: Double)? {
        guard case .object(let fields) = val else { return nil }
        if let latV = fields["lat"], !latV.isAbsent {
            let lngV = fields["lng"].flatMap({ $0.isAbsent ? nil : $0 }) ?? fields["lon"]
            guard let lv = lngV, !lv.isAbsent,
                  let lat = valueToFiniteDouble(latV),
                  let lng = valueToFiniteDouble(lv),
                  lat >= -90.0 && lat <= 90.0 && lng >= -180.0 && lng <= 180.0 else {
                return nil
            }
            return (lat, lng)
        }
        if case .string("Point") = fields["type"],
           case .array(let coords) = fields["coordinates"],
           coords.count >= 2,
           let lng = valueToFiniteDouble(coords[0]),
           let lat = valueToFiniteDouble(coords[1]),
           lat >= -90.0 && lat <= 90.0 && lng >= -180.0 && lng <= 180.0 {
            return (lat, lng)
        }
        return nil
    }

    private static func isPrefix(_ prefix: String, of path: String) -> Bool {
        if prefix == "/" { return true }
        if path == prefix { return true }
        return path.hasPrefix(prefix + "/")
    }
}
