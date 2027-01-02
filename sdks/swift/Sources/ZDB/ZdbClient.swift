import Foundation
import CZDB

public enum ResultSource: String, Sendable, Equatable, Codable {
    case cache
    case server
}

public struct ResultEnvelope<T: Sendable>: Sendable {
    public let data: T
    public let source: ResultSource
    public let complete: Bool
    public let pendingWrites: Bool
    public let revision: UInt64
    public let databaseEpoch: UInt64
    public let nextPageCursor: PageCursor?
    public let includedRefs: [RefResult]
    /// Vector distances aligned 1:1 with `data`. In hybrid queries, lexical-only hits carry `Float.nan`;
    /// use `normalizedDistances` or `finiteDistance(at:)` for optional access.
    public let distances: [Float]
    public let scores: [Float]
    public let bm25Scores: [Float]
    public let aggregateResult: AggregateResult?
    /// Great-circle geo distances in meters aligned 1:1 with `data` for geo NEAR queries.
    public let geoDistances: [Float]

    /// Vector distances normalized to `nil` for non-finite (`NaN`) slots such as lexical-only hybrid hits.
    public var normalizedDistances: [Float?] {
        distances.map { $0.isFinite ? $0 : nil }
    }

    /// Geo distances normalized to `nil` for non-finite slots.
    public var normalizedGeoDistances: [Float?] {
        geoDistances.map { $0.isFinite ? $0 : nil }
    }

    /// Returns the finite vector distance for the item at `index`, or `nil` if absent/non-finite.
    public func finiteDistance(at index: Int) -> Float? {
        guard index >= 0 && index < distances.count else { return nil }
        let d = distances[index]
        return d.isFinite ? d : nil
    }

    /// Returns the finite geo distance (meters) for the item at `index`, or `nil` if absent/non-finite.
    public func finiteGeoDistance(at index: Int) -> Float? {
        guard index >= 0 && index < geoDistances.count else { return nil }
        let d = geoDistances[index]
        return d.isFinite ? d : nil
    }

    public init(
        data: T,
        source: ResultSource,
        complete: Bool,
        pendingWrites: Bool,
        revision: UInt64,
        databaseEpoch: UInt64 = 0,
        nextPageCursor: PageCursor? = nil,
        includedRefs: [RefResult] = [],
        distances: [Float] = [],
        scores: [Float] = [],
        bm25Scores: [Float] = [],
        aggregateResult: AggregateResult? = nil,
        geoDistances: [Float] = []
    ) {
        self.data = data
        self.source = source
        self.complete = complete
        self.pendingWrites = pendingWrites
        self.revision = revision
        self.databaseEpoch = databaseEpoch
        self.nextPageCursor = nextPageCursor
        self.includedRefs = includedRefs
        self.distances = distances
        self.scores = scores
        self.bm25Scores = bm25Scores
        self.aggregateResult = aggregateResult
        self.geoDistances = geoDistances
    }
}

public struct EmbeddedOpenOptions: Sendable {
    public var allowAnonymous: Bool?
    public var syncWal: Bool?
    public var maxPayloadBytes: Int?
    public var jwtHs256Secret: String?
    public var jwtIssuer: String?
    public var jwtAudience: String?

    public init(
        allowAnonymous: Bool? = nil,
        syncWal: Bool? = nil,
        maxPayloadBytes: Int? = nil,
        jwtHs256Secret: String? = nil,
        jwtIssuer: String? = nil,
        jwtAudience: String? = nil
    ) {
        self.allowAnonymous = allowAnonymous
        self.syncWal = syncWal
        self.maxPayloadBytes = maxPayloadBytes
        self.jwtHs256Secret = jwtHs256Secret
        self.jwtIssuer = jwtIssuer
        self.jwtAudience = jwtAudience
    }

    internal func toJsonString() throws -> String? {
        var dict: [String: Any] = [:]
        if let v = allowAnonymous { dict["allow_anonymous"] = v }
        if let v = syncWal { dict["sync_wal"] = v }
        if let v = maxPayloadBytes { dict["max_payload_bytes"] = v }
        if let v = jwtHs256Secret { dict["jwt_hs256_secret"] = v }
        if let v = jwtIssuer { dict["jwt_issuer"] = v }
        if let v = jwtAudience { dict["jwt_audience"] = v }
        if dict.isEmpty { return nil }
        let data = try JSONSerialization.data(withJSONObject: dict, options: [.sortedKeys])
        return String(decoding: data, as: UTF8.self)
    }
}

public struct MutationOptions: Sendable {
    public var clientId: String?
    public var mutationId: String?
    public var baseRevision: UInt64?
    public var recordGeneration: UInt64?

    public init(
        clientId: String? = nil,
        mutationId: String? = nil,
        baseRevision: UInt64? = nil,
        recordGeneration: UInt64? = nil
    ) {
        self.clientId = clientId
        self.mutationId = mutationId
        self.baseRevision = baseRevision
        self.recordGeneration = recordGeneration
    }
}

public protocol ZdbTransport: AnyObject, Sendable {
    var defaultClientId: String { get }
    func nextMutationId() -> String
    func authenticate(_ token: String) async throws -> AuthResp
    func executeQuery(_ req: QueryRequest) async throws -> QueryResponse
    func executeExplain(_ req: QueryRequest) async throws -> ExplainReport
    func executeMutate(_ env: MutationEnvelope) async throws -> MutationReceipt
    func executeTx(_ tx: TxRequest) async throws -> MutationReceipt
    func pullChanges(partitionId: String, afterRevision: UInt64) async throws -> SyncPullResp
    func pullChanges(partitionId: String, afterRevision: UInt64, afterOrdinal: UInt32?) async throws -> SyncPullResp
    func pullChanges(partitionId: String, afterRevision: UInt64, expectedEpoch: UInt64?, afterOrdinal: UInt32?) async throws -> SyncPullResp
}

/// Transports that can multiplex independent reads on one session.
public protocol ConcurrentQueryTransport: ZdbTransport {}

public extension ZdbTransport {
    func pullChanges(
        partitionId: String,
        afterRevision: UInt64,
        afterOrdinal: UInt32?
    ) async throws -> SyncPullResp {
        try await pullChanges(partitionId: partitionId, afterRevision: afterRevision)
    }

    func pullChanges(
        partitionId: String,
        afterRevision: UInt64,
        expectedEpoch: UInt64?,
        afterOrdinal: UInt32?
    ) async throws -> SyncPullResp {
        try await pullChanges(partitionId: partitionId, afterRevision: afterRevision, afterOrdinal: afterOrdinal)
    }
}

public extension ZdbRemoteClient {
    func pullChanges(
        partitionId: String,
        afterRevision: UInt64,
        expectedEpoch: UInt64?,
        afterOrdinal: UInt32?
    ) async throws -> SyncPullResp {
        try await syncPull(
            partitionId: partitionId,
            afterRevision: afterRevision,
            expectedEpoch: expectedEpoch,
            afterOrdinal: afterOrdinal
        )
    }
}

/// Direct C-ABI wrapper around `libzdb` (`ffi/include/zdb.h`).
public final class ZdbEmbeddedEngine: ZdbTransport, @unchecked Sendable {
    private let lock = NSCondition()
    private var activeCalls = 0
    private var draining = false
    private var identity = Data()
    private var authFailed = false
    private var handle: OpaquePointer?
    public let defaultClientId: String
    private var nextReqSeq: UInt32 = 1
    private var nextMutSeq: UInt64 = 1

    private init(handle: OpaquePointer, clientId: String) {
        self.handle = handle
        self.defaultClientId = clientId
    }

    deinit {
        close()
    }

    public static func abiVersion() -> UInt32 {
        zdb_abi_version()
    }

    private static func validateCString(_ text: String, limit: Int = 65_536) throws {
        guard !text.isEmpty, text.utf8.count <= limit, !text.utf8.contains(0) else {
            throw ZdbError(code: .invalidArgument, message: "Empty, oversized or NUL-containing native string")
        }
    }

    public static func open(
        dataDir: String,
        options: EmbeddedOpenOptions = EmbeddedOpenOptions(),
        clientId: String = "swift-local"
    ) throws -> ZdbEmbeddedEngine {
        try validateCString(dataDir)
        let cfgJson = try options.toJsonString()
        var outHandle: OpaquePointer?
        let status: ZdbStatus = dataDir.withCString { dirPtr in
            if let cfg = cfgJson {
                return cfg.withCString { cfgPtr in
                    zdb_open(dirPtr, cfgPtr, &outHandle)
                }
            } else {
                return zdb_open(dirPtr, nil, &outHandle)
            }
        }
        let code = ZdbStatusCode(cStatus: status)
        guard code == .ok, let h = outHandle else {
            throw ZdbError(code: code, message: "zdb_open failed for \(dataDir)")
        }
        return ZdbEmbeddedEngine(handle: h, clientId: clientId)
    }

    private func beginDrain() {
        lock.lock()
        while draining { lock.wait() }
        draining = true
        while activeCalls != 0 { lock.wait() }
    }

    private func endDrain() {
        draining = false
        lock.broadcast()
        lock.unlock()
    }

    public func close() {
        beginDrain()
        defer { endDrain() }
        if let h = handle {
            zdb_close(h)
            handle = nil
            identity = Data()
        }
    }

    // The native engine serializes writes and permits simultaneous reads.
    // Pin the handle and identity together until the response is decoded.
    private func beginCall(_ authContext: String?) throws -> (OpaquePointer, UInt32, Data) {
        lock.lock()
        defer { lock.unlock() }
        while draining { lock.wait() }
        let h = try requireHandleLocked()
        guard !authFailed, authContext?.isEmpty != true else {
            throw ZdbError(code: .permissionDenied, message: "A valid identity is required")
        }
        activeCalls += 1
        return (h, nextRequestIdLocked(), authContext.map { Data($0.utf8) } ?? identity)
    }

    private func endCall() {
        lock.lock()
        activeCalls -= 1
        if activeCalls == 0 && draining { lock.broadcast() }
        lock.unlock()
    }

    private func requireHandleLocked() throws -> OpaquePointer {
        guard let h = handle else {
            throw ZdbError(code: .internalError, message: "ZdbEmbeddedEngine handle is closed")
        }
        return h
    }

    private func nextRequestIdLocked() -> UInt32 {
        let id = nextReqSeq
        nextReqSeq &+= 1
        if nextReqSeq == 0 { nextReqSeq = 1 }
        return id
    }

    public func nextMutationId() -> String {
        lock.lock()
        defer { lock.unlock() }
        let seq = nextMutSeq
        nextMutSeq += 1
        return "\(defaultClientId)-\(seq)"
    }

    public static func valueCompare(_ a: ZdbValue, _ b: ZdbValue) throws -> ComparisonResult {
        let aData = WireCodec.encodeValue(a)
        let bData = WireCodec.encodeValue(b)
        var cmp: Int32 = 0
        let status = aData.withUnsafeBytes { aBuf in
            bData.withUnsafeBytes { bBuf in
                zdb_value_compare(
                    aBuf.bindMemory(to: UInt8.self).baseAddress,
                    aData.count,
                    bBuf.bindMemory(to: UInt8.self).baseAddress,
                    bData.count,
                    &cmp
                )
            }
        }
        let code = ZdbStatusCode(cStatus: status)
        guard code == .ok else {
            throw ZdbError(code: code, message: "zdb_value_compare failed")
        }
        if cmp < 0 { return .orderedAscending }
        if cmp > 0 { return .orderedDescending }
        return .orderedSame
    }

    public static func bucketFnv1a(_ id: String, n: UInt32) -> UInt32 {
        let data = Data(id.utf8)
        return data.withUnsafeBytes { buf in
            let ptr = buf.bindMemory(to: CChar.self).baseAddress
            return zdb_bucket_fnv1a(ptr, data.count, n)
        }
    }

    public func authenticate(_ token: String) async throws -> AuthResp {
        try authenticateSync(token)
    }

    public func authenticateSync(_ token: String) throws -> AuthResp {
        beginDrain()
        defer { endDrain() }
        let h = try requireHandleLocked()
        identity = Data()
        authFailed = true
        let bytes = Data(token.utf8)
        var out = ZdbBuffer()
        defer { zdb_buffer_free(&out) }
        let status = bytes.withUnsafeBytes { raw in
            zdb_validate_auth(h, raw.bindMemory(to: UInt8.self).baseAddress, bytes.count, &out)
        }
        let auth = try decodeFrameResponse(status: status, outBuf: out, expectedType: .authResp) {
            try WireCodec.decodeAuthResp($0)
        }
        guard auth.authenticated else {
            throw ZdbError(code: .permissionDenied, message: "Authentication failed")
        }
        identity = bytes
        authFailed = false
        return auth
    }

    public func getDirect(_ path: String, authContext: String? = nil) throws -> ZdbValue {
        try Self.validateCString(path)
        let (h, _, auth) = try beginCall(authContext)
        defer { endCall() }
        var outBuf = ZdbBuffer()
        defer { zdb_buffer_free(&outBuf) }
        let status = path.withCString { pathPtr in
            auth.withUnsafeBytes { bytes in
                zdb_get(h, pathPtr, bytes.bindMemory(to: UInt8.self).baseAddress, auth.count, &outBuf)
            }
        }
        let code = ZdbStatusCode(cStatus: status)
        guard code == .ok else {
            throw ZdbError(code: code, message: "zdb_get failed for \(path)")
        }
        guard let ptr = outBuf.ptr, outBuf.len > 0 else {
            return .absent
        }
        return try WireCodec.decodeValue(Data(bytes: ptr, count: outBuf.len))
    }

    public func registerIndex(_ def: IndexDef) throws {
        let (h, _, _) = try beginCall(nil)
        defer { endCall() }

        let fieldsJson: [[String: Any]] = def.fields.map {
            ["name": $0.name, "direction": $0.direction == .desc ? "desc" : "asc"]
        }
        var payload: [String: Any] = [
            "id": Int(def.id),
            "name": def.name,
            "collection_pattern": def.collectionPattern,
            "kind": def.kind.jsonName,
            "state": def.state.jsonName,
            "max_array_index_elements": Int(def.maxArrayIndexElements),
            "fields": fieldsJson,
        ]
        if def.kind == .vector {
            payload["dimensions"] = Int(def.vectorDimensions)
            payload["metric"] = def.vectorMetric.jsonName
            payload["m"] = Int(def.vectorM)
            payload["ef_construction"] = Int(def.vectorEfConstruction)
        }
        if def.kind == .geo {
            payload["geo_min_level"] = Int(def.geoMinLevel)
            payload["geo_max_level"] = Int(def.geoMaxLevel)
        }
        if def.collectionGroup {
            payload["collection_group"] = true
        }
        let jsonData = try JSONSerialization.data(withJSONObject: payload, options: [.sortedKeys])
        let status = jsonData.withUnsafeBytes { buf in
            zdb_register_index(h, buf.bindMemory(to: UInt8.self).baseAddress, jsonData.count)
        }
        let code = ZdbStatusCode(cStatus: status)
        if code != .ok {
            throw ZdbError(code: code, message: "zdb_register_index failed for \(def.name)")
        }
    }

    public func registerPolicy(pattern: String, policy: PolicyDef) throws {
        try Self.validateCString(pattern)
        let (h, _, _) = try beginCall(nil)
        defer { endCall() }

        var payload: [String: Any] = [:]
        if let v = policy.canGet { payload["can_get"] = v }
        if let v = policy.canList { payload["can_list"] = v }
        if let v = policy.canCreate { payload["can_create"] = v }
        if let v = policy.canUpdate { payload["can_update"] = v }
        if let v = policy.canDelete { payload["can_delete"] = v }
        if !policy.memberships.isEmpty {
            payload["memberships"] = policy.memberships.map {
                ["org_id": $0.orgId, "uid": $0.uid, "role": $0.role]
            }
        }
        let jsonData = try JSONSerialization.data(withJSONObject: payload, options: [.sortedKeys])
        let jsonStr = String(decoding: jsonData, as: UTF8.self)
        let status = pattern.withCString { pPtr in
            jsonStr.withCString { rPtr in
                zdb_register_policy(h, pPtr, rPtr)
            }
        }
        let code = ZdbStatusCode(cStatus: status)
        if code != .ok {
            throw ZdbError(code: code, message: "zdb_register_policy failed for \(pattern)")
        }
    }

    public func executeMutateSync(_ env: MutationEnvelope, authContext: String? = nil) throws -> MutationReceipt {
        let (h, reqId, auth) = try beginCall(authContext)
        defer { endCall() }
        let frame = WireCodec.encodeMutateReq(requestId: reqId, env: env)
        var outBuf = ZdbBuffer()
        defer { zdb_buffer_free(&outBuf) }

        let status = frame.withUnsafeBytes { buf in
            auth.withUnsafeBytes { bytes in
                zdb_mutate_auth(h, buf.bindMemory(to: UInt8.self).baseAddress, frame.count,
                    bytes.bindMemory(to: UInt8.self).baseAddress, auth.count, &outBuf)
            }
        }
        return try decodeFrameResponse(status: status, outBuf: outBuf, expectedType: .mutateResp) {
            try WireCodec.decodeMutationReceipt($0)
        }
    }

    public func executeTxSync(_ tx: TxRequest, authContext: String? = nil) throws -> MutationReceipt {
        let (h, reqId, auth) = try beginCall(authContext)
        defer { endCall() }
        let frame = WireCodec.encodeTxReq(requestId: reqId, tx: tx)
        var outBuf = ZdbBuffer()
        defer { zdb_buffer_free(&outBuf) }

        let status = frame.withUnsafeBytes { buf in
            auth.withUnsafeBytes { bytes in
                zdb_mutate_auth(h, buf.bindMemory(to: UInt8.self).baseAddress, frame.count,
                    bytes.bindMemory(to: UInt8.self).baseAddress, auth.count, &outBuf)
            }
        }
        return try decodeFrameResponse(status: status, outBuf: outBuf, expectedType: .txResp) {
            try WireCodec.decodeMutationReceipt($0)
        }
    }

    public func executeQuerySync(_ req: QueryRequest, authContext: String? = nil) throws -> QueryResponse {
        let (h, reqId, auth) = try beginCall(authContext)
        defer { endCall() }
        let frame = try WireCodec.encodeQueryReq(requestId: reqId, req: req)
        var outBuf = ZdbBuffer()
        defer { zdb_buffer_free(&outBuf) }

        let status = frame.withUnsafeBytes { buf in
            auth.withUnsafeBytes { bytes in
                zdb_query_auth(h, buf.bindMemory(to: UInt8.self).baseAddress, frame.count,
                    bytes.bindMemory(to: UInt8.self).baseAddress, auth.count, &outBuf)
            }
        }
        return try decodeFrameResponse(status: status, outBuf: outBuf, expectedType: .queryResp) {
            try WireCodec.decodeQueryResp($0)
        }
    }

    public func executeExplainSync(_ req: QueryRequest, authContext: String? = nil) throws -> ExplainReport {
        let (h, reqId, auth) = try beginCall(authContext)
        defer { endCall() }
        let frame = try WireCodec.encodeExplainReq(requestId: reqId, req: req)
        var outBuf = ZdbBuffer()
        defer { zdb_buffer_free(&outBuf) }

        let status = frame.withUnsafeBytes { buf in
            auth.withUnsafeBytes { bytes in
                zdb_explain_auth(h, buf.bindMemory(to: UInt8.self).baseAddress, frame.count,
                    bytes.bindMemory(to: UInt8.self).baseAddress, auth.count, &outBuf)
            }
        }
        return try decodeFrameResponse(status: status, outBuf: outBuf, expectedType: .explainResp) {
            try WireCodec.decodeExplainResp($0)
        }
    }

    public func pullChangesSync(
        partitionId: String, afterRevision: UInt64, expectedEpoch: UInt64? = nil,
        afterOrdinal: UInt32? = nil, authContext: String? = nil
    ) throws -> SyncPullResp {
        try Self.validateCString(partitionId, limit: 256)
        let (h, _, auth) = try beginCall(authContext)
        defer { endCall() }
        var outBuf = ZdbBuffer()
        defer { zdb_buffer_free(&outBuf) }
        let status = partitionId.withCString { pid in
            auth.withUnsafeBytes { raw in
                let ptr = raw.bindMemory(to: UInt8.self).baseAddress
                if var epoch = expectedEpoch {
                    return zdb_pull_changes_ex(h, pid, afterRevision, afterOrdinal ?? UInt32.max,
                                                    &epoch, ptr, auth.count, 1, &outBuf)
                }
                return zdb_pull_changes_ex(h, pid, afterRevision, afterOrdinal ?? UInt32.max, nil, ptr, auth.count, 1, &outBuf)
            }
        }
        return try decodeFrameResponse(status: status, outBuf: outBuf, expectedType: .syncPullResp) {
            try WireCodec.decodeSyncPullResp($0)
        }
    }

    public func statsJson() throws -> String {
        let (h, _, _) = try beginCall(nil)
        defer { endCall() }
        var outBuf = ZdbBuffer()
        defer { zdb_buffer_free(&outBuf) }

        let status = zdb_stats_json(h, &outBuf)
        let code = ZdbStatusCode(cStatus: status)
        guard code == .ok, let ptr = outBuf.ptr else {
            throw ZdbError(code: code, message: "zdb_stats_json failed")
        }
        let data = Data(bytes: ptr, count: outBuf.len)
        return String(decoding: data, as: UTF8.self)
    }

    public func stats() throws -> [String: Double] {
        let json = try statsJson()
        guard let data = json.data(using: .utf8),
              let obj = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return [:]
        }
        var out: [String: Double] = [:]
        for (k, v) in obj {
            if let num = v as? NSNumber {
                out[k] = num.doubleValue
            }
        }
        return out
    }

    // Async ZdbTransport conformance
    public func executeQuery(_ req: QueryRequest) async throws -> QueryResponse {
        try executeQuerySync(req)
    }

    public func executeExplain(_ req: QueryRequest) async throws -> ExplainReport {
        try executeExplainSync(req)
    }

    public func executeMutate(_ env: MutationEnvelope) async throws -> MutationReceipt {
        try executeMutateSync(env)
    }

    public func executeTx(_ tx: TxRequest) async throws -> MutationReceipt {
        try executeTxSync(tx)
    }

    public func pullChanges(partitionId: String, afterRevision: UInt64) async throws -> SyncPullResp {
        try pullChangesSync(partitionId: partitionId, afterRevision: afterRevision)
    }

    public func pullChanges(partitionId: String, afterRevision: UInt64, afterOrdinal: UInt32?) async throws -> SyncPullResp {
        try pullChangesSync(partitionId: partitionId, afterRevision: afterRevision, afterOrdinal: afterOrdinal)
    }

    public func pullChanges(
        partitionId: String, afterRevision: UInt64, expectedEpoch: UInt64?, afterOrdinal: UInt32?
    ) async throws -> SyncPullResp {
        try pullChangesSync(partitionId: partitionId, afterRevision: afterRevision,
                            expectedEpoch: expectedEpoch, afterOrdinal: afterOrdinal)
    }

    private func decodeFrameResponse<T>(
        status: ZdbStatus,
        outBuf: ZdbBuffer,
        expectedType: MsgType,
        decode: (Data) throws -> T
    ) throws -> T {
        if let ptr = outBuf.ptr, outBuf.len > 0 {
            let data = Data(bytes: ptr, count: outBuf.len)
            return try WireCodec.parseResponseFrame(data, expectedType: expectedType, decode: decode)
        }
        let code = ZdbStatusCode(cStatus: status)
        throw ZdbError(code: code, message: "C-ABI call failed with status \(code)")
    }
}

// MARK: - Conflict Resolution Hook

public enum ZdbConflictResolution: Sendable, Equatable {
    case retryWith(
        ZdbValue,
        op: MutationOp? = nil,
        recordGeneration: UInt64?? = nil,
        casExpectedRevision: UInt64? = nil,
        casExpectedGeneration: UInt64? = nil
    )
    case discard
}

public struct ZdbConflictContext: Sendable {
    public let mutation: PendingMutation
    public let code: ZdbStatusCode
    public let message: String
    public let localValue: ZdbValue
    public let serverValue: ZdbValue
    public let serverRecord: RecordEnvelope?

    public init(
        mutation: PendingMutation,
        code: ZdbStatusCode,
        message: String,
        localValue: ZdbValue,
        serverValue: ZdbValue,
        serverRecord: RecordEnvelope? = nil
    ) {
        self.mutation = mutation
        self.code = code
        self.message = message
        self.localValue = localValue
        self.serverValue = serverValue
        self.serverRecord = serverRecord
    }
}

public typealias ZdbConflictResolver = @Sendable (ZdbConflictContext) async throws -> ZdbConflictResolution?

// MARK: - Watchers, Reconnection & Offline-First ZdbClient

public struct ReconnectReport: Sendable, Equatable {
    public let flushedCount: Int
    public let acknowledged: [MutationReceipt]
    public let rejected: [RejectedMutation]
    public let epochReset: Bool
    public let pulledEvents: Int
    public let identityReset: Bool
    public let incomplete: Bool
    public let cursorExpired: Bool

    public init(
        flushedCount: Int,
        acknowledged: [MutationReceipt],
        rejected: [RejectedMutation],
        epochReset: Bool,
        pulledEvents: Int,
        identityReset: Bool = false,
        incomplete: Bool = false,
        cursorExpired: Bool = false
    ) {
        self.flushedCount = flushedCount
        self.acknowledged = acknowledged
        self.rejected = rejected
        self.epochReset = epochReset
        self.pulledEvents = pulledEvents
        self.identityReset = identityReset
        self.incomplete = incomplete
        self.cursorExpired = cursorExpired
    }
}

private extension QueryRequest {
    func resuming(at cursor: PageCursor?, fullRows: Bool = false) -> QueryRequest {
        QueryRequest(
            path: path, shallow: shallow, depth: depth, filters: filters, orGroups: orGroups,
            fulltext: fulltext, vector: vector, hybrid: hybrid, aggregate: aggregate,
            geo: geo, collectionGroup: collectionGroup, orderBy: orderBy, limit: limit,
            pageCursor: cursor, projection: fullRows ? [] : projection, countOnly: countOnly,
            includeRefs: fullRows ? [] : includeRefs, exactGet: exactGet
        )
    }
}

private struct WatcherEntry {
    let id: UUID
    let path: String
    let isCollection: Bool
    let query: QueryRequest?
    let callback: @Sendable (ResultEnvelope<[RecordEnvelope]>) -> Void
}

private final class AsyncAuthGate: @unchecked Sendable {
    private let lock = NSLock()
    private var locked = false
    private var waiters: [CheckedContinuation<Void, Never>] = []

    func acquire() async {
        let acquiredImmediately: Bool = lock.withLock {
            if !locked {
                locked = true
                return true
            }
            return false
        }
        if acquiredImmediately { return }
        await withCheckedContinuation { (cont: CheckedContinuation<Void, Never>) in
            let resumeNow: Bool = lock.withLock {
                if !locked {
                    locked = true
                    return true
                }
                waiters.append(cont)
                return false
            }
            if resumeNow {
                cont.resume()
            }
        }
    }

    func release() {
        let next: CheckedContinuation<Void, Never>? = lock.withLock {
            if !waiters.isEmpty {
                return waiters.removeFirst()
            }
            locked = false
            return nil
        }
        next?.resume()
    }
}

public final class ZdbClient: @unchecked Sendable {
    public let transport: ZdbTransport
    public let store: OfflineStore
    public let endpoint: String
    public let database: String
    private let baseIdentity: OfflineIdentityBinding?
    private let lock = NSLock()
    private let authGate = AsyncAuthGate()

    private var _isOnline: Bool = true
    private var watchers: [UUID: WatcherEntry] = [:]
    private var tokenRefresher: (@Sendable () async throws -> String?)?
    private var conflictResolver: ZdbConflictResolver?
    public let maxSyncPullPages: Int

    public init(
        transport: ZdbTransport,
        store: OfflineStore? = nil,
        isOnline: Bool = true,
        endpoint: String = "",
        database: String = "",
        expectedIdentity: OfflineIdentityBinding? = nil,
        onConflict: ZdbConflictResolver? = nil,
        maxSyncPullPages: Int = 1000
    ) throws {
        self.transport = transport
        self.endpoint = OfflineIdentityBinding.normalizeEndpoint(endpoint)
        self.database = database.trimmingCharacters(in: .whitespacesAndNewlines)
        self.baseIdentity = expectedIdentity
        self.store = try store ?? OfflineStore(expectedIdentity: expectedIdentity)
        self._isOnline = isOnline
        self.conflictResolver = onConflict
        self.maxSyncPullPages = max(1, maxSyncPullPages)
    }

    public static func openEmbedded(
        dataDir: String,
        offlineDir: URL? = nil,
        options: EmbeddedOpenOptions = EmbeddedOpenOptions(),
        clientId: String = "swift-local",
        expectedIdentity: OfflineIdentityBinding? = nil
    ) throws -> ZdbClient {
        let engine = try ZdbEmbeddedEngine.open(dataDir: dataDir, options: options, clientId: clientId)
        let store = try OfflineStore(storageDir: offlineDir, expectedIdentity: expectedIdentity)
        return try ZdbClient(
            transport: engine,
            store: store,
            isOnline: true,
            expectedIdentity: expectedIdentity
        )
    }

    private func performAuthentication(_ token: String) async throws -> (resp: AuthResp, identityReset: Bool) {
        await authGate.acquire()
        defer { authGate.release() }

        // Atomically advance authGeneration AND lock OfflineStore BEFORE awaiting transport.authenticate()
        // so concurrent reconnect()/outbox flushes/mutations/reads immediately fail closed while auth is in flight.
        let transitionGen = store.beginAuthTransition()
        let resp: AuthResp
        do {
            resp = try await transport.authenticate(token)
        } catch {
            store.failAuthTransition(expectedTransitionGeneration: transitionGen)
            throw error
        }
        let didReset: Bool
        do {
            didReset = try store.reconcileAuthenticatedIdentity(
                resp,
                endpoint: endpoint,
                database: database,
                baseIdentity: baseIdentity,
                token: token,
                expectedTransitionGeneration: transitionGen
            )
        } catch {
            store.failAuthTransition(expectedTransitionGeneration: transitionGen)
            throw error
        }
        return (resp, didReset)
    }

    @discardableResult
    public func authenticate(_ token: String) async throws -> AuthResp {
        let (resp, didReset) = try await performAuthentication(token)
        if didReset {
            notifyWatchers(affectedPath: nil)
        }
        return resp
    }

    public var isOnline: Bool {
        lock.lock()
        defer { lock.unlock() }
        return _isOnline
    }

    public func setOnline(_ online: Bool) {
        lock.lock()
        _isOnline = online
        lock.unlock()
    }

    public func setTokenRefresher(_ refresher: (@Sendable () async throws -> String?)?) {
        lock.lock()
        tokenRefresher = refresher
        lock.unlock()
    }

    public func setConflictResolver(_ resolver: ZdbConflictResolver?) {
        lock.lock()
        conflictResolver = resolver
        lock.unlock()
    }

    public func pendingConflicts() -> [PendingConflict] {
        store.pendingConflicts()
    }

    public func at(_ path: String) -> ZdbBuilder {
        ZdbBuilder(client: self, path: path)
    }

    /// Returns a read-only `ZdbCollectionGroupBuilder` spanning all sub-collections named
    /// `collectionId` without exposing document write methods (`set`/`patch`/`delete`) or `watch()`.
    public func collectionGroup(
        _ collectionId: String,
        scopePrefix: String? = nil,
        minDepth: UInt16? = nil,
        maxDepth: UInt16? = nil
    ) throws -> ZdbCollectionGroupBuilder {
        let spec = CollectionGroupSpec(
            collectionId: collectionId,
            scopePrefix: scopePrefix,
            minDepth: minDepth,
            maxDepth: maxDepth
        )
        try spec.validate()
        return try ZdbCollectionGroupBuilder(client: self, spec: spec)
    }

    internal static func isServerOnlyRankedOrAggregate(_ req: QueryRequest) -> Bool {
        req.hybrid != nil || req.vector != nil || req.aggregate != nil || req.fulltext != nil
    }

    internal static func validateWatchSupported(_ req: QueryRequest) throws {
        if req.hybrid != nil {
            throw ZdbError(code: .invalidArgument, message: "watch() is not supported on hybrid queries")
        }
        if req.vector != nil {
            throw ZdbError(code: .invalidArgument, message: "watch() is not supported on vector queries")
        }
        if req.aggregate != nil {
            throw ZdbError(code: .invalidArgument, message: "watch() is not supported on aggregate queries")
        }
        if req.collectionGroup != nil {
            throw ZdbError(code: .invalidArgument, message: "watch() is not supported on collectionGroup queries")
        }
        if req.geo != nil {
            throw ZdbError(code: .invalidArgument, message: "watch() is not supported on geo queries")
        }
    }

    private static func validateOnlinePageCursor(_ req: QueryRequest) throws {
        if let pc = req.pageCursor, pc.queryHash == 0 {
            throw ZdbError(
                code: .invalidArgument,
                message: "offline-generated pageCursor cannot be resumed on server; restart pagination"
            )
        }
    }

    internal func executeExactGet(_ req: QueryRequest) async throws -> ResultEnvelope<ZdbValue> {
        let session = try store.requireUnlockedSession("reading cached records")
        if !isOnline {
            return store.readWithOverlay(at: req.path, includeRefs: req.includeRefs)
        }
        try Self.validateOnlinePageCursor(req)
        let resp = try await transport.executeQuery(req)
        try store.assertSessionCurrent(session, operation: "reading cached records")
        try store.checkAndResetOnEpochChange(resp.databaseEpoch, expectedGeneration: session.authGeneration)
        if !resp.items.isEmpty {
            if req.projection.isEmpty {
                try store.putRecords(resp.items, databaseEpoch: resp.databaseEpoch, expectedGeneration: session.authGeneration)
            }
        } else {
            try store.markAbsentFromServer(
                path: req.path,
                revision: resp.snapshotRevision,
                databaseEpoch: resp.databaseEpoch,
                expectedGeneration: session.authGeneration
            )
        }
        try store.assertSessionCurrent(session, operation: "reading cached records")
        let hasPending = store.hasPendingWrites(at: req.path)
        if hasPending {
            let overlaid = store.readWithOverlay(at: req.path, includeRefs: req.includeRefs)
            return ResultEnvelope(
                data: overlaid.data,
                source: .server,
                complete: false,
                pendingWrites: true,
                revision: max(resp.snapshotRevision, overlaid.revision),
                databaseEpoch: resp.databaseEpoch,
                includedRefs: req.includeRefs.isEmpty ? resp.includedRefs : overlaid.includedRefs
            )
        }
        return ResultEnvelope(
            data: resp.items.first?.payload ?? .absent,
            source: .server,
            complete: true,
            pendingWrites: false,
            revision: resp.snapshotRevision,
            databaseEpoch: resp.databaseEpoch,
            includedRefs: resp.includedRefs
        )
    }

    internal func executeList(_ req: QueryRequest) async throws -> ResultEnvelope<[RecordEnvelope]> {
        let session = try store.requireUnlockedSession("listing cached records")
        if !isOnline {
            return try store.queryWithOverlay(req)
        }
        try Self.validateOnlinePageCursor(req)
        let resp = try await transport.executeQuery(req)
        try store.assertSessionCurrent(session, operation: "listing cached records")
        try store.checkAndResetOnEpochChange(resp.databaseEpoch, expectedGeneration: session.authGeneration)
        if !resp.items.isEmpty && req.projection.isEmpty {
            try store.putRecords(resp.items, databaseEpoch: resp.databaseEpoch, expectedGeneration: session.authGeneration)
        }
        if resp.nextPageCursor == nil {
            try store.markQueryCoverageComplete(
                req: req,
                snapshotRevision: resp.snapshotRevision,
                partitionIdHint: resp.items.first?.partitionId,
                expectedGeneration: session.authGeneration
            )
        }
        try store.assertSessionCurrent(session, operation: "listing cached records")
        let scopePath = req.collectionGroup?.scopePrefix ?? (req.collectionGroup != nil ? "/" : req.path)
        let hasPending = store.hasPendingWrites(at: scopePath)
        let finalItems: [RecordEnvelope]
        let finalGeoDistances: [Float]
        if !hasPending || Self.isServerOnlyRankedOrAggregate(req) {
            // Never run local pending-write overlay replacement on ranked/server-only modes
            // (hybrid, vector, aggregate, fulltext) so server scores/distances/ranking never desync.
            finalItems = resp.items
            finalGeoDistances = resp.geoDistances
        } else {
            let overlaid = store.overlayServerListWithGeo(resp.items, req: req)
            finalItems = overlaid.items
            finalGeoDistances = (req.geo != nil) ? overlaid.geoDistances : resp.geoDistances
        }
        return ResultEnvelope(
            data: finalItems,
            source: .server,
            complete: !hasPending,
            pendingWrites: hasPending,
            revision: resp.snapshotRevision,
            databaseEpoch: resp.databaseEpoch,
            nextPageCursor: resp.nextPageCursor,
            includedRefs: resp.includedRefs,
            distances: resp.distances,
            scores: resp.scores,
            bm25Scores: resp.bm25Scores,
            aggregateResult: resp.aggregateResult,
            geoDistances: finalGeoDistances
        )
    }

    internal func executeAggregate(_ req: QueryRequest) async throws -> ResultEnvelope<AggregateResult> {
        let session = try store.requireUnlockedSession("aggregating records")
        guard isOnline else {
            throw ZdbError(code: .invalidArgument, message: "Server-side aggregations require an online connection")
        }
        try Self.validateOnlinePageCursor(req)
        let resp = try await transport.executeQuery(req)
        try store.assertSessionCurrent(session, operation: "aggregating records")
        try store.checkAndResetOnEpochChange(resp.databaseEpoch, expectedGeneration: session.authGeneration)
        try store.assertSessionCurrent(session, operation: "aggregating records")
        let ar = resp.aggregateResult ?? AggregateResult(
            aliases: req.aggregate?.aggs.map { $0.alias } ?? [],
            groupBy: req.aggregate?.groupBy ?? [],
            groups: []
        )
        return ResultEnvelope(
            data: ar,
            source: .server,
            complete: true,
            pendingWrites: false,
            revision: resp.snapshotRevision,
            databaseEpoch: resp.databaseEpoch,
            aggregateResult: ar
        )
    }

    internal func executeCount(_ req: QueryRequest) async throws -> ResultEnvelope<UInt64> {
        let session = try store.requireUnlockedSession("counting cached records")
        if !isOnline {
            return try store.countWithOverlay(req)
        }
        try Self.validateOnlinePageCursor(req)
        let resp = try await transport.executeQuery(req)
        try store.assertSessionCurrent(session, operation: "counting cached records")
        try store.checkAndResetOnEpochChange(resp.databaseEpoch, expectedGeneration: session.authGeneration)
        try store.assertSessionCurrent(session, operation: "counting cached records")
        let scopePath = req.collectionGroup?.scopePrefix ?? (req.collectionGroup != nil ? "/" : req.path)
        let hasPending = store.hasPendingWrites(at: scopePath)
        if !hasPending || Self.isServerOnlyRankedOrAggregate(req) {
            return ResultEnvelope(
                data: resp.count,
                source: .server,
                complete: !hasPending,
                pendingWrites: hasPending,
                revision: resp.snapshotRevision,
                databaseEpoch: resp.databaseEpoch
            )
        }
        if let overlaidCount = store.countOverlayIfComplete(
            serverCount: resp.count,
            req: req,
            serverSnapshotRevision: resp.snapshotRevision
        ) {
            return ResultEnvelope(
                data: overlaidCount,
                source: .cache,
                complete: true,
                pendingWrites: true,
                revision: resp.snapshotRevision,
                databaseEpoch: resp.databaseEpoch
            )
        }
        return ResultEnvelope(
            data: resp.count,
            source: .server,
            complete: false,
            pendingWrites: true,
            revision: resp.snapshotRevision,
            databaseEpoch: resp.databaseEpoch
        )
    }

    internal func executeMutate(_ env: MutationEnvelope) async throws -> MutationReceipt {
        let session = try store.requireUnlockedSession("mutating records")
        let meta = store.metadata()
        let enriched = MutationEnvelope(
            clientId: env.clientId,
            mutationId: env.mutationId,
            baseRevision: env.baseRevision != 0 ? env.baseRevision : (meta.partitionRevisions.values.max() ?? 0),
            recordGeneration: env.recordGeneration,
            op: env.op,
            path: env.path,
            payload: env.payload,
            casExpectedRevision: env.casExpectedRevision,
            casExpectedGeneration: env.casExpectedGeneration
        )

        if !isOnline {
            let pending = PendingMutation(
                clientId: enriched.clientId,
                mutationId: enriched.mutationId,
                baseRevision: enriched.baseRevision,
                recordGeneration: enriched.recordGeneration,
                op: enriched.op,
                path: enriched.path,
                payload: enriched.payload,
                casExpectedRevision: enriched.casExpectedRevision,
                casExpectedGeneration: enriched.casExpectedGeneration
            )
            try store.enqueueMutation(pending, expectedGeneration: session.authGeneration)
            if store.isSessionCurrent(session) {
                notifyWatchers(affectedPath: enriched.path)
            }
            return MutationReceipt(
                revision: enriched.baseRevision,
                generation: enriched.recordGeneration ?? 1,
                status: .ok,
                result: enriched.payload
            )
        }

        // Preserve strict FIFO ordering: drain any pending outbox items before submitting new online mutation.
        if store.pendingCount() > 0 {
            do {
                _ = try await flushPendingOutbox(session: session)
            } catch {
                try store.assertSessionCurrent(session, operation: "mutating records")
                let pending = PendingMutation(
                    clientId: enriched.clientId,
                    mutationId: enriched.mutationId,
                    baseRevision: enriched.baseRevision,
                    recordGeneration: enriched.recordGeneration,
                    op: enriched.op,
                    path: enriched.path,
                    payload: enriched.payload,
                    casExpectedRevision: enriched.casExpectedRevision,
                    casExpectedGeneration: enriched.casExpectedGeneration
                )
                try store.enqueueMutation(pending, expectedGeneration: session.authGeneration)
                if store.isSessionCurrent(session) {
                    notifyWatchers(affectedPath: enriched.path)
                }
                return MutationReceipt(
                    revision: enriched.baseRevision,
                    generation: enriched.recordGeneration ?? 1,
                    status: .ok,
                    result: enriched.payload
                )
            }
        }

        try store.assertSessionCurrent(session, operation: "mutating records")
        let receipt = try await transport.executeMutate(enriched)
        try store.assertSessionCurrent(session, operation: "mutating records")
        // Refresh local cache for the mutated path when online
        if let resp = try? await transport.executeQuery(QueryRequest(path: enriched.path, exactGet: true)) {
            if store.isSessionCurrent(session) {
                _ = try? store.checkAndResetOnEpochChange(resp.databaseEpoch, expectedGeneration: session.authGeneration)
                if !resp.items.isEmpty {
                    try? store.putRecords(resp.items, databaseEpoch: resp.databaseEpoch, expectedGeneration: session.authGeneration)
                } else {
                    try? store.markAbsentFromServer(
                        path: enriched.path,
                        revision: max(receipt.revision, resp.snapshotRevision),
                        databaseEpoch: resp.databaseEpoch,
                        expectedGeneration: session.authGeneration
                    )
                }
            }
        }
        if store.isSessionCurrent(session) {
            notifyWatchers(affectedPath: enriched.path)
        }
        return receipt
    }

    private func flushPendingOutbox(session: OfflineSessionToken) async throws -> (
        flushedCount: Int,
        acknowledged: [MutationReceipt],
        rejected: [RejectedMutation],
        touchedPartitions: Set<String>
    ) {
        try store.assertSessionCurrent(session, operation: "flushing outbox")
        let pending = store.pendingOutbox()
        var flushedCount = 0
        var acknowledged: [MutationReceipt] = []
        var rejected: [RejectedMutation] = []
        var touchedPartitions = Set<String>()

        for mut in pending {
            // Re-verify authGeneration & identity BEFORE EACH queued mutation send.
            try store.assertSessionCurrent(session, operation: "flushing outbox")
            if let pid = store.resolvePartitionId(for: mut.path) {
                touchedPartitions.insert(pid)
            }
            do {
                let receipt = try await transport.executeMutate(mut.toEnvelope())
                try store.assertSessionCurrent(session, operation: "flushing outbox")
                if receipt.status != .ok {
                    throw ZdbError(code: receipt.status, message: "Mutation rejected with status \(receipt.status)")
                }
                try store.removeOutboxMutation(
                    clientId: mut.clientId,
                    mutationId: mut.mutationId,
                    expectedGeneration: session.authGeneration
                )
                flushedCount += 1
                acknowledged.append(receipt)
                await refreshLocalCacheAfterAck(path: mut.path, receipt: receipt, session: session)
            } catch let err as ZdbError {
                try store.assertSessionCurrent(session, operation: "flushing outbox")
                if Self.isConflictError(err.code), let resolver = getConflictResolver() {
                    let resolvedOutcome = try await resolveOutboxConflict(
                        originalMutation: mut,
                        initialError: err,
                        resolver: resolver,
                        session: session
                    )
                    switch resolvedOutcome {
                    case .resolved(let receipt):
                        try store.removeOutboxMutation(
                            clientId: mut.clientId,
                            mutationId: mut.mutationId,
                            expectedGeneration: session.authGeneration
                        )
                        flushedCount += 1
                        acknowledged.append(receipt)
                        await refreshLocalCacheAfterAck(path: mut.path, receipt: receipt, session: session)
                    case .discarded(let finalErr):
                        try store.removeOutboxMutation(
                            clientId: mut.clientId,
                            mutationId: mut.mutationId,
                            expectedGeneration: session.authGeneration
                        )
                        rejected.append(RejectedMutation(mutation: mut, error: finalErr))
                    case .unresolved(let finalErr):
                        try store.recordConflict(
                            PendingConflict(mutation: mut, statusCode: finalErr.code, message: finalErr.message),
                            expectedGeneration: session.authGeneration
                        )
                        rejected.append(RejectedMutation(mutation: mut, error: finalErr))
                    }
                } else if Self.isPermanentRejection(err.code) {
                    // Durably retain rejected/conflicted entry in pendingConflicts() instead of silently deleting it
                    try store.recordConflict(
                        PendingConflict(mutation: mut, statusCode: err.code, message: err.message),
                        expectedGeneration: session.authGeneration
                    )
                    rejected.append(RejectedMutation(mutation: mut, error: err))
                } else {
                    throw err
                }
            }
        }
        return (flushedCount, acknowledged, rejected, touchedPartitions)
    }

    private enum OutboxConflictOutcome {
        case resolved(MutationReceipt)
        case discarded(ZdbError)
        case unresolved(ZdbError)
    }

    private func refreshLocalCacheAfterAck(
        path: String,
        receipt: MutationReceipt,
        session: OfflineSessionToken
    ) async {
        if let resp = try? await transport.executeQuery(QueryRequest(path: path, exactGet: true)) {
            if store.isSessionCurrent(session) {
                _ = try? store.checkAndResetOnEpochChange(resp.databaseEpoch, expectedGeneration: session.authGeneration)
                if !resp.items.isEmpty {
                    try? store.putRecords(resp.items, databaseEpoch: resp.databaseEpoch, expectedGeneration: session.authGeneration)
                } else {
                    try? store.markAbsentFromServer(
                        path: path,
                        revision: max(receipt.revision, resp.snapshotRevision),
                        databaseEpoch: resp.databaseEpoch,
                        expectedGeneration: session.authGeneration
                    )
                }
            }
        }
    }

    private func resolveOutboxConflict(
        originalMutation: PendingMutation,
        initialError: ZdbError,
        resolver: ZdbConflictResolver,
        session: OfflineSessionToken
    ) async throws -> OutboxConflictOutcome {
        let boundaryPath = store.boundaries.resolve(originalMutation.path)?.boundaryPath ?? originalMutation.path
        let maxConflictRetries = 3
        var curMut = originalMutation
        var curErr = initialError

        for _ in 0..<maxConflictRetries {
            try store.assertSessionCurrent(session, operation: "resolving conflict")

            var serverRecord: RecordEnvelope? = nil
            var serverValue: ZdbValue = .absent
            if let resp = try? await transport.executeQuery(QueryRequest(path: boundaryPath, exactGet: true)) {
                try store.assertSessionCurrent(session, operation: "resolving conflict")
                _ = try? store.checkAndResetOnEpochChange(resp.databaseEpoch, expectedGeneration: session.authGeneration)
                if !resp.items.isEmpty {
                    try? store.putRecords(resp.items, databaseEpoch: resp.databaseEpoch, expectedGeneration: session.authGeneration)
                    if let first = resp.items.first, !first.deleted {
                        serverRecord = first
                        serverValue = first.payload
                    }
                } else {
                    try? store.markAbsentFromServer(
                        path: boundaryPath,
                        revision: resp.snapshotRevision,
                        databaseEpoch: resp.databaseEpoch,
                        expectedGeneration: session.authGeneration
                    )
                }
            } else if let cached = store.cachedRecord(at: boundaryPath) {
                serverRecord = cached
                serverValue = cached.payload
            }

            let localOverlay = store.readWithOverlay(at: boundaryPath)
            let localValue = localOverlay.data.isAbsent ? curMut.payload : localOverlay.data

            let ctx = ZdbConflictContext(
                mutation: curMut,
                code: curErr.code,
                message: curErr.message,
                localValue: localValue,
                serverValue: serverValue,
                serverRecord: serverRecord
            )
            let decision = try await resolver(ctx)
            try store.assertSessionCurrent(session, operation: "resolving conflict")

            guard let resolution = decision else {
                return .unresolved(curErr)
            }
            switch resolution {
            case .discard:
                return .discarded(curErr)
            case .retryWith(let newValue, let opOpt, let genOpt, let casRevOpt, let casGenOpt):
                let nextOp = opOpt ?? curMut.op
                let nextMutationId = transport.nextMutationId()
                let nextGen: UInt64?
                if let explicitGen = genOpt {
                    nextGen = explicitGen
                } else if curMut.recordGeneration != nil {
                    nextGen = serverRecord?.generation
                } else {
                    nextGen = nil
                }
                let nextCasRev = casRevOpt ?? (nextOp == .compareAndSet ? (serverRecord?.revision ?? curMut.casExpectedRevision) : curMut.casExpectedRevision)
                let nextCasGen = casGenOpt ?? (nextOp == .compareAndSet ? (serverRecord?.generation ?? curMut.casExpectedGeneration) : curMut.casExpectedGeneration)

                let retryEnv = MutationEnvelope(
                    clientId: curMut.clientId,
                    mutationId: nextMutationId,
                    baseRevision: serverRecord?.revision ?? curMut.baseRevision,
                    recordGeneration: nextGen,
                    op: nextOp,
                    path: curMut.path,
                    payload: newValue,
                    casExpectedRevision: nextCasRev,
                    casExpectedGeneration: nextCasGen
                )

                do {
                    let receipt = try await transport.executeMutate(retryEnv)
                    try store.assertSessionCurrent(session, operation: "resolving conflict")
                    if receipt.status == .ok {
                        return .resolved(receipt)
                    }
                    let nextErr = ZdbError(code: receipt.status, message: "Conflict retry rejected with status \(receipt.status)")
                    if Self.isConflictError(receipt.status) {
                        curMut = PendingMutation(
                            clientId: curMut.clientId,
                            mutationId: nextMutationId,
                            baseRevision: retryEnv.baseRevision,
                            recordGeneration: nextGen,
                            op: nextOp,
                            path: curMut.path,
                            payload: newValue,
                            casExpectedRevision: nextCasRev,
                            casExpectedGeneration: nextCasGen
                        )
                        curErr = nextErr
                        continue
                    }
                    return .unresolved(nextErr)
                } catch let retryErr as ZdbError {
                    try store.assertSessionCurrent(session, operation: "resolving conflict")
                    if Self.isConflictError(retryErr.code) {
                        curMut = PendingMutation(
                            clientId: curMut.clientId,
                            mutationId: nextMutationId,
                            baseRevision: retryEnv.baseRevision,
                            recordGeneration: nextGen,
                            op: nextOp,
                            path: curMut.path,
                            payload: newValue,
                            casExpectedRevision: nextCasRev,
                            casExpectedGeneration: nextCasGen
                        )
                        curErr = retryErr
                        continue
                    }
                    if Self.isPermanentRejection(retryErr.code) {
                        return .unresolved(retryErr)
                    }
                    throw retryErr
                }
            }
        }
        return .unresolved(curErr)
    }

    private func getConflictResolver() -> ZdbConflictResolver? {
        lock.lock()
        defer { lock.unlock() }
        return conflictResolver
    }

    private func registerWatcher(_ entry: WatcherEntry) {
        lock.lock()
        watchers[entry.id] = entry
        lock.unlock()
    }

    private func getTokenRefresher() -> (@Sendable () async throws -> String?)? {
        lock.lock()
        defer { lock.unlock() }
        return tokenRefresher
    }

    internal func addWatch(
        path: String,
        isCollection: Bool,
        query: QueryRequest?,
        callback: @escaping @Sendable (ResultEnvelope<[RecordEnvelope]>) -> Void
    ) async throws -> () -> Void {
        if let q = query {
            try Self.validateWatchSupported(q)
            if isOnline {
                try Self.validateOnlinePageCursor(q)
            }
        }
        let id = UUID()
        let entry = WatcherEntry(id: id, path: path, isCollection: isCollection, query: query, callback: callback)
        registerWatcher(entry)

        if !store.isIdentityLocked {
            let session = store.captureSession()
            if isCollection, let q = query {
                let env = try await executeList(q)
                if store.isSessionCurrent(session) {
                    callback(env)
                }
            } else {
                let env = try await executeExactGet(QueryRequest(path: path, exactGet: true))
                if store.isSessionCurrent(session) {
                    let rec = RecordEnvelope(
                        partitionId: "",
                        path: path,
                        revision: env.revision,
                        generation: 1,
                        deleted: env.data.isAbsent,
                        payload: env.data
                    )
                    callback(ResultEnvelope(
                        data: env.data.isAbsent ? [] : [rec],
                        source: env.source,
                        complete: env.complete,
                        pendingWrites: env.pendingWrites,
                        revision: env.revision,
                        databaseEpoch: env.databaseEpoch
                    ))
                }
            }
        }

        return { [weak self] in
            guard let self = self else { return }
            self.lock.lock()
            self.watchers.removeValue(forKey: id)
            self.lock.unlock()
        }
    }

    private func notifyWatchers(affectedPath: String? = nil) {
        lock.lock()
        let currentWatchers = Array(watchers.values)
        lock.unlock()

        for w in currentWatchers {
            if let ap = affectedPath {
                let related = w.path == ap || ap.hasPrefix(w.path + "/") || w.path.hasPrefix(ap + "/") || w.path == "/"
                if !related { continue }
            }
            if w.isCollection, let q = w.query {
                if let env = try? store.queryWithOverlay(q) {
                    w.callback(env)
                }
            } else {
                let env = store.readWithOverlay(at: w.path)
                let recs: [RecordEnvelope] = env.data.isAbsent ? [] : [
                    RecordEnvelope(
                        partitionId: "",
                        path: w.path,
                        revision: env.revision,
                        generation: 1,
                        deleted: false,
                        payload: env.data
                    )
                ]
                w.callback(ResultEnvelope(
                    data: recs,
                    source: env.source,
                    complete: env.complete,
                    pendingWrites: env.pendingWrites,
                    revision: env.revision,
                    databaseEpoch: env.databaseEpoch
                ))
            }
        }
    }

    /// Resumable 6-step offline reconnection sequence (SPEC §4.1):
    /// 1. Refresh JWT
    /// 2. Flush pending outbox mutations idempotently
    /// 3. Reconcile ACKs and permanent rejections
    /// 4. Pull deltas from Cursor (clean snapshot reset on `databaseEpoch` change or `CURSOR_EXPIRED`)
    /// 5. Re-apply remaining pending outbox mutations to optimistic overlay
    /// 6. Emit updated snapshots to UI subscribers
    internal func executeExplain(_ req: QueryRequest) async throws -> ExplainReport {
        _ = try store.requireUnlockedSession("explaining query")
        try Self.validateOnlinePageCursor(req)
        return try await transport.executeExplain(req)
    }

    internal func executeTx(_ tx: TxRequest) async throws -> MutationReceipt {
        let session = try store.requireUnlockedSession("executing transaction")
        let receipt = try await transport.executeTx(tx)
        try store.assertSessionCurrent(session, operation: "executing transaction")
        return receipt
    }

    public func reconnect(
        partitions: [String] = [],
        onTokenRefresh: (@Sendable () async throws -> String?)? = nil
    ) async throws -> ReconnectReport {
        if store.isAuthTransitionInProgress {
            throw ZdbError(
                code: .permissionDenied,
                message: "Offline store authentication transition is in progress; cannot reconnect while authenticate() is in flight"
            )
        }
        // 1. Refresh JWT & reconcile identity BEFORE flushing outbox
        var identityReset = false
        let refresher = onTokenRefresh ?? getTokenRefresher()
        if let token = try await refresher?() {
            let (_, didReset) = try await performAuthentication(token)
            identityReset = didReset
        }

        // Never replay outbox if identity is still locked or an auth transition is in progress!
        let session = try store.requireUnlockedSession("reconnecting and replaying outbox")

        setOnline(true)

        // 2 & 3. Flush pending outbox idempotently & reconcile ACKs / permanent rejections
        let flushRes = try await flushPendingOutbox(session: session)
        try store.assertSessionCurrent(session, operation: "reconnecting")

        // 4. Pull deltas from Cursor & detect databaseEpoch reset
        var epochReset = false
        var cursorExpired = false
        var incomplete = false
        var pulledEvents = 0
        let meta = store.metadata()
        var targetPartitions = Set(partitions)
        for p in meta.partitionRevisions.keys {
            targetPartitions.insert(p)
        }
        for p in meta.partitionCheckpoints.keys {
            targetPartitions.insert(p)
        }
        for p in flushRes.touchedPartitions {
            targetPartitions.insert(p)
        }

        targetPartitions.formUnion(store.recoveryPartitions())
        for watcher in getWatcherSnapshotList() {
            if let request = watcher.query {
                if let id = store.boundaries.resolveCollectionPartition(request.path) { targetPartitions.insert(id) }
            } else if let boundary = store.boundaries.resolve(watcher.path) {
                targetPartitions.insert(boundary.partitionId)
            }
        }
        let sortedPartitions = targetPartitions.sorted()
        var partitionIdx = 0
        var epochRestartCount = 0
        let maxEpochRestarts = 2

        while partitionIdx < sortedPartitions.count {
            let pid = sortedPartitions[partitionIdx]
            try store.assertSessionCurrent(session, operation: "reconnecting")
            var curCp = store.partitionCheckpoint(for: pid)
            var pages = 0
            var restartAllForEpoch = false
            do {
                while pages < maxSyncPullPages {
                    pages += 1
                    try store.assertSessionCurrent(session, operation: "reconnecting")
                    let localEpoch = store.metadata().databaseEpoch
                    let expectedEpoch: UInt64? = localEpoch > 0 ? localEpoch : nil
                    let pull = try await transport.pullChanges(
                        partitionId: pid,
                        afterRevision: curCp.revision,
                        expectedEpoch: expectedEpoch,
                        afterOrdinal: curCp.ordinal
                    )
                    try store.assertSessionCurrent(session, operation: "reconnecting")
                    // If server epoch differs from our known localEpoch (> 0), DISCARD this
                    // obsolete-cursor response, clear local cache & checkpoints, update databaseEpoch,
                    // and restart syncPull cleanly from (0, nil) under the new epoch.
                    if localEpoch > 0 && pull.databaseEpoch != 0 && pull.databaseEpoch != localEpoch {
                        try store.resetForReconnect(
                            epoch: pull.databaseEpoch, targets: targetPartitions,
                            expectedGeneration: session.authGeneration
                        )
                        epochReset = true
                        pulledEvents = 0
                        if epochRestartCount < maxEpochRestarts {
                            epochRestartCount += 1
                            restartAllForEpoch = true
                        } else {
                            incomplete = true
                        }
                        break
                    }
                    if localEpoch == 0 && pull.databaseEpoch != 0 {
                        _ = try store.checkAndResetOnEpochChange(
                            pull.databaseEpoch,
                            expectedGeneration: session.authGeneration
                        )
                    }
                    if pull.snapshotRequired {
                        if try await !resyncPartitionSnapshot(partitionId: pid, session: session) {
                            incomplete = true
                        }
                        break
                    }
                    try store.applySyncPull(pull, partitionId: pid, expectedGeneration: session.authGeneration)
                    pulledEvents += pull.events.count
                    if !pull.hasMore {
                        break
                    }
                    if pages >= maxSyncPullPages {
                        incomplete = true
                        break
                    }
                    let nextCp = store.partitionCheckpoint(for: pid)
                    // No-progress guard against a misbehaving server returning hasMore=true without advancing
                    if nextCp == curCp {
                        incomplete = true
                        break
                    }
                    curCp = nextCp
                }
            } catch let err as ZdbError where err.code == .forceResync {
                try store.assertSessionCurrent(session, operation: "reconnecting")
                try store.resetForReconnect(epoch: 0, targets: targetPartitions, expectedGeneration: session.authGeneration)
                epochReset = true
                pulledEvents = 0
                if epochRestartCount < maxEpochRestarts {
                    epochRestartCount += 1
                    restartAllForEpoch = true
                } else {
                    incomplete = true
                }
            } catch let err as ZdbError where err.code == .cursorExpired {
                try store.assertSessionCurrent(session, operation: "reconnecting")
                cursorExpired = true
                if try await !resyncPartitionSnapshot(partitionId: pid, session: session) {
                    incomplete = true
                }
            }
            if restartAllForEpoch {
                partitionIdx = 0
            } else {
                partitionIdx += 1
            }
        }

        try store.assertSessionCurrent(session, operation: "reconnecting")
        // 5 & 6. Optimistic overlay automatically reflects remaining pending outbox; notify watchers
        notifyWatchers(affectedPath: nil)

        return ReconnectReport(
            flushedCount: flushRes.flushedCount,
            acknowledged: flushRes.acknowledged,
            rejected: flushRes.rejected,
            epochReset: epochReset,
            pulledEvents: pulledEvents,
            identityReset: identityReset,
            incomplete: incomplete,
            cursorExpired: cursorExpired
        )
    }

    private func getWatcherSnapshotList() -> [WatcherEntry] {
        lock.lock()
        defer { lock.unlock() }
        return Array(watchers.values)
    }

    private func refreshRequests(for seed: OfflineStore.PartitionRefresh) -> [QueryRequest] {
        let id = seed.partitionId
        var paths = Set(seed.records.values.filter { !$0.deleted }.map { $0.path })
        paths.formUnion(seed.retryPaths ?? [])
        var queries: [QueryRequest] = []
        for watcher in getWatcherSnapshotList() {
            if let request = watcher.query {
                guard request.pageCursor?.queryHash != 0,
                      store.boundaries.resolveCollectionPartition(request.path) == id else { continue }
                // The watched page is a presentation choice. A fresh snapshot
                // starts at the first row and must repopulate whole records.
                queries.append(request.resuming(at: nil, fullRows: true))
            } else if let boundary = store.boundaries.resolve(watcher.path), boundary.partitionId == id {
                paths.insert(boundary.boundaryPath)
            }
        }
        if paths.isEmpty && queries.isEmpty, let path = store.boundaries.implicitCollection(for: id),
           store.boundaries.resolveCollectionPartition(path) == id {
            queries.append(QueryRequest(path: path))
        }
        return queries + paths.sorted().map { QueryRequest(path: $0, exactGet: true) }
    }

    private func readRefreshWindow(
        _ requests: [QueryRequest],
        session: OfflineSessionToken
    ) async -> [String: Result<QueryResponse, Error>] {
        await withTaskGroup(of: (String, Result<QueryResponse, Error>).self) { group in
            for request in requests {
                group.addTask { [store, transport] in
                    do {
                        try Task.checkCancellation()
                        try store.assertSessionCurrent(session, operation: "resyncing partition")
                        let response = try await transport.executeQuery(request)
                        return (request.path, .success(response))
                    } catch {
                        return (request.path, .failure(error))
                    }
                }
            }
            var results: [String: Result<QueryResponse, Error>] = [:]
            for await (path, result) in group { results[path] = result }
            return results
        }
    }

    private func resyncPartitionSnapshot(
        partitionId: String,
        session: OfflineSessionToken
    ) async throws -> Bool {
        let seed = try store.beginPartitionRefresh(partitionId, expectedGeneration: session.authGeneration)
        var epoch = seed.epoch
        var floor: UInt64?
        var records: [String: RecordEnvelope] = [:]
        var coverage: [(QueryRequest, UInt64)] = []
        let requests = refreshRequests(for: seed)
        var pending: [String: Result<QueryResponse, Error>] = [:]
        for (index, root) in requests.enumerated() {
            // Only complete rows enter records. A projection, count or
            // missing match cannot replace a cached document read.
            if root.exactGet && records[root.path] != nil { continue }
            var collected = Set<String>()
            var continuations = Set<String>()
            var request = root
            var pages = 0
            var snapshot: UInt64?
            while true {
                try Task.checkCancellation()
                try store.assertSessionCurrent(session, operation: "resyncing partition")
                let page: QueryResponse
                do {
                    if root.exactGet && transport is any ConcurrentQueryTransport {
                        if pending[root.path] == nil {
                            var batch: [QueryRequest] = []
                            for item in requests[index...] {
                                guard item.exactGet, batch.count < 8 else { break }
                                if records[item.path] == nil { batch.append(item) }
                            }
                            pending = await readRefreshWindow(batch, session: session)
                            try Task.checkCancellation()
                            try store.assertSessionCurrent(session, operation: "resyncing partition")
                            // A denial takes precedence over a transport failure.
                            for case .failure(let error) in pending.values {
                                if (error as? ZdbError)?.code == .permissionDenied { throw error }
                            }
                        }
                        guard let reply = pending.removeValue(forKey: root.path) else { return false }
                        if case .failure(let error) = reply,
                           error is URLError || (error as? ZdbError)?.code == .internalError {
                            page = try await transport.executeQuery(root)
                        } else {
                            page = try reply.get()
                        }
                    } else {
                        page = try await transport.executeQuery(request)
                    }
                } catch {
                    try Task.checkCancellation()
                    try store.assertSessionCurrent(session, operation: "resyncing partition")
                    if error is CancellationError { throw error }
                    if let status = (error as? ZdbError)?.code, status == .permissionDenied {
                        _ = try store.resetPartitionCache(partitionId, expectedGeneration: session.authGeneration)
                        throw error
                    }
                    return false
                }
                try Task.checkCancellation()
                try store.assertSessionCurrent(session, operation: "resyncing partition")
                guard epoch == 0 || page.databaseEpoch == epoch,
                      snapshot == nil || snapshot == page.snapshotRevision,
                      !root.exactGet || page.items.count <= 1,
                      page.items.allSatisfy({
                          $0.partitionId == partitionId &&
                            (root.exactGet ? $0.path == root.path : collected.insert($0.path).inserted)
                      })
                else { return false }
                epoch = page.databaseEpoch
                snapshot = page.snapshotRevision
                // A masked empty read has revision zero. It cannot justify
                // advancing past a change seen only by a later scope.
                floor = min(floor ?? page.snapshotRevision, page.snapshotRevision)
                if root.projection.isEmpty && !root.countOnly {
                    for row in page.items where row.revision >= (records[row.path]?.revision ?? 0) {
                        records[row.path] = row
                    }
                }
                guard let cursor = page.nextPageCursor else {
                    coverage.append((root, page.snapshotRevision))
                    break
                }
                pages += 1
                guard !root.exactGet, pages < maxSyncPullPages, continuations.insert(cursor.lastPath).inserted,
                      cursor.queryHash != 0, cursor.databaseEpoch == epoch,
                      cursor.snapshotRevision == page.snapshotRevision else { return false }
                if let previous = request.pageCursor,
                   previous.queryHash != cursor.queryHash || previous.securityVersion != cursor.securityVersion {
                    return false
                }
                request = root.resuming(at: cursor)
            }
        }
        guard let floor else { return false }
        try Task.checkCancellation()
        return try store.commitPartitionRefresh(
            seed, replacements: records, epoch: epoch, revision: floor, coverage: coverage,
            expectedGeneration: session.authGeneration
        )
    }

    private static func isConflictError(_ code: ZdbStatusCode) -> Bool {
        switch code {
        case .receiptExpired, .casConflict, .generationMismatch, .txConflict:
            return true
        default:
            return false
        }
    }

    private static func isPermanentRejection(_ code: ZdbStatusCode) -> Bool {
        switch code {
        case .generationMismatch,
             .recordDeleted,
             .casConflict,
             .txConflict,
             .crossPartitionTxNotSupported,
             .typeMismatch,
             .numericOverflow,
             .receiptExpired,
             .batchLimitExceeded,
             .permissionDenied,
             .recordTooLarge,
             .schemaValidationFailed,
             .arrayIndexLimitExceeded,
             .invalidPath,
             .invalidArgument:
            return true
        default:
            return false
        }
    }
}

// MARK: - Fluent Builder

public final class ZdbBuilder: @unchecked Sendable {
    private let client: ZdbClient
    private let path: String
    private var filters: [QueryFilter] = []
    private var orGroupsList: [[QueryFilter]] = []
    private var fulltextVal: FulltextQuery?
    private var orderByList: [QueryOrderBy] = []
    private var limitVal: UInt32?
    private var shallowVal = false
    private var depthVal: UInt16?
    private var projectionList: [String] = []
    private var countOnlyVal = false
    private var includeRefsList: [String] = []
    private var pageCursorVal: PageCursor?
    private var vectorVal: VectorQuery?
    private var hybridVal: HybridRrfSpec?
    private var aggExprs: [AggExpr] = []
    private var groupByFields: [String] = []
    private var groupOrderByList: [QueryOrderBy] = []
    private var groupLimitVal: UInt32?
    private var geoVal: GeoQuery?
    private var collectionGroupVal: CollectionGroupSpec?
    private var hasQueryModifiers = false

    internal init(client: ZdbClient, path: String) {
        self.client = client
        self.path = path
    }

    @discardableResult
    public func `where`(_ field: String, _ op: FilterOp, _ value: ZdbValue) -> ZdbBuilder {
        hasQueryModifiers = true
        filters.append(QueryFilter(field: field, op: op, value: value))
        return self
    }

    @discardableResult
    public func `where`(_ field: String, _ op: String, _ value: ZdbValue) throws -> ZdbBuilder {
        hasQueryModifiers = true
        filters.append(QueryFilter(field: field, op: try FilterOp.parse(op), value: value))
        return self
    }

    @discardableResult
    public func or(_ groups: [[QueryFilter]]) -> ZdbBuilder {
        hasQueryModifiers = true
        orGroupsList.append(contentsOf: groups)
        return self
    }

    @discardableResult
    public func fulltext(_ query: String, field: String = "") -> ZdbBuilder {
        hasQueryModifiers = true
        fulltextVal = FulltextQuery(field: field, query: query)
        return self
    }

    @discardableResult
    public func orderBy(_ field: String, _ direction: SortDirection = .asc) -> ZdbBuilder {
        hasQueryModifiers = true
        orderByList.append(QueryOrderBy(field: field, direction: direction))
        return self
    }

    @discardableResult
    public func orderBy(_ field: String, _ direction: String) throws -> ZdbBuilder {
        hasQueryModifiers = true
        orderByList.append(QueryOrderBy(field: field, direction: try SortDirection.parse(direction)))
        return self
    }

    @discardableResult
    public func limit(_ n: UInt32) -> ZdbBuilder {
        hasQueryModifiers = true
        limitVal = n
        return self
    }

    @discardableResult
    public func shallow(_ enabled: Bool = true) -> ZdbBuilder {
        hasQueryModifiers = true
        shallowVal = enabled
        return self
    }

    @discardableResult
    public func depth(_ n: UInt16) -> ZdbBuilder {
        hasQueryModifiers = true
        depthVal = n
        return self
    }

    @discardableResult
    public func select(_ fields: String...) -> ZdbBuilder {
        hasQueryModifiers = true
        projectionList.append(contentsOf: fields)
        return self
    }

    @discardableResult
    public func countOnly(_ enabled: Bool = true) -> ZdbBuilder {
        hasQueryModifiers = true
        countOnlyVal = enabled
        return self
    }

    @discardableResult
    public func include(_ refFields: String...) -> ZdbBuilder {
        includeRefsList.append(contentsOf: refFields)
        return self
    }

    @discardableResult
    public func cursor(_ pc: PageCursor) -> ZdbBuilder {
        hasQueryModifiers = true
        pageCursorVal = pc
        return self
    }

    @discardableResult
    public func nearVector(
        _ field: String,
        _ values: [Float],
        metric: VectorMetric = .cosine,
        efSearch: UInt16 = 0,
        maxDistance: Float? = nil
    ) throws -> ZdbBuilder {
        let vq = VectorQuery(
            field: field,
            values: values,
            metric: metric,
            efSearch: efSearch,
            maxDistance: maxDistance
        )
        try vq.validate()
        hasQueryModifiers = true
        vectorVal = vq
        return self
    }

    @discardableResult
    public func hybrid(_ spec: HybridRrfSpec = HybridRrfSpec()) throws -> ZdbBuilder {
        try spec.validate()
        hasQueryModifiers = true
        hybridVal = spec
        return self
    }

    @discardableResult
    public func bm25(
        rrfK: UInt32 = 60,
        k1: Float = 1.2,
        b: Float = 0.75,
        bm25K: UInt32 = 0,
        candidateMultiplier: UInt16 = 4,
        ftMatchMode: FulltextMatchMode = .allTerms
    ) throws -> ZdbBuilder {
        let spec = HybridRrfSpec(
            bm25Only: true,
            rrfK: rrfK,
            bm25Weight: 1.0,
            vectorWeight: 0.0,
            bm25K1: k1,
            bm25B: b,
            bm25K: bm25K,
            vectorK: 0,
            candidateMultiplier: candidateMultiplier,
            ftMatchMode: ftMatchMode
        )
        return try hybrid(spec)
    }

    @discardableResult
    public func aggregate(_ aggs: [AggExpr]) throws -> ZdbBuilder {
        let candidate = AggregateSpec(
            groupBy: groupByFields,
            aggs: aggExprs + aggs,
            groupLimit: groupLimitVal,
            groupOrderBy: groupOrderByList
        )
        try candidate.validate()
        hasQueryModifiers = true
        aggExprs.append(contentsOf: aggs)
        return self
    }

    @discardableResult
    public func aggregate(_ aggs: AggExpr...) throws -> ZdbBuilder {
        try aggregate(aggs)
    }

    @discardableResult
    public func groupBy(_ fields: [String]) -> ZdbBuilder {
        hasQueryModifiers = true
        groupByFields.append(contentsOf: fields)
        return self
    }

    @discardableResult
    public func groupBy(_ fields: String...) -> ZdbBuilder {
        groupBy(fields)
    }

    @discardableResult
    public func groupOrderBy(_ field: String, _ direction: SortDirection = .asc) -> ZdbBuilder {
        hasQueryModifiers = true
        groupOrderByList.append(QueryOrderBy(field: field, direction: direction))
        return self
    }

    @discardableResult
    public func groupOrderBy(_ field: String, _ direction: String) throws -> ZdbBuilder {
        groupOrderBy(field, try SortDirection.parse(direction))
    }

    @discardableResult
    public func groupLimit(_ n: UInt32) -> ZdbBuilder {
        hasQueryModifiers = true
        groupLimitVal = n
        return self
    }

    @discardableResult
    public func nearGeo(
        _ field: String,
        lat: Double,
        lng: Double,
        radiusMeters: Double
    ) throws -> ZdbBuilder {
        let gq = GeoQuery.near(field: field, lat: lat, lng: lng, radiusMeters: radiusMeters)
        try gq.validate()
        hasQueryModifiers = true
        geoVal = gq
        return self
    }

    @discardableResult
    public func withinBox(
        _ field: String,
        minLat: Double,
        minLng: Double,
        maxLat: Double,
        maxLng: Double
    ) throws -> ZdbBuilder {
        let gq = GeoQuery.withinBox(
            field: field,
            minLat: minLat,
            minLng: minLng,
            maxLat: maxLat,
            maxLng: maxLng
        )
        try gq.validate()
        hasQueryModifiers = true
        geoVal = gq
        return self
    }

    @discardableResult
    public func collectionGroup(
        _ collectionId: String,
        scopePrefix: String? = nil,
        minDepth: UInt16? = nil,
        maxDepth: UInt16? = nil
    ) throws -> ZdbBuilder {
        let cg = CollectionGroupSpec(
            collectionId: collectionId,
            scopePrefix: scopePrefix,
            minDepth: minDepth,
            maxDepth: maxDepth
        )
        try cg.validate()
        hasQueryModifiers = true
        collectionGroupVal = cg
        return self
    }

    public func buildRequest(exactGet: Bool) -> QueryRequest {
        let aggSpec: AggregateSpec? = aggExprs.isEmpty
            ? nil
            : AggregateSpec(
                groupBy: groupByFields,
                aggs: aggExprs,
                groupLimit: groupLimitVal,
                groupOrderBy: groupOrderByList
            )
        let effectivePath = collectionGroupVal != nil ? (collectionGroupVal!.scopePrefix ?? "/") : path
        return QueryRequest(
            path: effectivePath,
            shallow: shallowVal,
            depth: depthVal,
            filters: filters,
            orGroups: orGroupsList,
            fulltext: fulltextVal,
            vector: vectorVal,
            hybrid: hybridVal,
            aggregate: aggSpec,
            geo: geoVal,
            collectionGroup: collectionGroupVal,
            orderBy: orderByList,
            limit: limitVal,
            pageCursor: pageCursorVal,
            projection: projectionList,
            countOnly: countOnlyVal,
            includeRefs: includeRefsList,
            exactGet: exactGet
        )
    }

    public func get() async throws -> ResultEnvelope<ZdbValue> {
        try await client.executeExactGet(buildRequest(exactGet: true))
    }

    public func list() async throws -> ResultEnvelope<[RecordEnvelope]> {
        try await client.executeList(buildRequest(exactGet: false))
    }

    public func executeAggregate() async throws -> ResultEnvelope<AggregateResult> {
        try await client.executeAggregate(buildRequest(exactGet: false))
    }

    public func count() async throws -> ResultEnvelope<UInt64> {
        countOnlyVal = true
        hasQueryModifiers = true
        return try await client.executeCount(buildRequest(exactGet: false))
    }

    public func explain() async throws -> ExplainReport {
        try await client.executeExplain(buildRequest(exactGet: false))
    }

    public func watch(_ callback: @escaping @Sendable (ResultEnvelope<[RecordEnvelope]>) -> Void) async throws -> () -> Void {
        if hybridVal != nil {
            throw ZdbError(code: .invalidArgument, message: "watch() is not supported on hybrid queries")
        }
        if vectorVal != nil {
            throw ZdbError(code: .invalidArgument, message: "watch() is not supported on vector queries")
        }
        if !aggExprs.isEmpty || !groupByFields.isEmpty || !groupOrderByList.isEmpty || groupLimitVal != nil {
            throw ZdbError(code: .invalidArgument, message: "watch() is not supported on aggregate queries")
        }
        if collectionGroupVal != nil {
            throw ZdbError(code: .invalidArgument, message: "watch() is not supported on collectionGroup queries")
        }
        if geoVal != nil {
            throw ZdbError(code: .invalidArgument, message: "watch() is not supported on geo queries")
        }
        let query = hasQueryModifiers ? buildRequest(exactGet: false) : nil
        return try await client.addWatch(path: path, isCollection: hasQueryModifiers, query: query, callback: callback)
    }

    private func assertNotCollectionGroup(_ opName: String) throws {
        if collectionGroupVal != nil {
            throw ZdbError(code: .invalidArgument, message: "\(opName)() is not supported on collectionGroup queries")
        }
    }

    @discardableResult
    public func set(_ value: ZdbValue, options: MutationOptions = MutationOptions()) async throws -> MutationReceipt {
        try assertNotCollectionGroup("set")
        return try await client.executeMutate(MutationEnvelope(
            clientId: options.clientId ?? client.transport.defaultClientId,
            mutationId: options.mutationId ?? client.transport.nextMutationId(),
            baseRevision: options.baseRevision ?? 0,
            recordGeneration: options.recordGeneration,
            op: .set,
            path: path,
            payload: value
        ))
    }

    @discardableResult
    public func patch(_ fields: [String: ZdbValue], options: MutationOptions = MutationOptions()) async throws -> MutationReceipt {
        try assertNotCollectionGroup("patch")
        return try await client.executeMutate(MutationEnvelope(
            clientId: options.clientId ?? client.transport.defaultClientId,
            mutationId: options.mutationId ?? client.transport.nextMutationId(),
            baseRevision: options.baseRevision ?? 0,
            recordGeneration: options.recordGeneration,
            op: .patch,
            path: path,
            payload: .object(fields)
        ))
    }

    @discardableResult
    public func increment(_ delta: Int64, options: MutationOptions = MutationOptions()) async throws -> MutationReceipt {
        try assertNotCollectionGroup("increment")
        return try await client.executeMutate(MutationEnvelope(
            clientId: options.clientId ?? client.transport.defaultClientId,
            mutationId: options.mutationId ?? client.transport.nextMutationId(),
            baseRevision: options.baseRevision ?? 0,
            recordGeneration: options.recordGeneration,
            op: .increment,
            path: path,
            payload: .int64(delta)
        ))
    }

    @discardableResult
    public func increment(_ delta: Double, options: MutationOptions = MutationOptions()) async throws -> MutationReceipt {
        try assertNotCollectionGroup("increment")
        return try await client.executeMutate(MutationEnvelope(
            clientId: options.clientId ?? client.transport.defaultClientId,
            mutationId: options.mutationId ?? client.transport.nextMutationId(),
            baseRevision: options.baseRevision ?? 0,
            recordGeneration: options.recordGeneration,
            op: .increment,
            path: path,
            payload: .float64(delta)
        ))
    }

    @discardableResult
    public func compareAndSet(
        expectedRevision: UInt64,
        expectedGeneration: UInt64,
        value: ZdbValue,
        options: MutationOptions = MutationOptions()
    ) async throws -> MutationReceipt {
        try assertNotCollectionGroup("compareAndSet")
        return try await client.executeMutate(MutationEnvelope(
            clientId: options.clientId ?? client.transport.defaultClientId,
            mutationId: options.mutationId ?? client.transport.nextMutationId(),
            baseRevision: options.baseRevision ?? 0,
            recordGeneration: options.recordGeneration,
            op: .compareAndSet,
            path: path,
            payload: value,
            casExpectedRevision: expectedRevision,
            casExpectedGeneration: expectedGeneration
        ))
    }

    @discardableResult
    public func delete(options: MutationOptions = MutationOptions()) async throws -> MutationReceipt {
        try assertNotCollectionGroup("delete")
        return try await client.executeMutate(MutationEnvelope(
            clientId: options.clientId ?? client.transport.defaultClientId,
            mutationId: options.mutationId ?? client.transport.nextMutationId(),
            baseRevision: options.baseRevision ?? 0,
            recordGeneration: options.recordGeneration,
            op: .delete,
            path: path,
            payload: .absent
        ))
    }

    @discardableResult
    public func transaction(
        partitionId: String,
        readSet: [ReadSetEntry] = [],
        rangeReads: [RangeReadEntry] = [],
        ops: [TxSubOp],
        options: MutationOptions = MutationOptions()
    ) async throws -> MutationReceipt {
        try assertNotCollectionGroup("transaction")
        return try await client.executeTx(TxRequest(
            clientId: options.clientId ?? client.transport.defaultClientId,
            mutationId: options.mutationId ?? client.transport.nextMutationId(),
            baseRevision: options.baseRevision ?? 0,
            partitionId: partitionId,
            readSet: readSet,
            rangeReads: rangeReads,
            ops: ops
        ))
    }
}

/// Dedicated read-only query builder for `client.collectionGroup(...)`.
/// Supports query/filter/geo/aggregate/orderBy/limit/pageCursor/get/list/count/explain
/// without exposing document write methods (`set`, `patch`, `increment`, `compareAndSet`, `delete`, `transaction`)
/// or realtime `watch()`.
public final class ZdbCollectionGroupBuilder: @unchecked Sendable {
    public let collectionId: String
    public let scopePrefix: String?
    public let minDepth: UInt16?
    public let maxDepth: UInt16?
    private let builder: ZdbBuilder

    internal init(client: ZdbClient, spec: CollectionGroupSpec) throws {
        try spec.validate()
        self.collectionId = spec.collectionId
        self.scopePrefix = spec.scopePrefix
        self.minDepth = spec.minDepth
        self.maxDepth = spec.maxDepth
        let b = ZdbBuilder(client: client, path: spec.scopePrefix ?? "/")
        _ = try b.collectionGroup(
            spec.collectionId,
            scopePrefix: spec.scopePrefix,
            minDepth: spec.minDepth,
            maxDepth: spec.maxDepth
        )
        self.builder = b
    }

    @discardableResult
    public func `where`(_ field: String, _ op: FilterOp, _ value: ZdbValue) -> ZdbCollectionGroupBuilder {
        _ = builder.where(field, op, value)
        return self
    }

    @discardableResult
    public func `where`(_ field: String, _ op: String, _ value: ZdbValue) throws -> ZdbCollectionGroupBuilder {
        _ = try builder.where(field, op, value)
        return self
    }

    @discardableResult
    public func or(_ groups: [[QueryFilter]]) -> ZdbCollectionGroupBuilder {
        _ = builder.or(groups)
        return self
    }

    @discardableResult
    public func aggregate(_ aggs: [AggExpr]) throws -> ZdbCollectionGroupBuilder {
        _ = try builder.aggregate(aggs)
        return self
    }

    @discardableResult
    public func aggregate(_ aggs: AggExpr...) throws -> ZdbCollectionGroupBuilder {
        _ = try builder.aggregate(aggs)
        return self
    }

    @discardableResult
    public func groupBy(_ fields: [String]) -> ZdbCollectionGroupBuilder {
        _ = builder.groupBy(fields)
        return self
    }

    @discardableResult
    public func groupBy(_ fields: String...) -> ZdbCollectionGroupBuilder {
        _ = builder.groupBy(fields)
        return self
    }

    @discardableResult
    public func groupOrderBy(_ field: String, _ direction: SortDirection = .asc) -> ZdbCollectionGroupBuilder {
        _ = builder.groupOrderBy(field, direction)
        return self
    }

    @discardableResult
    public func groupOrderBy(_ field: String, _ direction: String) throws -> ZdbCollectionGroupBuilder {
        _ = try builder.groupOrderBy(field, direction)
        return self
    }

    @discardableResult
    public func groupLimit(_ n: UInt32) -> ZdbCollectionGroupBuilder {
        _ = builder.groupLimit(n)
        return self
    }

    @discardableResult
    public func nearGeo(
        _ field: String,
        lat: Double,
        lng: Double,
        radiusMeters: Double
    ) throws -> ZdbCollectionGroupBuilder {
        _ = try builder.nearGeo(field, lat: lat, lng: lng, radiusMeters: radiusMeters)
        return self
    }

    @discardableResult
    public func withinBox(
        _ field: String,
        minLat: Double,
        minLng: Double,
        maxLat: Double,
        maxLng: Double
    ) throws -> ZdbCollectionGroupBuilder {
        _ = try builder.withinBox(field, minLat: minLat, minLng: minLng, maxLat: maxLat, maxLng: maxLng)
        return self
    }

    @discardableResult
    public func orderBy(_ field: String, _ direction: SortDirection = .asc) -> ZdbCollectionGroupBuilder {
        _ = builder.orderBy(field, direction)
        return self
    }

    @discardableResult
    public func orderBy(_ field: String, _ direction: String) throws -> ZdbCollectionGroupBuilder {
        _ = try builder.orderBy(field, direction)
        return self
    }

    @discardableResult
    public func limit(_ n: UInt32) -> ZdbCollectionGroupBuilder {
        _ = builder.limit(n)
        return self
    }

    @discardableResult
    public func select(_ fields: String...) -> ZdbCollectionGroupBuilder {
        for f in fields {
            _ = builder.select(f)
        }
        return self
    }

    @discardableResult
    public func countOnly(_ enabled: Bool = true) -> ZdbCollectionGroupBuilder {
        _ = builder.countOnly(enabled)
        return self
    }

    @discardableResult
    public func include(_ refFields: String...) -> ZdbCollectionGroupBuilder {
        for rf in refFields {
            _ = builder.include(rf)
        }
        return self
    }

    @discardableResult
    public func cursor(_ pc: PageCursor) -> ZdbCollectionGroupBuilder {
        _ = builder.cursor(pc)
        return self
    }

    @discardableResult
    public func pageCursor(_ pc: PageCursor) -> ZdbCollectionGroupBuilder {
        _ = builder.cursor(pc)
        return self
    }

    public func buildRequest(exactGet: Bool = false) -> QueryRequest {
        builder.buildRequest(exactGet: exactGet)
    }

    public func get() async throws -> ResultEnvelope<[RecordEnvelope]> {
        try await builder.list()
    }

    public func list() async throws -> ResultEnvelope<[RecordEnvelope]> {
        try await builder.list()
    }

    public func executeAggregate() async throws -> ResultEnvelope<AggregateResult> {
        try await builder.executeAggregate()
    }

    public func count() async throws -> ResultEnvelope<UInt64> {
        try await builder.count()
    }

    public func explain() async throws -> ExplainReport {
        try await builder.explain()
    }
}
