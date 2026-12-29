import Foundation

public enum WireConstants {
    public static let magicBytes: UInt16 = 0x5A44
    public static let protocolVersion: UInt8 = 1
    public static let headerSize: Int = 16
    public static let maxFrameBytes: Int = 8 * 1024 * 1024
    public static let maxDepth: Int = 64
    public static let maxDecodeNodes: Int = 100_000
    public static let maxDecodedBytes: Int = 32 * 1024 * 1024
    public static let maxVectorFieldBytes: Int = 256
    public static let maxVectorDimensions: Int = 4096
}

public enum MsgType: UInt8, Sendable, Equatable {
    case authReq = 1
    case authResp = 2
    case queryReq = 3
    case queryResp = 4
    case mutateReq = 5
    case mutateResp = 6
    case txReq = 7
    case txResp = 8
    case subscribeReq = 9
    case subscribeAck = 10
    case subscribeDelta = 11
    case subscribeResync = 12
    case unsubscribeReq = 13
    case syncPullReq = 14
    case syncPullResp = 15
    case explainReq = 16
    case explainResp = 17
    case adminIndexReq = 18
    case adminIndexResp = 19
    case adminBackupReq = 20
    case adminBackupResp = 21
    case ping = 22
    case pong = 23
    case errorResp = 255
}

public struct FrameHeader: Sendable, Equatable {
    public let magic: UInt16
    public let version: UInt8
    public let msgType: MsgType
    public let flags: UInt16
    public let reserved: UInt16
    public let requestId: UInt32
    public let payloadLen: UInt32

    public init(
        magic: UInt16 = WireConstants.magicBytes,
        version: UInt8 = WireConstants.protocolVersion,
        msgType: MsgType,
        flags: UInt16 = 0,
        reserved: UInt16 = 0,
        requestId: UInt32,
        payloadLen: UInt32
    ) {
        self.magic = magic
        self.version = version
        self.msgType = msgType
        self.flags = flags
        self.reserved = reserved
        self.requestId = requestId
        self.payloadLen = payloadLen
    }

    public func encode() -> Data {
        var w = ByteWriter(capacity: WireConstants.headerSize)
        w.writeU16(magic)
        w.writeU8(version)
        w.writeU8(msgType.rawValue)
        w.writeU16(flags)
        w.writeU16(reserved)
        w.writeU32(requestId)
        w.writeU32(payloadLen)
        return w.data
    }

    public static func decode(_ data: Data) throws -> FrameHeader {
        guard data.count >= WireConstants.headerSize else {
            throw ZdbError(code: .invalidArgument, message: "Frame too short for 16-byte header")
        }
        guard data.count <= WireConstants.headerSize + WireConstants.maxFrameBytes else {
            throw ZdbError(
                code: .invalidArgument,
                message: "Frame exceeds maxFrameBytes (\(data.count - WireConstants.headerSize) > \(WireConstants.maxFrameBytes))"
            )
        }
        var r = try ByteReader(data, enforceFrameLimit: false)
        let magic = try r.readU16()
        guard magic == WireConstants.magicBytes else {
            throw ZdbError(code: .invalidArgument, message: String(format: "Invalid ZDB frame magic: 0x%04x", magic))
        }
        let version = try r.readU8()
        guard version == WireConstants.protocolVersion else {
            throw ZdbError(code: .invalidArgument, message: "Unsupported ZDB protocol version: \(version)")
        }
        let rawType = try r.readU8()
        guard let msgType = MsgType(rawValue: rawType) else {
            throw ZdbError(code: .invalidArgument, message: "Unknown ZDB msgType: \(rawType)")
        }
        let flags = try r.readU16()
        let reserved = try r.readU16()
        let requestId = try r.readU32()
        let payloadLen = try r.readU32()
        guard UInt64(payloadLen) <= UInt64(WireConstants.maxFrameBytes) else {
            throw ZdbError(
                code: .invalidArgument,
                message: "Frame payloadLen exceeds maxFrameBytes (\(payloadLen) > \(WireConstants.maxFrameBytes))"
            )
        }
        return FrameHeader(
            magic: magic,
            version: version,
            msgType: msgType,
            flags: flags,
            reserved: reserved,
            requestId: requestId,
            payloadLen: payloadLen
        )
    }
}

public struct PartitionRevision: Sendable, Equatable, Codable {
    public let partitionId: String
    public let revision: UInt64

    public init(partitionId: String, revision: UInt64) {
        self.partitionId = partitionId
        self.revision = revision
    }
}

public struct Cursor: Sendable, Equatable, Codable {
    public let databaseEpoch: UInt64
    public let partitionId: String
    public let revision: UInt64
    public let queryHash: UInt64
    public let securityVersion: UInt64
    public let partitionCursors: [PartitionRevision]

    public init(
        databaseEpoch: UInt64,
        partitionId: String,
        revision: UInt64,
        queryHash: UInt64 = 0,
        securityVersion: UInt64 = 0,
        partitionCursors: [PartitionRevision] = []
    ) {
        self.databaseEpoch = databaseEpoch
        self.partitionId = partitionId
        self.revision = revision
        self.queryHash = queryHash
        self.securityVersion = securityVersion
        self.partitionCursors = partitionCursors
    }
}

public struct PageCursor: Sendable, Equatable, Codable {
    public let databaseEpoch: UInt64
    public let queryHash: UInt64
    public let securityVersion: UInt64
    public let snapshotRevision: UInt64
    public let lastSortTuple: [ZdbValue]
    public let lastPath: String

    public init(
        databaseEpoch: UInt64,
        queryHash: UInt64,
        securityVersion: UInt64,
        snapshotRevision: UInt64,
        lastSortTuple: [ZdbValue],
        lastPath: String
    ) {
        self.databaseEpoch = databaseEpoch
        self.queryHash = queryHash
        self.securityVersion = securityVersion
        self.snapshotRevision = snapshotRevision
        self.lastSortTuple = lastSortTuple
        self.lastPath = lastPath
    }
}

public enum FilterOp: UInt8, Sendable, Equatable, Codable {
    case eq = 0
    case ne = 1
    case lt = 2
    case le = 3
    case gt = 4
    case ge = 5
    case `in` = 6
    case arrayContains = 7

    public static func parse(_ s: String) throws -> FilterOp {
        switch s {
        case "==", "=": return .eq
        case "!=": return .ne
        case "<": return .lt
        case "<=": return .le
        case ">": return .gt
        case ">=": return .ge
        case "in", "IN": return .in
        case "array-contains", "array_contains": return .arrayContains
        default:
            throw ZdbError(code: .invalidArgument, message: "Unknown filter operator: \(s)")
        }
    }
}

public enum SortDirection: UInt8, Sendable, Equatable, Codable {
    case asc = 0
    case desc = 1

    public static func parse(_ s: String) throws -> SortDirection {
        switch s.lowercased() {
        case "asc": return .asc
        case "desc": return .desc
        default:
            throw ZdbError(code: .invalidArgument, message: "Unknown sort direction: \(s)")
        }
    }
}

public struct QueryFilter: Sendable, Equatable, Codable {
    public let field: String
    public let op: FilterOp
    public let value: ZdbValue

    public init(field: String, op: FilterOp, value: ZdbValue) {
        self.field = field
        self.op = op
        self.value = value
    }
}

public struct QueryOrderBy: Sendable, Equatable, Codable {
    public let field: String
    public let direction: SortDirection

    public init(field: String, direction: SortDirection = .asc) {
        self.field = field
        self.direction = direction
    }
}

public struct FulltextQuery: Sendable, Equatable, Codable {
    public let field: String
    public let query: String

    public init(field: String, query: String) {
        self.field = field
        self.query = query
    }
}

public enum VectorMetric: UInt8, Sendable, Equatable, Codable {
    case cosine = 0
    case l2 = 1
    case dot = 2

    public var jsonName: String {
        switch self {
        case .cosine: return "cosine"
        case .l2: return "l2"
        case .dot: return "dot"
        }
    }

    public static func parse(_ s: String) throws -> VectorMetric {
        switch s.lowercased() {
        case "cosine": return .cosine
        case "l2", "euclidean": return .l2
        case "dot", "inner_product": return .dot
        default:
            throw ZdbError(code: .invalidArgument, message: "Unknown vector metric: \(s)")
        }
    }
}

public struct VectorQuery: Sendable, Equatable, Codable {
    public let field: String
    public let values: [Float]
    public let metric: VectorMetric
    public let efSearch: UInt16
    public let maxDistance: Float?

    public init(
        field: String,
        values: [Float],
        metric: VectorMetric = .cosine,
        efSearch: UInt16 = 0,
        maxDistance: Float? = nil
    ) {
        self.field = field
        self.values = values
        self.metric = metric
        self.efSearch = efSearch
        self.maxDistance = maxDistance
    }

    public func validate() throws {
        let fieldBytes = field.utf8.count
        guard fieldBytes >= 1 && fieldBytes <= WireConstants.maxVectorFieldBytes else {
            throw ZdbError(
                code: .invalidArgument,
                message: "VectorQuery field must be 1...\(WireConstants.maxVectorFieldBytes) UTF-8 bytes (got \(fieldBytes))"
            )
        }
        guard !values.isEmpty && values.count <= WireConstants.maxVectorDimensions else {
            throw ZdbError(
                code: .invalidArgument,
                message: "VectorQuery values must have 1...\(WireConstants.maxVectorDimensions) dimensions (got \(values.count))"
            )
        }
        for (idx, v) in values.enumerated() {
            guard v.isFinite else {
                throw ZdbError(
                    code: .invalidArgument,
                    message: "VectorQuery values[\(idx)] must be finite (got \(v))"
                )
            }
        }
        if let maxD = maxDistance, !maxD.isFinite {
            throw ZdbError(
                code: .invalidArgument,
                message: "VectorQuery maxDistance must be finite (got \(maxD))"
            )
        }
    }
}

public struct SubscribeQuerySpec: Sendable, Equatable, Codable {
    public let filters: [QueryFilter]
    public let orGroups: [[QueryFilter]]
    public let orderBy: [QueryOrderBy]
    public let limit: UInt32?
    public let fulltext: FulltextQuery?
    public let countOnly: Bool

    public init(
        filters: [QueryFilter] = [],
        orGroups: [[QueryFilter]] = [],
        orderBy: [QueryOrderBy] = [],
        limit: UInt32? = nil,
        fulltext: FulltextQuery? = nil,
        countOnly: Bool = false
    ) {
        self.filters = filters
        self.orGroups = orGroups
        self.orderBy = orderBy
        self.limit = limit
        self.fulltext = fulltext
        self.countOnly = countOnly
    }

    public var isEmpty: Bool {
        filters.isEmpty && orGroups.isEmpty && orderBy.isEmpty && limit == nil && fulltext == nil && !countOnly
    }
}

public struct QueryRequest: Sendable, Equatable {
    public let path: String
    public let shallow: Bool
    public let depth: UInt16?
    public let filters: [QueryFilter]
    public let orGroups: [[QueryFilter]]
    public let fulltext: FulltextQuery?
    public let vector: VectorQuery?
    public let orderBy: [QueryOrderBy]
    public let limit: UInt32?
    public let pageCursor: PageCursor?
    public let projection: [String]
    public let countOnly: Bool
    public let includeRefs: [String]
    public let exactGet: Bool

    public init(
        path: String,
        shallow: Bool = false,
        depth: UInt16? = nil,
        filters: [QueryFilter] = [],
        orGroups: [[QueryFilter]] = [],
        fulltext: FulltextQuery? = nil,
        vector: VectorQuery? = nil,
        orderBy: [QueryOrderBy] = [],
        limit: UInt32? = nil,
        pageCursor: PageCursor? = nil,
        projection: [String] = [],
        countOnly: Bool = false,
        includeRefs: [String] = [],
        exactGet: Bool = false
    ) {
        self.path = path
        self.shallow = shallow
        self.depth = depth
        self.filters = filters
        self.orGroups = orGroups
        self.fulltext = fulltext
        self.vector = vector
        self.orderBy = orderBy
        self.limit = limit
        self.pageCursor = pageCursor
        self.projection = projection
        self.countOnly = countOnly
        self.includeRefs = includeRefs
        self.exactGet = exactGet
    }

    public func nearVector(
        _ field: String,
        _ values: [Float],
        metric: VectorMetric = .cosine,
        efSearch: UInt16 = 0,
        maxDistance: Float? = nil
    ) throws -> QueryRequest {
        let vq = VectorQuery(
            field: field,
            values: values,
            metric: metric,
            efSearch: efSearch,
            maxDistance: maxDistance
        )
        try vq.validate()
        return QueryRequest(
            path: path,
            shallow: shallow,
            depth: depth,
            filters: filters,
            orGroups: orGroups,
            fulltext: fulltext,
            vector: vq,
            orderBy: orderBy,
            limit: limit,
            pageCursor: pageCursor,
            projection: projection,
            countOnly: countOnly,
            includeRefs: includeRefs,
            exactGet: exactGet
        )
    }
}

public struct RecordEnvelope: Sendable, Equatable, Codable {
    public let partitionId: String
    public let path: String
    public let revision: UInt64
    public let generation: UInt64
    public let deleted: Bool
    public let payload: ZdbValue

    public init(
        partitionId: String,
        path: String,
        revision: UInt64,
        generation: UInt64,
        deleted: Bool,
        payload: ZdbValue
    ) {
        self.partitionId = partitionId
        self.path = path
        self.revision = revision
        self.generation = generation
        self.deleted = deleted
        self.payload = payload
    }
}

public enum RefStatus: UInt8, Sendable, Equatable, Codable {
    case ok = 0
    case notFound = 1
    case permissionDenied = 2
}

public struct RefResult: Sendable, Equatable, Codable {
    public let path: String
    public let status: RefStatus
    public let record: RecordEnvelope?

    public init(path: String, status: RefStatus, record: RecordEnvelope?) {
        self.path = path
        self.status = status
        self.record = record
    }
}

public struct QueryResponse: Sendable, Equatable {
    public let snapshotRevision: UInt64
    public let databaseEpoch: UInt64
    public let count: UInt64
    public let items: [RecordEnvelope]
    public let nextPageCursor: PageCursor?
    public let includedRefs: [RefResult]
    public let distances: [Float]

    public init(
        snapshotRevision: UInt64,
        databaseEpoch: UInt64,
        count: UInt64,
        items: [RecordEnvelope],
        nextPageCursor: PageCursor? = nil,
        includedRefs: [RefResult] = [],
        distances: [Float] = []
    ) {
        self.snapshotRevision = snapshotRevision
        self.databaseEpoch = databaseEpoch
        self.count = count
        self.items = items
        self.nextPageCursor = nextPageCursor
        self.includedRefs = includedRefs
        self.distances = distances
    }
}

public enum MutationOp: UInt8, Sendable, Equatable, Codable {
    case set = 0
    case patch = 1
    case increment = 2
    case compareAndSet = 3
    case delete = 4
    case tx = 5
}

public struct MutationEnvelope: Sendable, Equatable, Codable {
    public let clientId: String
    public let mutationId: String
    public let baseRevision: UInt64
    public let recordGeneration: UInt64?
    public let op: MutationOp
    public let path: String
    public let payload: ZdbValue
    public let casExpectedRevision: UInt64
    public let casExpectedGeneration: UInt64

    public init(
        clientId: String,
        mutationId: String,
        baseRevision: UInt64 = 0,
        recordGeneration: UInt64? = nil,
        op: MutationOp,
        path: String,
        payload: ZdbValue = .absent,
        casExpectedRevision: UInt64 = 0,
        casExpectedGeneration: UInt64 = 0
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
    }
}

public struct MutationReceipt: Sendable, Equatable, Codable {
    public let revision: UInt64
    public let generation: UInt64
    public let status: ZdbStatusCode
    public let result: ZdbValue

    public init(revision: UInt64, generation: UInt64, status: ZdbStatusCode, result: ZdbValue) {
        self.revision = revision
        self.generation = generation
        self.status = status
        self.result = result
    }
}

public struct ReadSetEntry: Sendable, Equatable {
    public let path: String
    public let expectedRevision: UInt64
    public let expectedGeneration: UInt64

    public init(path: String, expectedRevision: UInt64, expectedGeneration: UInt64) {
        self.path = path
        self.expectedRevision = expectedRevision
        self.expectedGeneration = expectedGeneration
    }
}

public struct RangeReadEntry: Sendable, Equatable {
    public let indexId: UInt32
    public let startKey: Data
    public let endKey: Data
    public let snapshotRevision: UInt64

    public init(indexId: UInt32, startKey: Data, endKey: Data, snapshotRevision: UInt64) {
        self.indexId = indexId
        self.startKey = startKey
        self.endKey = endKey
        self.snapshotRevision = snapshotRevision
    }
}

public struct TxSubOp: Sendable, Equatable {
    public let op: MutationOp
    public let path: String
    public let recordGeneration: UInt64?
    public let payload: ZdbValue
    public let casExpectedRevision: UInt64
    public let casExpectedGeneration: UInt64

    public init(
        op: MutationOp,
        path: String,
        recordGeneration: UInt64? = nil,
        payload: ZdbValue = .absent,
        casExpectedRevision: UInt64 = 0,
        casExpectedGeneration: UInt64 = 0
    ) {
        self.op = op
        self.path = path
        self.recordGeneration = recordGeneration
        self.payload = payload
        self.casExpectedRevision = casExpectedRevision
        self.casExpectedGeneration = casExpectedGeneration
    }
}

public struct TxRequest: Sendable, Equatable {
    public let clientId: String
    public let mutationId: String
    public let baseRevision: UInt64
    public let partitionId: String
    public let readSet: [ReadSetEntry]
    public let rangeReads: [RangeReadEntry]
    public let ops: [TxSubOp]

    public init(
        clientId: String,
        mutationId: String,
        baseRevision: UInt64 = 0,
        partitionId: String,
        readSet: [ReadSetEntry] = [],
        rangeReads: [RangeReadEntry] = [],
        ops: [TxSubOp]
    ) {
        self.clientId = clientId
        self.mutationId = mutationId
        self.baseRevision = baseRevision
        self.partitionId = partitionId
        self.readSet = readSet
        self.rangeReads = rangeReads
        self.ops = ops
    }
}

public enum ChangeOp: UInt8, Sendable, Equatable, Codable {
    case insert = 0
    case update = 1
    case delete = 2
    case viewExit = 3
    case viewInvalidate = 4
}

public struct ChangeEvent: Sendable, Equatable, Codable {
    public let partitionId: String
    public let revision: UInt64
    public let ordinal: UInt32
    public let txId: UInt64
    public let mutationId: String
    public let recordPath: String
    public let op: ChangeOp
    public let changedFields: [String]
    public let beforeIndexedFields: ZdbValue
    public let afterOrDelta: ZdbValue

    public init(
        partitionId: String,
        revision: UInt64,
        ordinal: UInt32,
        txId: UInt64,
        mutationId: String,
        recordPath: String,
        op: ChangeOp,
        changedFields: [String],
        beforeIndexedFields: ZdbValue,
        afterOrDelta: ZdbValue
    ) {
        self.partitionId = partitionId
        self.revision = revision
        self.ordinal = ordinal
        self.txId = txId
        self.mutationId = mutationId
        self.recordPath = recordPath
        self.op = op
        self.changedFields = changedFields
        self.beforeIndexedFields = beforeIndexedFields
        self.afterOrDelta = afterOrDelta
    }
}

public enum SubscriptionKind: UInt8, Sendable, Equatable {
    case exactPath = 0
    case directCollection = 1
}

public enum SubscribeResyncReason: UInt8, Sendable, Equatable {
    case cursorExpired = 1
    case epochChanged = 2
    case backpressure = 3
    case securityRevoked = 4
    case partitionMoved = 5
    case partitionSplit = 6
}

public struct SubscribeAck: Sendable, Equatable {
    public let subscriptionId: UInt64
    public let cursor: Cursor
    public let snapshot: [RecordEnvelope]
    public let deltas: [ChangeEvent]

    public init(
        subscriptionId: UInt64,
        cursor: Cursor,
        snapshot: [RecordEnvelope],
        deltas: [ChangeEvent]
    ) {
        self.subscriptionId = subscriptionId
        self.cursor = cursor
        self.snapshot = snapshot
        self.deltas = deltas
    }
}

public struct SubscribeDelta: Sendable, Equatable {
    public let subscriptionId: UInt64
    public let databaseEpoch: UInt64
    public let securityVersion: UInt64
    public let deltas: [ChangeEvent]

    public init(
        subscriptionId: UInt64,
        databaseEpoch: UInt64,
        securityVersion: UInt64,
        deltas: [ChangeEvent]
    ) {
        self.subscriptionId = subscriptionId
        self.databaseEpoch = databaseEpoch
        self.securityVersion = securityVersion
        self.deltas = deltas
    }
}

public struct SubscribeResync: Sendable, Equatable {
    public let subscriptionId: UInt64
    public let code: ZdbStatusCode
    public let reason: SubscribeResyncReason
    public let message: String

    public init(
        subscriptionId: UInt64,
        code: ZdbStatusCode,
        reason: SubscribeResyncReason,
        message: String
    ) {
        self.subscriptionId = subscriptionId
        self.code = code
        self.reason = reason
        self.message = message
    }
}

public struct AuthResp: Sendable, Equatable {
    public let authenticated: Bool
    public let subject: String
    public let securityVersion: UInt64

    public init(authenticated: Bool, subject: String, securityVersion: UInt64) {
        self.authenticated = authenticated
        self.subject = subject
        self.securityVersion = securityVersion
    }
}

public struct SyncPullResp: Sendable, Equatable {
    public let databaseEpoch: UInt64
    public let currentRevision: UInt64
    public let gcFloorRevision: UInt64
    public let securityVersion: UInt64
    public let events: [ChangeEvent]
    public let hasMore: Bool
    public let lastOrdinal: UInt32?

    public init(
        databaseEpoch: UInt64,
        currentRevision: UInt64,
        gcFloorRevision: UInt64,
        securityVersion: UInt64,
        events: [ChangeEvent],
        hasMore: Bool = false,
        lastOrdinal: UInt32? = nil
    ) {
        self.databaseEpoch = databaseEpoch
        self.currentRevision = currentRevision
        self.gcFloorRevision = gcFloorRevision
        self.securityVersion = securityVersion
        self.events = events
        self.hasMore = hasMore
        self.lastOrdinal = lastOrdinal
    }
}

public enum PlanKind: UInt8, Sendable, Equatable {
    case primaryScan = 0
    case indexScan = 1
    case multiRangeIndexScan = 2
    case arrayIndexScan = 3
    case shortCircuitDenied = 4
    case fulltextIndexScan = 5
    case vectorIndexScan = 6
}

public struct ExplainReport: Sendable, Equatable {
    public let planKind: UInt8
    public let indexId: UInt32?
    public let indexName: String
    public let recordsScanned: UInt64
    public let resultsReturned: UInt64
    public let rlsFiltered: UInt64
    public let elapsedUs: UInt64
    public let estimatedCost: UInt64

    public init(
        planKind: UInt8,
        indexId: UInt32?,
        indexName: String,
        recordsScanned: UInt64,
        resultsReturned: UInt64,
        rlsFiltered: UInt64,
        elapsedUs: UInt64,
        estimatedCost: UInt64
    ) {
        self.planKind = planKind
        self.indexId = indexId
        self.indexName = indexName
        self.recordsScanned = recordsScanned
        self.resultsReturned = resultsReturned
        self.rlsFiltered = rlsFiltered
        self.elapsedUs = elapsedUs
        self.estimatedCost = estimatedCost
    }
}

public enum IndexKind: UInt8, Sendable, Equatable {
    case scalar = 0
    case composite = 1
    case arrayContains = 2
    case fulltext = 3
    case vector = 4

    public var jsonName: String {
        switch self {
        case .scalar: return "scalar"
        case .composite: return "composite"
        case .arrayContains: return "array_contains"
        case .fulltext: return "fulltext"
        case .vector: return "vector"
        }
    }
}

public enum IndexState: UInt8, Sendable, Equatable {
    case building = 0
    case ready = 1
    case dropping = 2

    public var jsonName: String {
        switch self {
        case .building: return "building"
        case .ready: return "ready"
        case .dropping: return "dropping"
        }
    }
}

public struct IndexFieldDef: Sendable, Equatable {
    public let name: String
    public let direction: SortDirection

    public init(name: String, direction: SortDirection = .asc) {
        self.name = name
        self.direction = direction
    }
}

public struct IndexDef: Sendable, Equatable {
    public let id: UInt32
    public let name: String
    public let collectionPattern: String
    public let kind: IndexKind
    public let state: IndexState
    public let maxArrayIndexElements: UInt32
    public let fields: [IndexFieldDef]

    public init(
        id: UInt32,
        name: String,
        collectionPattern: String,
        kind: IndexKind = .scalar,
        state: IndexState = .ready,
        maxArrayIndexElements: UInt32 = 64,
        fields: [IndexFieldDef]
    ) {
        self.id = id
        self.name = name
        self.collectionPattern = collectionPattern
        self.kind = kind
        self.state = state
        self.maxArrayIndexElements = maxArrayIndexElements
        self.fields = fields
    }
}

public struct MembershipGrant: Sendable, Equatable {
    public let orgId: String
    public let uid: String
    public let role: String

    public init(orgId: String, uid: String, role: String) {
        self.orgId = orgId
        self.uid = uid
        self.role = role
    }
}

public struct PolicyDef: Sendable, Equatable {
    public let canGet: String?
    public let canList: String?
    public let canCreate: String?
    public let canUpdate: String?
    public let canDelete: String?
    public let memberships: [MembershipGrant]

    public init(
        canGet: String? = nil,
        canList: String? = nil,
        canCreate: String? = nil,
        canUpdate: String? = nil,
        canDelete: String? = nil,
        memberships: [MembershipGrant] = []
    ) {
        self.canGet = canGet
        self.canList = canList
        self.canCreate = canCreate
        self.canUpdate = canUpdate
        self.canDelete = canDelete
        self.memberships = memberships
    }
}

// MARK: - Low-level Little-Endian Byte Writer & Reader

internal struct ByteWriter {
    var data: Data

    init(capacity: Int = 256) {
        self.data = Data()
        self.data.reserveCapacity(capacity)
    }

    mutating func writeU8(_ v: UInt8) {
        data.append(v)
    }

    mutating func writeU16(_ v: UInt16) {
        var le = v.littleEndian
        withUnsafeBytes(of: &le) { data.append(contentsOf: $0) }
    }

    mutating func writeU32(_ v: UInt32) {
        var le = v.littleEndian
        withUnsafeBytes(of: &le) { data.append(contentsOf: $0) }
    }

    mutating func writeU64(_ v: UInt64) {
        var le = v.littleEndian
        withUnsafeBytes(of: &le) { data.append(contentsOf: $0) }
    }

    mutating func writeI64(_ v: Int64) {
        writeU64(UInt64(bitPattern: v))
    }

    mutating func writeF32(_ v: Float) {
        writeU32(v.bitPattern)
    }

    mutating func writeF64(_ v: Double) {
        writeU64(v.bitPattern)
    }

    mutating func writeBytes(_ bytes: Data) {
        writeU32(UInt32(bytes.count))
        data.append(bytes)
    }

    mutating func writeString(_ str: String) {
        let utf8 = Data(str.utf8)
        writeBytes(utf8)
    }
}

internal struct ByteReader {
    let data: Data
    var pos: Int = 0
    var nodes: Int = 0
    var decodedBytes: Int = 0

    init(_ data: Data, enforceFrameLimit: Bool = true) throws {
        if enforceFrameLimit && data.count > WireConstants.maxFrameBytes {
            throw ZdbError(
                code: .invalidArgument,
                message: "Wire payload exceeds maxFrameBytes (\(data.count) > \(WireConstants.maxFrameBytes))"
            )
        }
        self.data = data
    }

    var remaining: Int {
        data.count - pos
    }

    mutating func chargeNodes(_ n: Int) throws {
        guard n >= 0, n <= WireConstants.maxDecodeNodes - nodes else {
            throw ZdbError(
                code: .invalidArgument,
                message: "Wire decode node budget exceeded (limit \(WireConstants.maxDecodeNodes))"
            )
        }
        nodes += n
    }

    mutating func chargeBytes(_ n: Int) throws {
        guard n >= 0, n <= WireConstants.maxDecodedBytes - decodedBytes else {
            throw ZdbError(
                code: .invalidArgument,
                message: "Wire decode byte budget exceeded (limit \(WireConstants.maxDecodedBytes))"
            )
        }
        decodedBytes += n
    }

    func validateCount(_ rawCount: UInt32, minElemBytes: Int, estDecodedElemBytes: Int = 16) throws -> Int {
        guard minElemBytes > 0, estDecodedElemBytes > 0 else {
            throw ZdbError(code: .invalidArgument, message: "Invalid wire decode element size")
        }
        let maxByBytes = UInt64(remaining / minElemBytes)
        let count64 = UInt64(rawCount)
        guard count64 <= maxByBytes else {
            throw ZdbError(
                code: .invalidArgument,
                message: "Wire collection count \(rawCount) exceeds remaining payload capacity (\(remaining) bytes)"
            )
        }
        let count = Int(rawCount)
        guard count <= WireConstants.maxDecodeNodes - nodes else {
            throw ZdbError(
                code: .invalidArgument,
                message: "Wire collection count \(rawCount) exceeds maxDecodeNodes (\(WireConstants.maxDecodeNodes))"
            )
        }
        let (estTotal, overflow) = count.multipliedReportingOverflow(by: estDecodedElemBytes)
        guard !overflow, estTotal <= WireConstants.maxDecodedBytes - decodedBytes else {
            throw ZdbError(
                code: .invalidArgument,
                message: "Wire collection count \(rawCount) exceeds maxDecodedBytes (\(WireConstants.maxDecodedBytes))"
            )
        }
        return count
    }

    private func need(_ n: Int) throws {
        if n < 0 || n > remaining {
            throw ZdbError(
                code: .invalidArgument,
                message: "Unexpected EOF at offset \(pos) (need \(n), have \(remaining))"
            )
        }
    }

    mutating func readU8() throws -> UInt8 {
        try need(1)
        let v = data[data.startIndex + pos]
        pos += 1
        return v
    }

    mutating func readU16() throws -> UInt16 {
        try need(2)
        let base = data.startIndex + pos
        let v = UInt16(data[base]) | (UInt16(data[base + 1]) << 8)
        pos += 2
        return v
    }

    mutating func readU32() throws -> UInt32 {
        try need(4)
        let base = data.startIndex + pos
        let v = UInt32(data[base])
            | (UInt32(data[base + 1]) << 8)
            | (UInt32(data[base + 2]) << 16)
            | (UInt32(data[base + 3]) << 24)
        pos += 4
        return v
    }

    mutating func readU64() throws -> UInt64 {
        try need(8)
        let base = data.startIndex + pos
        var v: UInt64 = 0
        for i in 0..<8 {
            v |= UInt64(data[base + i]) << (i * 8)
        }
        pos += 8
        return v
    }

    mutating func readI64() throws -> Int64 {
        Int64(bitPattern: try readU64())
    }

    mutating func readF32() throws -> Float {
        Float(bitPattern: try readU32())
    }

    mutating func readF64() throws -> Double {
        Double(bitPattern: try readU64())
    }

    mutating func readBytes() throws -> Data {
        let rawLen = try readU32()
        guard UInt64(rawLen) <= UInt64(remaining) else {
            throw ZdbError(
                code: .invalidArgument,
                message: "Unexpected EOF at offset \(pos) (need \(rawLen), have \(remaining))"
            )
        }
        let len = Int(rawLen)
        try chargeBytes(len + 16)
        let start = data.startIndex + pos
        let out = data.subdata(in: start..<(start + len))
        pos += len
        return out
    }

    mutating func readString() throws -> String {
        let rawLen = try readU32()
        guard UInt64(rawLen) <= UInt64(remaining) else {
            throw ZdbError(
                code: .invalidArgument,
                message: "Unexpected EOF at offset \(pos) (need \(rawLen), have \(remaining))"
            )
        }
        let len = Int(rawLen)
        try chargeBytes(len + 16)
        let start = data.startIndex + pos
        let end = start + len
        pos += len
        if len == 0 {
            return ""
        }
        let slice = data[start..<end]
        let s = String(decoding: slice, as: UTF8.self)
        guard s.utf8.elementsEqual(slice) else {
            throw ZdbError(code: .invalidArgument, message: "Invalid UTF-8 string in wire payload")
        }
        return s
    }
}

// MARK: - Wire Codec Functions

public enum WireCodec {
    public static func encodeFrame(
        msgType: MsgType,
        requestId: UInt32,
        payload: Data = Data(),
        flags: UInt16 = 0
    ) -> Data {
        let hdr = FrameHeader(
            msgType: msgType,
            flags: flags,
            requestId: requestId,
            payloadLen: UInt32(payload.count)
        )
        var out = hdr.encode()
        if !payload.isEmpty {
            out.append(payload)
        }
        return out
    }

    public static func decodeFrame(_ data: Data) throws -> (header: FrameHeader, payload: Data) {
        let hdr = try FrameHeader.decode(data)
        let avail = data.count - WireConstants.headerSize
        guard UInt64(hdr.payloadLen) <= UInt64(avail) else {
            throw ZdbError(
                code: .invalidArgument,
                message: "Truncated frame payload: expected \(hdr.payloadLen), got \(avail)"
            )
        }
        let end = WireConstants.headerSize + Int(hdr.payloadLen)
        let start = data.startIndex + WireConstants.headerSize
        let payload = data.subdata(in: start..<(data.startIndex + end))
        return (hdr, payload)
    }

    public static func encodeValue(_ val: ZdbValue) -> Data {
        var w = ByteWriter(capacity: 64)
        writeValue(val, to: &w)
        return w.data
    }

    public static func decodeValue(_ data: Data) throws -> ZdbValue {
        var r = try ByteReader(data)
        let val = try readValue(from: &r, depth: 0)
        guard r.remaining == 0 else {
            throw ZdbError(code: .invalidArgument, message: "Trailing bytes after Value decode: \(r.remaining)")
        }
        return val
    }

    internal static func writeValue(_ val: ZdbValue, to w: inout ByteWriter, preserveObjectAbsent: Bool = false) {
        w.writeU8(val.tag.rawValue)
        switch val {
        case .absent, .null:
            break
        case .bool(let b):
            w.writeU8(b ? 1 : 0)
        case .int64(let i):
            w.writeI64(i)
        case .float64(let d):
            w.writeF64(d)
        case .timestamp(let ts):
            w.writeI64(ts)
        case .string(let s):
            w.writeString(s)
        case .bytes(let b):
            w.writeBytes(b)
        case .reference(let p):
            w.writeString(p)
        case .array(let items):
            w.writeU32(UInt32(items.count))
            for item in items {
                writeValue(item, to: &w)
            }
        case .object(let fields):
            if preserveObjectAbsent {
                let sortedAll = fields
                    .map { (key: $0.key, keyBytes: Array($0.key.utf8), value: $0.value) }
                    .sorted { lhs, rhs in
                        lhs.keyBytes.lexicographicallyPrecedes(rhs.keyBytes)
                    }
                w.writeU32(UInt32(sortedAll.count))
                for entry in sortedAll {
                    w.writeBytes(Data(entry.keyBytes))
                    writeValue(entry.value, to: &w)
                }
            } else {
                let sorted = ZdbValue.canonicalSortedFields(fields)
                w.writeU32(UInt32(sorted.count))
                for entry in sorted {
                    w.writeBytes(Data(entry.keyBytes))
                    writeValue(entry.value, to: &w)
                }
            }
        }
    }

    internal static func readValue(from r: inout ByteReader, depth: Int = 0) throws -> ZdbValue {
        guard depth <= WireConstants.maxDepth else {
            throw ZdbError(
                code: .invalidArgument,
                message: "Wire value nesting depth exceeded (max \(WireConstants.maxDepth))"
            )
        }
        try r.chargeNodes(1)
        try r.chargeBytes(16)
        let rawTag = try r.readU8()
        guard let tag = ZdbValueTag(rawValue: rawTag) else {
            throw ZdbError(code: .invalidArgument, message: "Invalid ZdbValue tag: \(rawTag)")
        }
        switch tag {
        case .absent:
            return .absent
        case .null:
            return .null
        case .bool:
            let b = try r.readU8()
            if b == 0 { return .bool(false) }
            if b == 1 { return .bool(true) }
            throw ZdbError(code: .invalidArgument, message: "Invalid boolean byte: \(b)")
        case .int64:
            return .int64(try r.readI64())
        case .float64:
            return .float64(try r.readF64())
        case .timestamp:
            return .timestamp(try r.readI64())
        case .string:
            return .string(try r.readString())
        case .bytes:
            return .bytes(try r.readBytes())
        case .reference:
            let path = try r.readString()
            try ZdbPath.validate(path)
            return .reference(path)
        case .array:
            let rawCount = try r.readU32()
            let count = try r.validateCount(rawCount, minElemBytes: 1, estDecodedElemBytes: 16)
            var items: [ZdbValue] = []
            items.reserveCapacity(count)
            for _ in 0..<count {
                items.append(try readValue(from: &r, depth: depth + 1))
            }
            return .array(items)
        case .object:
            let rawCount = try r.readU32()
            let count = try r.validateCount(rawCount, minElemBytes: 5, estDecodedElemBytes: 32)
            var map: [String: ZdbValue] = [:]
            map.reserveCapacity(count)
            for _ in 0..<count {
                let k = try r.readString()
                let v = try readValue(from: &r, depth: depth + 1)
                map[k] = v
            }
            return .object(map)
        }
    }

    public static func encodeCursor(_ c: Cursor) -> Data {
        var w = ByteWriter(capacity: 128)
        writeCursor(c, to: &w)
        return w.data
    }

    public static func decodeCursor(_ data: Data) throws -> Cursor {
        var r = try ByteReader(data)
        let c = try readCursor(from: &r)
        guard r.remaining == 0 else {
            throw ZdbError(code: .invalidArgument, message: "Trailing bytes after Cursor decode")
        }
        return c
    }

    internal static func writeCursor(_ c: Cursor, to w: inout ByteWriter) {
        w.writeU64(c.databaseEpoch)
        w.writeString(c.partitionId)
        w.writeU64(c.revision)
        w.writeU64(c.queryHash)
        w.writeU64(c.securityVersion)
        w.writeU32(UInt32(c.partitionCursors.count))
        for pc in c.partitionCursors {
            w.writeString(pc.partitionId)
            w.writeU64(pc.revision)
        }
    }

    internal static func readCursor(from r: inout ByteReader) throws -> Cursor {
        let epoch = try r.readU64()
        let pid = try r.readString()
        let rev = try r.readU64()
        let qhash = try r.readU64()
        let secVer = try r.readU64()
        let count = try r.validateCount(try r.readU32(), minElemBytes: 12, estDecodedElemBytes: 32)
        var pcs: [PartitionRevision] = []
        pcs.reserveCapacity(count)
        for _ in 0..<count {
            try r.chargeNodes(1)
            pcs.append(PartitionRevision(partitionId: try r.readString(), revision: try r.readU64()))
        }
        return Cursor(
            databaseEpoch: epoch,
            partitionId: pid,
            revision: rev,
            queryHash: qhash,
            securityVersion: secVer,
            partitionCursors: pcs
        )
    }

    public static func encodePageCursor(_ pc: PageCursor) -> Data {
        var w = ByteWriter(capacity: 128)
        writePageCursor(pc, to: &w)
        return w.data
    }

    public static func decodePageCursor(_ data: Data) throws -> PageCursor {
        var r = try ByteReader(data)
        let pc = try readPageCursor(from: &r)
        guard r.remaining == 0 else {
            throw ZdbError(code: .invalidArgument, message: "Trailing bytes after PageCursor decode")
        }
        return pc
    }

    internal static func writePageCursor(_ pc: PageCursor, to w: inout ByteWriter) {
        w.writeU64(pc.databaseEpoch)
        w.writeU64(pc.queryHash)
        w.writeU64(pc.securityVersion)
        w.writeU64(pc.snapshotRevision)
        w.writeU32(UInt32(pc.lastSortTuple.count))
        for v in pc.lastSortTuple {
            writeValue(v, to: &w)
        }
        w.writeString(pc.lastPath)
    }

    internal static func readPageCursor(from r: inout ByteReader) throws -> PageCursor {
        let epoch = try r.readU64()
        let qhash = try r.readU64()
        let secVer = try r.readU64()
        let snapRev = try r.readU64()
        let count = try r.validateCount(try r.readU32(), minElemBytes: 1, estDecodedElemBytes: 16)
        var tuple: [ZdbValue] = []
        tuple.reserveCapacity(count)
        for _ in 0..<count {
            tuple.append(try readValue(from: &r, depth: 0))
        }
        let lastPath = try r.readString()
        try ZdbPath.validate(lastPath)
        return PageCursor(
            databaseEpoch: epoch,
            queryHash: qhash,
            securityVersion: secVer,
            snapshotRevision: snapRev,
            lastSortTuple: tuple,
            lastPath: lastPath
        )
    }

    internal static func readRecordEnvelope(from r: inout ByteReader) throws -> RecordEnvelope {
        try r.chargeNodes(1)
        try r.chargeBytes(48)
        let partitionId = try r.readString()
        let path = try r.readString()
        let revision = try r.readU64()
        let generation = try r.readU64()
        let deleted = (try r.readU8()) != 0
        let payload = try readValue(from: &r, depth: 0)
        return RecordEnvelope(
            partitionId: partitionId,
            path: path,
            revision: revision,
            generation: generation,
            deleted: deleted,
            payload: payload
        )
    }

    internal static func readChangeEvent(from r: inout ByteReader) throws -> ChangeEvent {
        try r.chargeNodes(1)
        try r.chargeBytes(64)
        let partitionId = try r.readString()
        let revision = try r.readU64()
        let ordinal = try r.readU32()
        let txId = try r.readU64()
        let mutationId = try r.readString()
        let recordPath = try r.readString()
        let rawOp = try r.readU8()
        guard let op = ChangeOp(rawValue: rawOp) else {
            throw ZdbError(code: .invalidArgument, message: "Invalid ChangeOp: \(rawOp)")
        }
        let cfCount = try r.validateCount(try r.readU32(), minElemBytes: 4, estDecodedElemBytes: 24)
        var changedFields: [String] = []
        changedFields.reserveCapacity(cfCount)
        for _ in 0..<cfCount {
            try r.chargeNodes(1)
            changedFields.append(try r.readString())
        }
        let beforeIndexedFields = try readValue(from: &r, depth: 0)
        let afterOrDelta = try readValue(from: &r, depth: 0)
        return ChangeEvent(
            partitionId: partitionId,
            revision: revision,
            ordinal: ordinal,
            txId: txId,
            mutationId: mutationId,
            recordPath: recordPath,
            op: op,
            changedFields: changedFields,
            beforeIndexedFields: beforeIndexedFields,
            afterOrDelta: afterOrDelta
        )
    }

    public static func decodeErrorResp(_ payload: Data) throws -> ZdbError {
        var r = try ByteReader(payload)
        let rawCode = try r.readU16()
        let code = ZdbStatusCode(rawStatus: rawCode)
        let message = try r.readString()
        let detail = r.remaining > 0 ? try r.readString() : ""
        return ZdbError(code: code, message: message, detail: detail)
    }

    public static func encodeAuthReq(requestId: UInt32, token: String) -> Data {
        var w = ByteWriter(capacity: 128)
        w.writeString(token)
        return encodeFrame(msgType: .authReq, requestId: requestId, payload: w.data)
    }

    public static func decodeAuthResp(_ payload: Data) throws -> AuthResp {
        var r = try ByteReader(payload)
        return AuthResp(
            authenticated: (try r.readU8()) != 0,
            subject: try r.readString(),
            securityVersion: try r.readU64()
        )
    }

    private static func encodeQueryPayload(_ req: QueryRequest) throws -> Data {
        var w = ByteWriter(capacity: 256)
        w.writeString(req.path)
        let hasOrGroups = !req.orGroups.isEmpty
        let hasFulltext = req.fulltext != nil
        var flags: UInt8 = 0
        if req.shallow { flags |= 0x01 }
        if req.countOnly { flags |= 0x02 }
        if req.depth != nil { flags |= 0x04 }
        if req.limit != nil { flags |= 0x08 }
        if req.pageCursor != nil { flags |= 0x10 }
        if req.exactGet { flags |= 0x20 }
        if hasOrGroups { flags |= 0x40 }
        if hasFulltext { flags |= 0x80 }
        w.writeU8(flags)
        if let depth = req.depth {
            w.writeU16(depth)
        }
        w.writeU32(UInt32(req.filters.count))
        for f in req.filters {
            w.writeString(f.field)
            w.writeU8(f.op.rawValue)
            writeValue(f.value, to: &w)
        }
        w.writeU32(UInt32(req.orderBy.count))
        for ob in req.orderBy {
            w.writeString(ob.field)
            w.writeU8(ob.direction.rawValue)
        }
        if let limit = req.limit {
            w.writeU32(limit)
        }
        if let pc = req.pageCursor {
            writePageCursor(pc, to: &w)
        }
        w.writeU32(UInt32(req.projection.count))
        for p in req.projection {
            w.writeString(p)
        }
        w.writeU32(UInt32(req.includeRefs.count))
        for rf in req.includeRefs {
            w.writeString(rf)
        }
        // Backwards-compatible trailing extensions for OR groups (0x40) & fulltext search (0x80)
        if hasOrGroups {
            w.writeU32(UInt32(req.orGroups.count))
            for group in req.orGroups {
                w.writeU32(UInt32(group.count))
                for f in group {
                    w.writeString(f.field)
                    w.writeU8(f.op.rawValue)
                    writeValue(f.value, to: &w)
                }
            }
        }
        if let ft = req.fulltext {
            w.writeString(ft.field)
            w.writeString(ft.query)
        }
        // Backwards-compatible trailing extension block (ext_flags bit 0x01 = vector similarity query)
        if let vq = req.vector {
            try vq.validate()
            w.writeU8(0x01)
            w.writeString(vq.field)
            w.writeU8(vq.metric.rawValue)
            w.writeU16(vq.efSearch)
            if let maxD = vq.maxDistance {
                w.writeU8(1)
                w.writeF32(maxD)
            } else {
                w.writeU8(0)
            }
            w.writeU32(UInt32(vq.values.count))
            for v in vq.values {
                w.writeF32(v)
            }
        }
        return w.data
    }

    public static func encodeQueryReq(requestId: UInt32, req: QueryRequest) throws -> Data {
        encodeFrame(msgType: .queryReq, requestId: requestId, payload: try encodeQueryPayload(req))
    }

    public static func encodeExplainReq(requestId: UInt32, req: QueryRequest) throws -> Data {
        encodeFrame(msgType: .explainReq, requestId: requestId, payload: try encodeQueryPayload(req))
    }

    public static func decodeQueryResp(_ payload: Data) throws -> QueryResponse {
        var r = try ByteReader(payload)
        let snapshotRevision = try r.readU64()
        let databaseEpoch = try r.readU64()
        let count = try r.readU64()
        let itemCount = try r.validateCount(try r.readU32(), minElemBytes: 26, estDecodedElemBytes: 64)
        var items: [RecordEnvelope] = []
        items.reserveCapacity(itemCount)
        for _ in 0..<itemCount {
            items.append(try readRecordEnvelope(from: &r))
        }
        let hasPc = (try r.readU8()) != 0
        let nextPageCursor = hasPc ? try readPageCursor(from: &r) : nil
        let refCount = try r.validateCount(try r.readU32(), minElemBytes: 6, estDecodedElemBytes: 32)
        var includedRefs: [RefResult] = []
        includedRefs.reserveCapacity(refCount)
        for _ in 0..<refCount {
            try r.chargeNodes(1)
            let path = try r.readString()
            let rawStatus = try r.readU8()
            guard let status = RefStatus(rawValue: rawStatus) else {
                throw ZdbError(code: .invalidArgument, message: "Invalid RefStatus: \(rawStatus)")
            }
            let hasRec = (try r.readU8()) != 0
            let record = hasRec ? try readRecordEnvelope(from: &r) : nil
            includedRefs.append(RefResult(path: path, status: status, record: record))
        }
        var distances: [Float] = []
        if r.remaining >= 1 {
            let extFlags = try r.readU8()
            if (extFlags & 0x01) != 0 {
                let distCount = try r.validateCount(try r.readU32(), minElemBytes: 4, estDecodedElemBytes: 4)
                try r.chargeBytes(distCount * 4)
                distances.reserveCapacity(distCount)
                for _ in 0..<distCount {
                    distances.append(try r.readF32())
                }
            }
        }
        return QueryResponse(
            snapshotRevision: snapshotRevision,
            databaseEpoch: databaseEpoch,
            count: count,
            items: items,
            nextPageCursor: nextPageCursor,
            includedRefs: includedRefs,
            distances: distances
        )
    }

    public static func decodeExplainResp(_ payload: Data) throws -> ExplainReport {
        var r = try ByteReader(payload)
        let planKind = try r.readU8()
        let hasIdx = (try r.readU8()) != 0
        let indexId = hasIdx ? try r.readU32() : nil
        let indexName = try r.readString()
        let recordsScanned = try r.readU64()
        let resultsReturned = try r.readU64()
        let rlsFiltered = try r.readU64()
        let elapsedUs = try r.readU64()
        let estimatedCost = try r.readU64()
        return ExplainReport(
            planKind: planKind,
            indexId: indexId,
            indexName: indexName,
            recordsScanned: recordsScanned,
            resultsReturned: resultsReturned,
            rlsFiltered: rlsFiltered,
            elapsedUs: elapsedUs,
            estimatedCost: estimatedCost
        )
    }

    public static func encodeMutateReq(requestId: UInt32, env: MutationEnvelope) -> Data {
        var w = ByteWriter(capacity: 256)
        w.writeString(env.clientId)
        w.writeString(env.mutationId)
        w.writeU64(env.baseRevision)
        if let gen = env.recordGeneration {
            w.writeU8(1)
            w.writeU64(gen)
        } else {
            w.writeU8(0)
        }
        w.writeU8(env.op.rawValue)
        w.writeString(env.path)
        writeValue(env.payload, to: &w, preserveObjectAbsent: env.op == .patch)
        w.writeU64(env.casExpectedRevision)
        w.writeU64(env.casExpectedGeneration)
        return encodeFrame(msgType: .mutateReq, requestId: requestId, payload: w.data)
    }

    public static func decodeMutationReceipt(_ payload: Data) throws -> MutationReceipt {
        var r = try ByteReader(payload)
        let rev = try r.readU64()
        let gen = try r.readU64()
        let status = ZdbStatusCode(rawStatus: try r.readU16())
        let result = try readValue(from: &r, depth: 0)
        return MutationReceipt(revision: rev, generation: gen, status: status, result: result)
    }

    public static func encodeTxReq(requestId: UInt32, tx: TxRequest) -> Data {
        var w = ByteWriter(capacity: 512)
        w.writeString(tx.clientId)
        w.writeString(tx.mutationId)
        w.writeU64(tx.baseRevision)
        w.writeString(tx.partitionId)

        w.writeU32(UInt32(tx.readSet.count))
        for entry in tx.readSet {
            w.writeString(entry.path)
            w.writeU64(entry.expectedRevision)
            w.writeU64(entry.expectedGeneration)
        }

        w.writeU32(UInt32(tx.rangeReads.count))
        for entry in tx.rangeReads {
            w.writeU32(entry.indexId)
            w.writeBytes(entry.startKey)
            w.writeBytes(entry.endKey)
            w.writeU64(entry.snapshotRevision)
        }

        w.writeU32(UInt32(tx.ops.count))
        for op in tx.ops {
            w.writeU8(op.op.rawValue)
            w.writeString(op.path)
            if let gen = op.recordGeneration {
                w.writeU8(1)
                w.writeU64(gen)
            } else {
                w.writeU8(0)
            }
            writeValue(op.payload, to: &w, preserveObjectAbsent: op.op == .patch)
            w.writeU64(op.casExpectedRevision)
            w.writeU64(op.casExpectedGeneration)
        }

        return encodeFrame(msgType: .txReq, requestId: requestId, payload: w.data)
    }

    public static func encodeSubscribeReq(
        requestId: UInt32,
        path: String,
        kind: SubscriptionKind,
        cursor: Cursor? = nil,
        querySpec: SubscribeQuerySpec? = nil
    ) -> Data {
        var w = ByteWriter(capacity: 128)
        w.writeString(path)
        w.writeU8(kind.rawValue)
        if let cursor = cursor {
            w.writeU8(1)
            writeCursor(cursor, to: &w)
        } else {
            w.writeU8(0)
        }
        // Backwards-compatible trailing extension for Class B/C live query predicates
        if let spec = querySpec, !spec.isEmpty {
            w.writeU8(1)
            w.writeU32(UInt32(spec.filters.count))
            for f in spec.filters {
                w.writeString(f.field)
                w.writeU8(f.op.rawValue)
                writeValue(f.value, to: &w)
            }
            w.writeU32(UInt32(spec.orderBy.count))
            for ob in spec.orderBy {
                w.writeString(ob.field)
                w.writeU8(ob.direction.rawValue)
            }
            if let limit = spec.limit {
                w.writeU8(1)
                w.writeU32(limit)
            } else {
                w.writeU8(0)
            }
            w.writeU32(UInt32(spec.orGroups.count))
            for group in spec.orGroups {
                w.writeU32(UInt32(group.count))
                for f in group {
                    w.writeString(f.field)
                    w.writeU8(f.op.rawValue)
                    writeValue(f.value, to: &w)
                }
            }
            if let ft = spec.fulltext {
                w.writeU8(1)
                w.writeString(ft.field)
                w.writeString(ft.query)
            } else {
                w.writeU8(0)
            }
            if spec.countOnly {
                w.writeU8(1)
            }
        }
        return encodeFrame(msgType: .subscribeReq, requestId: requestId, payload: w.data)
    }

    public static func decodeSubscribeAck(_ payload: Data) throws -> SubscribeAck {
        var r = try ByteReader(payload)
        let subscriptionId = try r.readU64()
        let cursor = try readCursor(from: &r)
        let snapCount = try r.validateCount(try r.readU32(), minElemBytes: 26, estDecodedElemBytes: 64)
        var snapshot: [RecordEnvelope] = []
        snapshot.reserveCapacity(snapCount)
        for _ in 0..<snapCount {
            snapshot.append(try readRecordEnvelope(from: &r))
        }
        let deltaCount = try r.validateCount(try r.readU32(), minElemBytes: 39, estDecodedElemBytes: 64)
        var deltas: [ChangeEvent] = []
        deltas.reserveCapacity(deltaCount)
        for _ in 0..<deltaCount {
            deltas.append(try readChangeEvent(from: &r))
        }
        return SubscribeAck(subscriptionId: subscriptionId, cursor: cursor, snapshot: snapshot, deltas: deltas)
    }

    public static func decodeSubscribeDelta(_ payload: Data) throws -> SubscribeDelta {
        var r = try ByteReader(payload)
        let subscriptionId = try r.readU64()
        let databaseEpoch = try r.readU64()
        let securityVersion = try r.readU64()
        let count = try r.validateCount(try r.readU32(), minElemBytes: 39, estDecodedElemBytes: 64)
        var deltas: [ChangeEvent] = []
        deltas.reserveCapacity(count)
        for _ in 0..<count {
            deltas.append(try readChangeEvent(from: &r))
        }
        return SubscribeDelta(
            subscriptionId: subscriptionId,
            databaseEpoch: databaseEpoch,
            securityVersion: securityVersion,
            deltas: deltas
        )
    }

    public static func decodeSubscribeResync(_ payload: Data) throws -> SubscribeResync {
        var r = try ByteReader(payload)
        let subscriptionId = try r.readU64()
        let code = ZdbStatusCode(rawStatus: try r.readU16())
        let rawReason = try r.readU8()
        let reason = SubscribeResyncReason(rawValue: rawReason) ?? .cursorExpired
        let message = try r.readString()
        return SubscribeResync(subscriptionId: subscriptionId, code: code, reason: reason, message: message)
    }

    public static func encodeUnsubscribeReq(requestId: UInt32, subscriptionId: UInt64) -> Data {
        var w = ByteWriter(capacity: 8)
        w.writeU64(subscriptionId)
        return encodeFrame(msgType: .unsubscribeReq, requestId: requestId, payload: w.data)
    }

    public static func encodeSyncPullReq(
        requestId: UInt32,
        partitionId: String,
        afterRevision: UInt64,
        expectedEpoch: UInt64? = nil,
        afterOrdinal: UInt32? = nil
    ) -> Data {
        var w = ByteWriter(capacity: 72)
        w.writeString(partitionId)
        w.writeU64(afterRevision)
        if let epoch = expectedEpoch {
            w.writeU8(1)
            w.writeU64(epoch)
        } else {
            w.writeU8(0)
        }
        if let ordinal = afterOrdinal {
            w.writeU8(1)
            w.writeU32(ordinal)
        }
        return encodeFrame(msgType: .syncPullReq, requestId: requestId, payload: w.data)
    }

    public static func decodeSyncPullResp(_ payload: Data) throws -> SyncPullResp {
        var r = try ByteReader(payload)
        let databaseEpoch = try r.readU64()
        let currentRevision = try r.readU64()
        let gcFloorRevision = try r.readU64()
        let securityVersion = try r.readU64()
        let count = try r.validateCount(try r.readU32(), minElemBytes: 39, estDecodedElemBytes: 64)
        var events: [ChangeEvent] = []
        events.reserveCapacity(count)
        for _ in 0..<count {
            events.append(try readChangeEvent(from: &r))
        }
        var hasMore = false
        var lastOrdinal: UInt32? = nil
        if r.remaining >= 1 {
            hasMore = (try r.readU8()) != 0
        }
        if r.remaining >= 4 {
            let rawOrdinal = try r.readU32()
            lastOrdinal = (rawOrdinal == UInt32.max) ? nil : rawOrdinal
        }
        return SyncPullResp(
            databaseEpoch: databaseEpoch,
            currentRevision: currentRevision,
            gcFloorRevision: gcFloorRevision,
            securityVersion: securityVersion,
            events: events,
            hasMore: hasMore,
            lastOrdinal: lastOrdinal
        )
    }

    public static func encodeAdminIndexPayload(action: UInt8, def: IndexDef) -> Data {
        var w = ByteWriter(capacity: 128)
        w.writeU8(action)
        w.writeU32(def.id)
        w.writeString(def.name)
        w.writeString(def.collectionPattern)
        w.writeU8(def.kind.rawValue)
        w.writeU8(def.state.rawValue)
        w.writeU32(def.maxArrayIndexElements)
        w.writeU32(UInt32(def.fields.count))
        for f in def.fields {
            w.writeString(f.name)
            w.writeU8(f.direction.rawValue)
        }
        return w.data
    }

    public static func encodeAdminIndexReq(requestId: UInt32, action: UInt8, def: IndexDef) -> Data {
        encodeFrame(msgType: .adminIndexReq, requestId: requestId, payload: encodeAdminIndexPayload(action: action, def: def))
    }

    public static func parseResponseFrame<T>(
        _ frameBytes: Data,
        expectedType: MsgType,
        decode: (Data) throws -> T
    ) throws -> T {
        let (hdr, payload) = try decodeFrame(frameBytes)
        if hdr.msgType == .errorResp {
            throw try decodeErrorResp(payload)
        }
        if hdr.msgType != expectedType {
            throw ZdbError(
                code: .internalError,
                message: "Unexpected response msgType \(hdr.msgType), expected \(expectedType)"
            )
        }
        return try decode(payload)
    }
}
