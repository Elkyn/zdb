import Foundation

/// Public aliases so callers can reference `ZdbWireCodec`, `ZdbMsgType`, `ZdbFrameHeader`,
/// and `ZdbChangeEvent` interchangeably with `WireCodec`, `MsgType`, `FrameHeader`, and `ChangeEvent`.
public typealias ZdbWireCodec = WireCodec
public typealias ZdbMsgType = MsgType
public typealias ZdbFrameHeader = FrameHeader
public typealias ZdbChangeEvent = ChangeEvent

public enum AdminIndexAction: UInt8, Sendable, Equatable {
    case add = 0
    case setState = 1
    case drop = 2
    case list = 3
}

public struct SyncPullRequest: Sendable, Equatable {
    public let partitionId: String
    public let afterRevision: UInt64
    public let expectedEpoch: UInt64?
    public let afterOrdinal: UInt32?

    public init(
        partitionId: String,
        afterRevision: UInt64,
        expectedEpoch: UInt64? = nil,
        afterOrdinal: UInt32? = nil
    ) {
        self.partitionId = partitionId
        self.afterRevision = afterRevision
        self.expectedEpoch = expectedEpoch
        self.afterOrdinal = afterOrdinal
    }
}

public struct SubscribeRequest: Sendable, Equatable {
    public let path: String
    public let kind: SubscriptionKind
    public let cursor: Cursor?
    public let querySpec: SubscribeQuerySpec?

    public init(
        path: String,
        kind: SubscriptionKind,
        cursor: Cursor? = nil,
        querySpec: SubscribeQuerySpec? = nil
    ) {
        self.path = path
        self.kind = kind
        self.cursor = cursor
        self.querySpec = querySpec
    }
}

extension WireCodec {
    // MARK: - Internal Envelope Writers (matching core/codec/wire_payloads.zig byte-for-byte)

    internal static func writeRecordEnvelope(_ rec: RecordEnvelope, to w: inout ByteWriter) {
        w.writeString(rec.partitionId)
        w.writeString(rec.path)
        w.writeU64(rec.revision)
        w.writeU64(rec.generation)
        w.writeU8(rec.deleted ? 1 : 0)
        writeValue(rec.payload, to: &w)
    }

    internal static func writeChangeEvent(_ ev: ChangeEvent, to w: inout ByteWriter) {
        w.writeString(ev.partitionId)
        w.writeU64(ev.revision)
        w.writeU32(ev.ordinal)
        w.writeU64(ev.txId)
        w.writeString(ev.mutationId)
        w.writeString(ev.recordPath)
        w.writeU8(ev.op.rawValue)
        w.writeU32(UInt32(ev.changedFields.count))
        for cf in ev.changedFields {
            w.writeString(cf)
        }
        writeValue(ev.beforeIndexedFields, to: &w)
        writeValue(ev.afterOrDelta, to: &w)
    }

    // MARK: - Ping / Pong

    public static func encodePing(requestId: UInt32, payload: Data = Data()) -> Data {
        encodeFrame(msgType: .ping, requestId: requestId, payload: payload)
    }

    public static func encodePong(requestId: UInt32, payload: Data = Data()) -> Data {
        encodeFrame(msgType: .pong, requestId: requestId, payload: payload)
    }

    public static func decodePong(_ payload: Data) -> Data {
        payload
    }

    // MARK: - Error Response

    public static func encodeErrorRespPayload(
        code: ZdbStatusCode,
        message: String,
        detail: String = ""
    ) -> Data {
        var w = ByteWriter(capacity: 64)
        w.writeU16(code.rawValue)
        w.writeString(message)
        w.writeString(detail)
        return w.data
    }

    public static func encodeErrorResp(
        requestId: UInt32,
        code: ZdbStatusCode,
        message: String,
        detail: String = ""
    ) -> Data {
        encodeFrame(
            msgType: .errorResp,
            requestId: requestId,
            payload: encodeErrorRespPayload(code: code, message: message, detail: detail)
        )
    }

    // MARK: - Admin Index Response & Request Decode

    public static func encodeAdminIndexReq(
        requestId: UInt32,
        action: AdminIndexAction,
        def: IndexDef
    ) throws -> Data {
        try encodeAdminIndexReq(requestId: requestId, action: action.rawValue, def: def)
    }

    public static func decodeAdminIndexResp(_ payload: Data) throws -> [IndexDef] {
        var r = try ByteReader(payload)
        _ = try r.readU8() // ok byte
        let count = try r.validateCount(try r.readU32(), minElemBytes: 18, estDecodedElemBytes: 48)
        var out: [IndexDef] = []
        out.reserveCapacity(count)
        for _ in 0..<count {
            try r.chargeNodes(1)
            let id = try r.readU32()
            let name = try r.readString()
            let collectionPattern = try r.readString()
            let rawKind = try r.readU8()
            guard let kind = IndexKind(rawValue: rawKind) else {
                throw ZdbError(code: .invalidArgument, message: "Invalid IndexKind: \(rawKind)")
            }
            let rawState = try r.readU8()
            guard let state = IndexState(rawValue: rawState) else {
                throw ZdbError(code: .invalidArgument, message: "Invalid IndexState: \(rawState)")
            }
            let fcount = try r.validateCount(try r.readU32(), minElemBytes: 5, estDecodedElemBytes: 24)
            var fields: [IndexFieldDef] = []
            fields.reserveCapacity(fcount)
            for _ in 0..<fcount {
                try r.chargeNodes(1)
                let fname = try r.readString()
                let rawDir = try r.readU8()
                guard let dir = SortDirection(rawValue: rawDir) else {
                    throw ZdbError(code: .invalidArgument, message: "Invalid SortDirection: \(rawDir)")
                }
                fields.append(IndexFieldDef(name: fname, direction: dir))
            }
            out.append(IndexDef(
                id: id,
                name: name,
                collectionPattern: collectionPattern,
                kind: kind,
                state: state,
                fields: fields
            ))
        }
        if r.remaining > 0 {
            let extVersion = try r.readU8()
            if extVersion == 0x01 {
                for i in 0..<count {
                    let metaFlags = try r.readU8()
                    let base = out[i]
                    var dims = base.vectorDimensions
                    var metric = base.vectorMetric
                    var m = base.vectorM
                    var ef = base.vectorEfConstruction
                    var geoCurve = base.geoCurve
                    var geoMinLevel = base.geoMinLevel
                    var geoMaxLevel = base.geoMaxLevel
                    if (metaFlags & 0x01) != 0 {
                        dims = try r.readU32()
                        let rawMetric = try r.readU8()
                        guard let parsedMetric = VectorMetric(rawValue: rawMetric) else {
                            throw ZdbError(code: .invalidArgument, message: "Invalid VectorMetric: \(rawMetric)")
                        }
                        metric = parsedMetric
                        m = try r.readU16()
                        ef = try r.readU16()
                    }
                    if (metaFlags & 0x02) != 0 {
                        geoCurve = try r.readU8()
                        geoMinLevel = try r.readU8()
                        geoMaxLevel = try r.readU8()
                    }
                    let isCg = (metaFlags & 0x04) != 0
                    out[i] = IndexDef(
                        id: base.id,
                        name: base.name,
                        collectionPattern: base.collectionPattern,
                        kind: base.kind,
                        state: base.state,
                        maxArrayIndexElements: base.maxArrayIndexElements,
                        fields: base.fields,
                        vectorDimensions: dims,
                        vectorMetric: metric,
                        vectorM: m,
                        vectorEfConstruction: ef,
                        geoCurve: geoCurve,
                        geoMinLevel: geoMinLevel,
                        geoMaxLevel: geoMaxLevel,
                        collectionGroup: isCg
                    )
                }
            }
        }
        return out
    }

    public static func encodeAdminIndexResp(
        requestId: UInt32,
        defs: [IndexDef],
        ok: Bool = true
    ) -> Data {
        var w = ByteWriter(capacity: 128)
        w.writeU8(ok ? 1 : 0)
        w.writeU32(UInt32(defs.count))
        var hasV3Meta = false
        for d in defs {
            w.writeU32(d.id)
            w.writeString(d.name)
            w.writeString(d.collectionPattern)
            w.writeU8(d.kind.rawValue)
            w.writeU8(d.state.rawValue)
            w.writeU32(UInt32(d.fields.count))
            for f in d.fields {
                w.writeString(f.name)
                w.writeU8(f.direction.rawValue)
            }
            if d.kind == .vector || d.kind == .geo || d.collectionGroup {
                hasV3Meta = true
            }
        }
        if hasV3Meta {
            w.writeU8(0x01)
            for d in defs {
                var metaFlags: UInt8 = 0
                if d.kind == .vector { metaFlags |= 0x01 }
                if d.kind == .geo { metaFlags |= 0x02 }
                if d.collectionGroup { metaFlags |= 0x04 }
                w.writeU8(metaFlags)
                if (metaFlags & 0x01) != 0 {
                    w.writeU32(d.vectorDimensions)
                    w.writeU8(d.vectorMetric.rawValue)
                    w.writeU16(d.vectorM)
                    w.writeU16(d.vectorEfConstruction)
                }
                if (metaFlags & 0x02) != 0 {
                    w.writeU8(d.geoCurve)
                    w.writeU8(d.geoMinLevel)
                    w.writeU8(d.geoMaxLevel)
                }
            }
        }
        return encodeFrame(msgType: .adminIndexResp, requestId: requestId, payload: w.data)
    }

    // MARK: - Symmetric Response Encoders (for server interop & offline unit tests)

    public static func encodeAuthResp(requestId: UInt32, resp: AuthResp) -> Data {
        var w = ByteWriter(capacity: 64)
        w.writeU8(resp.authenticated ? 1 : 0)
        w.writeString(resp.subject)
        w.writeU64(resp.securityVersion)
        return encodeFrame(msgType: .authResp, requestId: requestId, payload: w.data)
    }

    public static func encodeQueryResp(requestId: UInt32, resp: QueryResponse) -> Data {
        var w = ByteWriter(capacity: 256)
        w.writeU64(resp.snapshotRevision)
        w.writeU64(resp.databaseEpoch)
        w.writeU64(resp.count)
        w.writeU32(UInt32(resp.items.count))
        for rec in resp.items {
            writeRecordEnvelope(rec, to: &w)
        }
        if let pc = resp.nextPageCursor {
            w.writeU8(1)
            writePageCursor(pc, to: &w)
        } else {
            w.writeU8(0)
        }
        w.writeU32(UInt32(resp.includedRefs.count))
        for ref in resp.includedRefs {
            w.writeString(ref.path)
            w.writeU8(ref.status.rawValue)
            if let rec = ref.record {
                w.writeU8(1)
                writeRecordEnvelope(rec, to: &w)
            } else {
                w.writeU8(0)
            }
        }
        var respExtFlags: UInt8 = 0
        if !resp.distances.isEmpty { respExtFlags |= 0x01 }
        if !resp.scores.isEmpty { respExtFlags |= 0x02 }
        if resp.aggregateResult != nil { respExtFlags |= 0x04 }
        if !resp.geoDistances.isEmpty { respExtFlags |= 0x08 }
        if respExtFlags != 0 {
            w.writeU8(respExtFlags)
            if (respExtFlags & 0x01) != 0 {
                w.writeU32(UInt32(resp.distances.count))
                for d in resp.distances {
                    w.writeF32(d)
                }
            }
            if (respExtFlags & 0x02) != 0 {
                let emitBm25 = !resp.bm25Scores.isEmpty && resp.bm25Scores.count == resp.scores.count
                w.writeU8(emitBm25 ? 0x01 : 0x00)
                w.writeU32(UInt32(resp.scores.count))
                for i in 0..<resp.scores.count {
                    w.writeF32(resp.scores[i])
                    if emitBm25 {
                        w.writeF32(resp.bm25Scores[i])
                    }
                }
            }
            if (respExtFlags & 0x04) != 0, let ar = resp.aggregateResult {
                w.writeU32(UInt32(ar.groups.count))
                w.writeU32(UInt32(ar.aliases.count))
                for al in ar.aliases {
                    w.writeString(al)
                }
                w.writeU32(UInt32(ar.groupBy.count))
                for gb in ar.groupBy {
                    w.writeString(gb)
                }
                for grp in ar.groups {
                    for gb in ar.groupBy {
                        writeValue(grp.key[gb] ?? .absent, to: &w)
                    }
                    for al in ar.aliases {
                        writeValue(grp.values[al] ?? .null, to: &w)
                    }
                }
            }
            if (respExtFlags & 0x08) != 0 {
                w.writeU32(UInt32(resp.geoDistances.count))
                for gd in resp.geoDistances {
                    w.writeF32(gd)
                }
            }
        }
        return encodeFrame(msgType: .queryResp, requestId: requestId, payload: w.data)
    }

    public static func encodeMutationReceipt(
        requestId: UInt32,
        msgType: MsgType = .mutateResp,
        receipt: MutationReceipt
    ) -> Data {
        var w = ByteWriter(capacity: 64)
        w.writeU64(receipt.revision)
        w.writeU64(receipt.generation)
        w.writeU16(receipt.status.rawValue)
        writeValue(receipt.result, to: &w)
        return encodeFrame(msgType: msgType, requestId: requestId, payload: w.data)
    }

    public static func encodeSubscribeAck(requestId: UInt32, ack: SubscribeAck) -> Data {
        var w = ByteWriter(capacity: 256)
        w.writeU64(ack.subscriptionId)
        writeCursor(ack.cursor, to: &w)
        w.writeU32(UInt32(ack.snapshot.count))
        for rec in ack.snapshot {
            writeRecordEnvelope(rec, to: &w)
        }
        w.writeU32(UInt32(ack.deltas.count))
        for ev in ack.deltas {
            writeChangeEvent(ev, to: &w)
        }
        return encodeFrame(msgType: .subscribeAck, requestId: requestId, payload: w.data)
    }

    public static func encodeSubscribeDelta(requestId: UInt32 = 0, delta: SubscribeDelta) -> Data {
        var w = ByteWriter(capacity: 256)
        w.writeU64(delta.subscriptionId)
        w.writeU64(delta.databaseEpoch)
        w.writeU64(delta.securityVersion)
        w.writeU32(UInt32(delta.deltas.count))
        for ev in delta.deltas {
            writeChangeEvent(ev, to: &w)
        }
        return encodeFrame(msgType: .subscribeDelta, requestId: requestId, payload: w.data)
    }

    public static func encodeSubscribeResync(requestId: UInt32 = 0, resync: SubscribeResync) -> Data {
        var w = ByteWriter(capacity: 64)
        w.writeU64(resync.subscriptionId)
        w.writeU16(resync.code.rawValue)
        w.writeU8(resync.reason.rawValue)
        w.writeString(resync.message)
        return encodeFrame(msgType: .subscribeResync, requestId: requestId, payload: w.data)
    }

    public static func encodeSyncPullResp(requestId: UInt32, resp: SyncPullResp) -> Data {
        var w = ByteWriter(capacity: 256)
        w.writeU64(resp.databaseEpoch)
        w.writeU64(resp.currentRevision)
        w.writeU64(resp.gcFloorRevision)
        w.writeU64(resp.securityVersion)
        w.writeU32(UInt32(resp.events.count))
        for ev in resp.events {
            writeChangeEvent(ev, to: &w)
        }
        if resp.hasMore || resp.lastOrdinal != nil || resp.snapshotRequired {
            w.writeU8(resp.hasMore ? 1 : 0)
            w.writeU32(resp.lastOrdinal ?? UInt32.max)
            if resp.snapshotRequired { w.writeU8(1) }
        }
        return encodeFrame(msgType: .syncPullResp, requestId: requestId, payload: w.data)
    }

    // MARK: - Request Decoders (useful for test harnesses & protocol inspection)

    public static func decodeAuthReq(_ payload: Data) throws -> String {
        var r = try ByteReader(payload)
        return try r.readString()
    }

    public static func decodeSubscribeReq(_ payload: Data) throws -> SubscribeRequest {
        var r = try ByteReader(payload)
        let path = try r.readString()
        let rawKind = try r.readU8()
        guard let kind = SubscriptionKind(rawValue: rawKind) else {
            throw ZdbError(code: .invalidArgument, message: "Invalid SubscriptionKind: \(rawKind)")
        }
        let hasCursor = (try r.readU8()) != 0
        let cursor = hasCursor ? try readCursor(from: &r) : nil
        var querySpec: SubscribeQuerySpec? = nil
        if r.remaining >= 1 {
            let hasSpec = (try r.readU8()) != 0
            if hasSpec {
                let fcount = try r.validateCount(try r.readU32(), minElemBytes: 6, estDecodedElemBytes: 32)
                var filters: [QueryFilter] = []
                filters.reserveCapacity(fcount)
                for _ in 0..<fcount {
                    let field = try r.readString()
                    let rawOp = try r.readU8()
                    guard let op = FilterOp(rawValue: rawOp) else {
                        throw ZdbError(code: .invalidArgument, message: "Invalid FilterOp: \(rawOp)")
                    }
                    let val = try readValue(from: &r, depth: 0)
                    filters.append(QueryFilter(field: field, op: op, value: val))
                }
                let ocount = try r.validateCount(try r.readU32(), minElemBytes: 5, estDecodedElemBytes: 24)
                var orderBy: [QueryOrderBy] = []
                orderBy.reserveCapacity(ocount)
                for _ in 0..<ocount {
                    let field = try r.readString()
                    let rawDir = try r.readU8()
                    guard let dir = SortDirection(rawValue: rawDir) else {
                        throw ZdbError(code: .invalidArgument, message: "Invalid SortDirection: \(rawDir)")
                    }
                    orderBy.append(QueryOrderBy(field: field, direction: dir))
                }
                let hasLimit = (try r.readU8()) != 0
                let limit = hasLimit ? try r.readU32() : nil
                let ogCount = try r.validateCount(try r.readU32(), minElemBytes: 4, estDecodedElemBytes: 24)
                var orGroups: [[QueryFilter]] = []
                orGroups.reserveCapacity(ogCount)
                for _ in 0..<ogCount {
                    let gLen = try r.validateCount(try r.readU32(), minElemBytes: 6, estDecodedElemBytes: 32)
                    var group: [QueryFilter] = []
                    group.reserveCapacity(gLen)
                    for _ in 0..<gLen {
                        let field = try r.readString()
                        let rawOp = try r.readU8()
                        guard let op = FilterOp(rawValue: rawOp) else {
                            throw ZdbError(code: .invalidArgument, message: "Invalid FilterOp: \(rawOp)")
                        }
                        let val = try readValue(from: &r, depth: 0)
                        group.append(QueryFilter(field: field, op: op, value: val))
                    }
                    orGroups.append(group)
                }
                let hasFulltext = (try r.readU8()) != 0
                let fulltext: FulltextQuery? = hasFulltext
                    ? FulltextQuery(field: try r.readString(), query: try r.readString())
                    : nil
                var countOnly = false
                if r.remaining >= 1 {
                    countOnly = (try r.readU8()) != 0
                }
                querySpec = SubscribeQuerySpec(
                    filters: filters,
                    orGroups: orGroups,
                    orderBy: orderBy,
                    limit: limit,
                    fulltext: fulltext,
                    countOnly: countOnly
                )
            }
        }
        return SubscribeRequest(path: path, kind: kind, cursor: cursor, querySpec: querySpec)
    }

    public static func decodeUnsubscribeReq(_ payload: Data) throws -> UInt64 {
        var r = try ByteReader(payload)
        return try r.readU64()
    }

    public static func decodeSyncPullReq(_ payload: Data) throws -> SyncPullRequest {
        var r = try ByteReader(payload)
        let partitionId = try r.readString()
        let afterRevision = try r.readU64()
        var expectedEpoch: UInt64? = nil
        if r.remaining >= 1 {
            let hasEpoch = (try r.readU8()) != 0
            if hasEpoch {
                expectedEpoch = try r.readU64()
            }
        }
        var afterOrdinal: UInt32? = nil
        if r.remaining >= 1 {
            let hasOrdinal = (try r.readU8()) != 0
            if hasOrdinal {
                afterOrdinal = try r.readU32()
            }
        }
        return SyncPullRequest(
            partitionId: partitionId,
            afterRevision: afterRevision,
            expectedEpoch: expectedEpoch,
            afterOrdinal: afterOrdinal
        )
    }

    public static func decodeMutateReq(_ payload: Data) throws -> MutationEnvelope {
        var r = try ByteReader(payload)
        let clientId = try r.readString()
        let mutationId = try r.readString()
        let baseRevision = try r.readU64()
        let hasGen = (try r.readU8()) != 0
        let recordGeneration = hasGen ? try r.readU64() : nil
        let rawOp = try r.readU8()
        guard let op = MutationOp(rawValue: rawOp) else {
            throw ZdbError(code: .invalidArgument, message: "Invalid MutationOp: \(rawOp)")
        }
        let path = try r.readString()
        let val = try readValue(from: &r, depth: 0)
        let casRev = try r.readU64()
        let casGen = try r.readU64()
        return MutationEnvelope(
            clientId: clientId,
            mutationId: mutationId,
            baseRevision: baseRevision,
            recordGeneration: recordGeneration,
            op: op,
            path: path,
            payload: val,
            casExpectedRevision: casRev,
            casExpectedGeneration: casGen
        )
    }

    public static func decodeQueryReq(_ payload: Data) throws -> QueryRequest {
        var r = try ByteReader(payload)
        let path = try r.readString()
        let flags = try r.readU8()
        let shallow = (flags & 0x01) != 0
        let countOnly = (flags & 0x02) != 0
        let hasDepth = (flags & 0x04) != 0
        let hasLimit = (flags & 0x08) != 0
        let hasPageCursor = (flags & 0x10) != 0
        let exactGet = (flags & 0x20) != 0
        let hasOrGroups = (flags & 0x40) != 0
        let hasFulltext = (flags & 0x80) != 0

        let depth = hasDepth ? try r.readU16() : nil
        let fcount = try r.validateCount(try r.readU32(), minElemBytes: 6, estDecodedElemBytes: 32)
        var filters: [QueryFilter] = []
        filters.reserveCapacity(fcount)
        for _ in 0..<fcount {
            let field = try r.readString()
            let rawOp = try r.readU8()
            guard let op = FilterOp(rawValue: rawOp) else {
                throw ZdbError(code: .invalidArgument, message: "Invalid FilterOp: \(rawOp)")
            }
            let val = try readValue(from: &r, depth: 0)
            filters.append(QueryFilter(field: field, op: op, value: val))
        }
        let ocount = try r.validateCount(try r.readU32(), minElemBytes: 5, estDecodedElemBytes: 24)
        var orderBy: [QueryOrderBy] = []
        orderBy.reserveCapacity(ocount)
        for _ in 0..<ocount {
            let field = try r.readString()
            let rawDir = try r.readU8()
            guard let dir = SortDirection(rawValue: rawDir) else {
                throw ZdbError(code: .invalidArgument, message: "Invalid SortDirection: \(rawDir)")
            }
            orderBy.append(QueryOrderBy(field: field, direction: dir))
        }
        let limit = hasLimit ? try r.readU32() : nil
        let pageCursor = hasPageCursor ? try readPageCursor(from: &r) : nil

        let pcount = try r.validateCount(try r.readU32(), minElemBytes: 4, estDecodedElemBytes: 16)
        var projection: [String] = []
        projection.reserveCapacity(pcount)
        for _ in 0..<pcount {
            projection.append(try r.readString())
        }
        let rcount = try r.validateCount(try r.readU32(), minElemBytes: 4, estDecodedElemBytes: 16)
        var includeRefs: [String] = []
        includeRefs.reserveCapacity(rcount)
        for _ in 0..<rcount {
            includeRefs.append(try r.readString())
        }
        var orGroups: [[QueryFilter]] = []
        if hasOrGroups {
            let ogCount = try r.validateCount(try r.readU32(), minElemBytes: 4, estDecodedElemBytes: 24)
            orGroups.reserveCapacity(ogCount)
            for _ in 0..<ogCount {
                let gLen = try r.validateCount(try r.readU32(), minElemBytes: 6, estDecodedElemBytes: 32)
                var group: [QueryFilter] = []
                group.reserveCapacity(gLen)
                for _ in 0..<gLen {
                    let field = try r.readString()
                    let rawOp = try r.readU8()
                    guard let op = FilterOp(rawValue: rawOp) else {
                        throw ZdbError(code: .invalidArgument, message: "Invalid FilterOp: \(rawOp)")
                    }
                    let val = try readValue(from: &r, depth: 0)
                    group.append(QueryFilter(field: field, op: op, value: val))
                }
                orGroups.append(group)
            }
        }
        let fulltext: FulltextQuery? = hasFulltext
            ? FulltextQuery(field: try r.readString(), query: try r.readString())
            : nil
        var vector: VectorQuery? = nil
        var hybrid: HybridRrfSpec? = nil
        var aggregate: AggregateSpec? = nil
        var geo: GeoQuery? = nil
        var collectionGroup: CollectionGroupSpec? = nil
        if r.remaining >= 1 {
            let extFlags = try r.readU8()
            if (extFlags & 0x01) != 0 {
                let vfield = try r.readString()
                let vfieldBytes = vfield.utf8.count
                guard vfieldBytes >= 1 && vfieldBytes <= WireConstants.maxVectorFieldBytes else {
                    throw ZdbError(
                        code: .invalidArgument,
                        message: "VectorQuery field must be 1...\(WireConstants.maxVectorFieldBytes) UTF-8 bytes (got \(vfieldBytes))"
                    )
                }
                let rawMetric = try r.readU8()
                guard let vmetric = VectorMetric(rawValue: rawMetric) else {
                    throw ZdbError(code: .invalidArgument, message: "Invalid VectorMetric: \(rawMetric)")
                }
                let vefSearch = try r.readU16()
                let hasMaxDist = (try r.readU8()) != 0
                let maxDist: Float?
                if hasMaxDist {
                    let md = try r.readF32()
                    guard md.isFinite else {
                        throw ZdbError(code: .invalidArgument, message: "VectorQuery maxDistance must be finite (got \(md))")
                    }
                    maxDist = md
                } else {
                    maxDist = nil
                }
                let rawDims = try r.readU32()
                guard rawDims >= 1 && Int(rawDims) <= WireConstants.maxVectorDimensions else {
                    throw ZdbError(
                        code: .invalidArgument,
                        message: "VectorQuery values must have 1...\(WireConstants.maxVectorDimensions) dimensions (got \(rawDims))"
                    )
                }
                let dims = try r.validateCount(rawDims, minElemBytes: 4, estDecodedElemBytes: 4)
                try r.chargeNodes(1)
                try r.chargeBytes(dims * 4)
                var vals: [Float] = []
                vals.reserveCapacity(dims)
                for idx in 0..<dims {
                    let fv = try r.readF32()
                    guard fv.isFinite else {
                        throw ZdbError(code: .invalidArgument, message: "VectorQuery values[\(idx)] must be finite (got \(fv))")
                    }
                    vals.append(fv)
                }
                vector = VectorQuery(
                    field: vfield,
                    values: vals,
                    metric: vmetric,
                    efSearch: vefSearch,
                    maxDistance: maxDist
                )
            }
            if (extFlags & 0x02) != 0 {
                let cfgFlags = try r.readU8()
                guard (cfgFlags & 0xFC) == 0 else {
                    throw ZdbError(code: .invalidArgument, message: "Invalid HybridRrfSpec config_flags: \(cfgFlags)")
                }
                let bm25Only = (cfgFlags & 0x01) != 0
                let rrfK = try r.readU32()
                let bm25W = try r.readF32()
                let vecW = try r.readF32()
                let k1 = try r.readF32()
                let b = try r.readF32()
                let bm25K = try r.readU32()
                let vecK = try r.readU32()
                let mult = try r.readU16()
                let rawMm = try r.readU8()
                guard let ftMm = FulltextMatchMode(rawValue: rawMm) else {
                    throw ZdbError(code: .invalidArgument, message: "Invalid FulltextMatchMode: \(rawMm)")
                }
                let spec = HybridRrfSpec(
                    bm25Only: bm25Only,
                    rrfK: rrfK,
                    bm25Weight: bm25W,
                    vectorWeight: vecW,
                    bm25K1: k1,
                    bm25B: b,
                    bm25K: bm25K,
                    vectorK: vecK,
                    candidateMultiplier: mult,
                    ftMatchMode: ftMm
                )
                try spec.validate()
                hybrid = spec
            }
            if (extFlags & 0x04) != 0 {
                let rawGb = try r.readU32()
                guard Int(rawGb) <= WireConstants.maxAggGroupByFields else {
                    throw ZdbError(code: .invalidArgument, message: "AggregateSpec groupBy count exceeds max")
                }
                let gbCount = try r.validateCount(rawGb, minElemBytes: 4, estDecodedElemBytes: 16)
                var gb: [String] = []
                gb.reserveCapacity(gbCount)
                for _ in 0..<gbCount {
                    gb.append(try r.readString())
                }
                let rawAgg = try r.readU32()
                guard rawAgg >= 1 && Int(rawAgg) <= WireConstants.maxAggExpressions else {
                    throw ZdbError(code: .invalidArgument, message: "AggregateSpec agg_count out of bounds: \(rawAgg)")
                }
                let aggCount = try r.validateCount(rawAgg, minElemBytes: 6, estDecodedElemBytes: 24)
                var aggs: [AggExpr] = []
                aggs.reserveCapacity(aggCount)
                for _ in 0..<aggCount {
                    let alias = try r.readString()
                    let rawOp = try r.readU8()
                    guard let op = AggOp(rawValue: rawOp) else {
                        throw ZdbError(code: .invalidArgument, message: "Invalid AggOp: \(rawOp)")
                    }
                    let hasField = (try r.readU8()) != 0
                    let field = hasField ? try r.readString() : nil
                    aggs.append(AggExpr(alias: alias, op: op, field: field))
                }
                let hasGl = (try r.readU8()) != 0
                let groupLimit = hasGl ? try r.readU32() : nil
                let rawGob = try r.readU32()
                guard Int(rawGob) <= WireConstants.maxQueryOrderBy else {
                    throw ZdbError(code: .invalidArgument, message: "AggregateSpec groupOrderBy count exceeds max")
                }
                let gobCount = try r.validateCount(rawGob, minElemBytes: 5, estDecodedElemBytes: 24)
                var gob: [QueryOrderBy] = []
                gob.reserveCapacity(gobCount)
                for _ in 0..<gobCount {
                    let fname = try r.readString()
                    let rawDir = try r.readU8()
                    guard let dir = SortDirection(rawValue: rawDir) else {
                        throw ZdbError(code: .invalidArgument, message: "Invalid SortDirection: \(rawDir)")
                    }
                    gob.append(QueryOrderBy(field: fname, direction: dir))
                }
                let spec = AggregateSpec(groupBy: gb, aggs: aggs, groupLimit: groupLimit, groupOrderBy: gob)
                try spec.validate()
                aggregate = spec
            }
            if (extFlags & 0x08) != 0 {
                let gfield = try r.readString()
                let rawKind = try r.readU8()
                guard let gkind = GeoQueryKind(rawValue: rawKind) else {
                    throw ZdbError(code: .invalidArgument, message: "Invalid GeoQueryKind: \(rawKind)")
                }
                let gq: GeoQuery
                switch gkind {
                case .near:
                    let lat = try r.readF64()
                    let lng = try r.readF64()
                    let rad = try r.readF64()
                    gq = GeoQuery.near(field: gfield, lat: lat, lng: lng, radiusMeters: rad)
                case .withinBox:
                    let minLat = try r.readF64()
                    let minLng = try r.readF64()
                    let maxLat = try r.readF64()
                    let maxLng = try r.readF64()
                    gq = GeoQuery.withinBox(
                        field: gfield,
                        minLat: minLat,
                        minLng: minLng,
                        maxLat: maxLat,
                        maxLng: maxLng
                    )
                }
                try gq.validate()
                geo = gq
            }
            if (extFlags & 0x10) != 0 {
                let cid = try r.readString()
                let hasScope = (try r.readU8()) != 0
                let scopePrefix = hasScope ? try r.readString() : nil
                let hasDepth = (try r.readU8()) != 0
                var minDepth: UInt16? = nil
                var maxDepth: UInt16? = nil
                if hasDepth {
                    let rawMin = try r.readU16()
                    let rawMax = try r.readU16()
                    if rawMin > 0 { minDepth = rawMin }
                    if rawMax > 0 { maxDepth = rawMax }
                }
                let spec = CollectionGroupSpec(
                    collectionId: cid,
                    scopePrefix: scopePrefix,
                    minDepth: minDepth,
                    maxDepth: maxDepth
                )
                try spec.validate()
                collectionGroup = spec
            }
        }
        return QueryRequest(
            path: path,
            shallow: shallow,
            depth: depth,
            filters: filters,
            orGroups: orGroups,
            fulltext: fulltext,
            vector: vector,
            hybrid: hybrid,
            aggregate: aggregate,
            geo: geo,
            collectionGroup: collectionGroup,
            orderBy: orderBy,
            limit: limit,
            pageCursor: pageCursor,
            projection: projection,
            countOnly: countOnly,
            includeRefs: includeRefs,
            exactGet: exactGet
        )
    }

    public static func decodeAdminIndexReq(_ payload: Data) throws -> (action: UInt8, def: IndexDef) {
        var r = try ByteReader(payload)
        let action = try r.readU8()
        let id = try r.readU32()
        let name = try r.readString()
        let collectionPattern = try r.readString()
        let rawKind = try r.readU8()
        guard let kind = IndexKind(rawValue: rawKind) else {
            throw ZdbError(code: .invalidArgument, message: "Invalid IndexKind: \(rawKind)")
        }
        let rawState = try r.readU8()
        guard let state = IndexState(rawValue: rawState) else {
            throw ZdbError(code: .invalidArgument, message: "Invalid IndexState: \(rawState)")
        }
        let maxArr = try r.readU32()
        let fcount = try r.validateCount(try r.readU32(), minElemBytes: 5, estDecodedElemBytes: 24)
        var fields: [IndexFieldDef] = []
        fields.reserveCapacity(fcount)
        for _ in 0..<fcount {
            let fname = try r.readString()
            let rawDir = try r.readU8()
            guard let dir = SortDirection(rawValue: rawDir) else {
                throw ZdbError(code: .invalidArgument, message: "Invalid SortDirection: \(rawDir)")
            }
            fields.append(IndexFieldDef(name: fname, direction: dir))
        }
        var vectorDimensions: UInt32 = 0
        var vectorMetric: VectorMetric = .cosine
        var vectorM: UInt16 = WireConstants.defaultVectorM
        var vectorEfConstruction: UInt16 = WireConstants.defaultVectorEfConstruction
        var geoCurve: UInt8 = 0
        var geoMinLevel: UInt8 = WireConstants.defaultGeoMinLevel
        var geoMaxLevel: UInt8 = WireConstants.defaultGeoMaxLevel
        var collectionGroup = false

        if kind == .vector && r.remaining > 0 {
            vectorDimensions = try r.readU32()
            let rawMetric = try r.readU8()
            guard let vm = VectorMetric(rawValue: rawMetric) else {
                throw ZdbError(code: .invalidArgument, message: "Invalid VectorMetric: \(rawMetric)")
            }
            vectorMetric = vm
            if r.remaining >= 4 {
                vectorM = try r.readU16()
                vectorEfConstruction = try r.readU16()
            }
        }
        if r.remaining >= 1 {
            let v3Flags = try r.readU8()
            collectionGroup = (v3Flags & 0x04) != 0
            if (v3Flags & 0x02) != 0 {
                geoCurve = try r.readU8()
                geoMinLevel = try r.readU8()
                geoMaxLevel = try r.readU8()
            }
        }
        return (
            action,
            IndexDef(
                id: id,
                name: name,
                collectionPattern: collectionPattern,
                kind: kind,
                state: state,
                maxArrayIndexElements: maxArr,
                fields: fields,
                vectorDimensions: vectorDimensions,
                vectorMetric: vectorMetric,
                vectorM: vectorM,
                vectorEfConstruction: vectorEfConstruction,
                geoCurve: geoCurve,
                geoMinLevel: geoMinLevel,
                geoMaxLevel: geoMaxLevel,
                collectionGroup: collectionGroup
            )
        )
    }
}
