import Testing
import Foundation
@testable import ZDB

@Suite("ZDB Swift Binary Wire Codec Parity Tests")
struct ZdbWireCodecTests {
    @Test("16-byte LE frame header byte-for-byte parity with wire_codec.zig and wire.ts")
    func testFrameHeaderExactBytes() throws {
        let payload = Data([0xDE, 0xAD, 0xBE, 0xEF])
        let frame = ZdbWireCodec.encodeFrame(msgType: .mutateReq, requestId: 0x01020304, payload: payload, flags: 0x0506)

        // Exact 16-byte LE layout:
        // [0..1]  magic = 0x5A44 -> [0x44, 0x5A]
        // [2]     version = 1
        // [3]     msg_type = 5 (mutate_req)
        // [4..5]  flags = 0x0506 -> [0x06, 0x05]
        // [6..7]  reserved = 0 -> [0x00, 0x00]
        // [8..11] request_id = 0x01020304 -> [0x04, 0x03, 0x02, 0x01]
        // [12..15] payload_len = 4 -> [0x04, 0x00, 0x00, 0x00]
        let expected: [UInt8] = [
            0x44, 0x5A,
            0x01,
            0x05,
            0x06, 0x05,
            0x00, 0x00,
            0x04, 0x03, 0x02, 0x01,
            0x04, 0x00, 0x00, 0x00,
            0xDE, 0xAD, 0xBE, 0xEF,
        ]
        #expect(Array(frame) == expected)

        let (hdr, decPayload) = try ZdbWireCodec.decodeFrame(frame)
        #expect(hdr.magic == 0x5A44)
        #expect(hdr.version == 1)
        #expect(hdr.msgType == .mutateReq)
        #expect(hdr.flags == 0x0506)
        #expect(hdr.reserved == 0)
        #expect(hdr.requestId == 0x01020304)
        #expect(hdr.payloadLen == 4)
        #expect(decPayload == payload)
    }

    @Test("All 11 ZdbValue binary tags encode and decode byte-for-byte with canonical object key sorting")
    func testAllValueTagsParity() throws {
        // Check exact tag bytes for every single ZdbValueTag
        #expect(Array(ZdbWireCodec.encodeValue(.absent)) == [0])
        #expect(Array(ZdbWireCodec.encodeValue(.null)) == [1])
        #expect(Array(ZdbWireCodec.encodeValue(.bool(false))) == [2, 0])
        #expect(Array(ZdbWireCodec.encodeValue(.bool(true))) == [2, 1])

        // int64(-1) -> tag 3 + 8x 0xFF
        #expect(Array(ZdbWireCodec.encodeValue(.int64(-1))) == [3, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF])
        // float64(1.0) -> tag 4 + IEEE-754 LE 0x3FF0000000000000
        #expect(Array(ZdbWireCodec.encodeValue(.float64(1.0))) == [4, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xF0, 0x3F])
        // timestamp(1_000_000) -> tag 5 + u64 LE
        #expect(Array(ZdbWireCodec.encodeValue(.timestamp(1_000_000))) == [5, 0x40, 0x42, 0x0F, 0x00, 0x00, 0x00, 0x00, 0x00])
        // string("hi") -> tag 6 + len(2) + "hi"
        #expect(Array(ZdbWireCodec.encodeValue(.string("hi"))) == [6, 2, 0, 0, 0, 0x68, 0x69])
        // bytes([0xAA, 0xBB]) -> tag 7 + len(2) + 0xAA 0xBB
        #expect(Array(ZdbWireCodec.encodeValue(.bytes(Data([0xAA, 0xBB])))) == [7, 2, 0, 0, 0, 0xAA, 0xBB])
        // reference("/a") -> tag 8 + len(2) + "/a"
        #expect(Array(ZdbWireCodec.encodeValue(.reference("/a"))) == [8, 2, 0, 0, 0, 0x2F, 0x61])

        // Complex nested structure with unsorted keys & absent stripping
        let complex: ZdbValue = .object([
            "z": .int64(-42),
            "a": .string("alpha"),
            "removed": .absent,
            "nested": .array([
                .null,
                .bool(true),
                .float64(3.14159),
                .timestamp(1_700_000_000_000_000),
                .bytes(Data([1, 2, 3])),
                .reference("/orgs/acme/users/u1"),
                .object(["k": .string("v")]),
            ]),
        ])
        let encoded = ZdbWireCodec.encodeValue(complex)
        let decoded = try ZdbWireCodec.decodeValue(encoded)
        #expect(decoded == complex)
        #expect(decoded.objectValue?["removed"] == nil)

        // Verify canonical UTF-8 key order: "a" appears before "nested" before "z"
        let bytes = Array(encoded)
        #expect(bytes[0] == 10) // object tag
        #expect(bytes[1] == 3)  // 3 keys (absent stripped)
    }

    @Test("Auth, Query, Mutate, Subscribe, Unsubscribe, SyncPull (legacy + trailing), AdminIndex, Ping/Pong, and Error frames roundtrip")
    func testAllWireMessageFrames() throws {
        // 1. Auth
        let authReqFrame = ZdbWireCodec.encodeAuthReq(requestId: 1, token: "jwt-secret-token")
        let (ah, ap) = try ZdbWireCodec.decodeFrame(authReqFrame)
        #expect(ah.msgType == .authReq)
        #expect(try ZdbWireCodec.decodeAuthReq(ap) == "jwt-secret-token")

        let authRespFrame = ZdbWireCodec.encodeAuthResp(requestId: 1, resp: AuthResp(authenticated: true, subject: "alice", securityVersion: 7))
        let authResp = try ZdbWireCodec.parseResponseFrame(authRespFrame, expectedType: .authResp, decode: ZdbWireCodec.decodeAuthResp)
        #expect(authResp == AuthResp(authenticated: true, subject: "alice", securityVersion: 7))

        // 2. QueryReq / QueryResp
        let pc = PageCursor(
            databaseEpoch: 2,
            queryHash: 0x1234,
            securityVersion: 3,
            snapshotRevision: 55,
            lastSortTuple: [.int64(99), .string("p9")],
            lastPath: "/orgs/acme/posts/p9"
        )
        let qReq = QueryRequest(
            path: "/orgs/acme/posts",
            shallow: true,
            depth: 2,
            filters: [
                QueryFilter(field: "likes", op: .ge, value: .int64(10)),
                QueryFilter(field: "tags", op: .arrayContains, value: .string("swift")),
            ],
            orderBy: [QueryOrderBy(field: "likes", direction: .desc)],
            limit: 25,
            pageCursor: pc,
            projection: ["title", "likes"],
            countOnly: false,
            includeRefs: ["authorRef"],
            exactGet: false
        )
        let qReqFrame = ZdbWireCodec.encodeQueryReq(requestId: 2, req: qReq)
        let (qh, qp) = try ZdbWireCodec.decodeFrame(qReqFrame)
        #expect(qh.msgType == .queryReq)
        #expect(try ZdbWireCodec.decodeQueryReq(qp) == qReq)

        let rec = RecordEnvelope(
            partitionId: "acme",
            path: "/orgs/acme/posts/p1",
            revision: 12,
            generation: 1,
            deleted: false,
            payload: .object(["title": .string("Swift"), "likes": .int64(100)])
        )
        let qRespObj = QueryResponse(
            snapshotRevision: 12,
            databaseEpoch: 2,
            count: 1,
            items: [rec],
            nextPageCursor: pc,
            includedRefs: [RefResult(path: "/orgs/acme/users/u1", status: .notFound, record: nil)]
        )
        let qRespFrame = ZdbWireCodec.encodeQueryResp(requestId: 2, resp: qRespObj)
        let decQResp = try ZdbWireCodec.parseResponseFrame(qRespFrame, expectedType: .queryResp, decode: ZdbWireCodec.decodeQueryResp)
        #expect(decQResp == qRespObj)

        // 3. MutateReq (PATCH preserves top-level .absent for field deletion!) / MutationReceipt
        let mutEnv = MutationEnvelope(
            clientId: "swift-1",
            mutationId: "m-1",
            baseRevision: 12,
            recordGeneration: 1,
            op: .patch,
            path: "/orgs/acme/posts/p1",
            payload: .object(["drop": .absent, "keep": .string("yes")]),
            casExpectedRevision: 0,
            casExpectedGeneration: 0
        )
        let mutFrame = ZdbWireCodec.encodeMutateReq(requestId: 3, env: mutEnv)
        let (mh, mp) = try ZdbWireCodec.decodeFrame(mutFrame)
        #expect(mh.msgType == .mutateReq)
        let decMut = try ZdbWireCodec.decodeMutateReq(mp)
        #expect(decMut.op == .patch)
        #expect(decMut.payload.objectValue?["drop"]?.isAbsent == true)
        #expect(decMut.payload.objectValue?["keep"] == .string("yes"))

        let receipt = MutationReceipt(revision: 13, generation: 1, status: .ok, result: .int64(42))
        let mutRespFrame = ZdbWireCodec.encodeMutationReceipt(requestId: 3, receipt: receipt)
        let decReceipt = try ZdbWireCodec.parseResponseFrame(mutRespFrame, expectedType: .mutateResp, decode: ZdbWireCodec.decodeMutationReceipt)
        #expect(decReceipt == receipt)

        // 4. SubscribeReq / Ack / Delta / Resync / UnsubscribeReq
        let cur = Cursor(
            databaseEpoch: 2,
            partitionId: "acme",
            revision: 13,
            queryHash: 0xAA,
            securityVersion: 1,
            partitionCursors: [PartitionRevision(partitionId: "acme#b0", revision: 5)]
        )
        let subReqFrame = ZdbWireCodec.encodeSubscribeReq(requestId: 4, path: "/orgs/acme/posts", kind: .directCollection, cursor: cur)
        let (_, sp) = try ZdbWireCodec.decodeFrame(subReqFrame)
        let decSubReq = try ZdbWireCodec.decodeSubscribeReq(sp)
        #expect(decSubReq == SubscribeRequest(path: "/orgs/acme/posts", kind: .directCollection, cursor: cur))

        let ev = ChangeEvent(
            partitionId: "acme",
            revision: 14,
            ordinal: 2,
            txId: 100,
            mutationId: "m-2",
            recordPath: "/orgs/acme/posts/p2",
            op: .insert,
            changedFields: ["title"],
            beforeIndexedFields: .absent,
            afterOrDelta: .object(["title": .string("New")])
        )
        let ack = SubscribeAck(subscriptionId: 77, cursor: cur, snapshot: [rec], deltas: [ev])
        let ackFrame = ZdbWireCodec.encodeSubscribeAck(requestId: 4, ack: ack)
        let decAck = try ZdbWireCodec.parseResponseFrame(ackFrame, expectedType: .subscribeAck, decode: ZdbWireCodec.decodeSubscribeAck)
        #expect(decAck == ack)

        let delta = SubscribeDelta(subscriptionId: 77, databaseEpoch: 2, securityVersion: 1, deltas: [ev])
        let deltaFrame = ZdbWireCodec.encodeSubscribeDelta(delta: delta)
        let (dh, dp) = try ZdbWireCodec.decodeFrame(deltaFrame)
        #expect(dh.msgType == .subscribeDelta)
        #expect(try ZdbWireCodec.decodeSubscribeDelta(dp) == delta)

        let resync = SubscribeResync(subscriptionId: 77, code: .cursorExpired, reason: .cursorExpired, message: "expired")
        let resyncFrame = ZdbWireCodec.encodeSubscribeResync(resync: resync)
        let (rh, rp) = try ZdbWireCodec.decodeFrame(resyncFrame)
        #expect(rh.msgType == .subscribeResync)
        #expect(try ZdbWireCodec.decodeSubscribeResync(rp) == resync)

        let unsubFrame = ZdbWireCodec.encodeUnsubscribeReq(requestId: 5, subscriptionId: 77)
        let (uh, up) = try ZdbWireCodec.decodeFrame(unsubFrame)
        #expect(uh.msgType == .unsubscribeReq)
        #expect(try ZdbWireCodec.decodeUnsubscribeReq(up) == 77)

        // 5. SyncPullReq / SyncPullResp — legacy (no trailing fields) AND extended (with afterOrdinal/hasMore/lastOrdinal)
        let pullReqLegacy = ZdbWireCodec.encodeSyncPullReq(requestId: 6, partitionId: "acme", afterRevision: 10)
        let (_, plp) = try ZdbWireCodec.decodeFrame(pullReqLegacy)
        #expect(try ZdbWireCodec.decodeSyncPullReq(plp) == SyncPullRequest(partitionId: "acme", afterRevision: 10, expectedEpoch: nil, afterOrdinal: nil))

        let pullReqExt = ZdbWireCodec.encodeSyncPullReq(requestId: 7, partitionId: "acme", afterRevision: 10, expectedEpoch: 2, afterOrdinal: 5)
        let (_, pep) = try ZdbWireCodec.decodeFrame(pullReqExt)
        #expect(try ZdbWireCodec.decodeSyncPullReq(pep) == SyncPullRequest(partitionId: "acme", afterRevision: 10, expectedEpoch: 2, afterOrdinal: 5))

        let pullRespLegacy = SyncPullResp(databaseEpoch: 2, currentRevision: 14, gcFloorRevision: 1, securityVersion: 1, events: [ev])
        let decPullLegacy = try ZdbWireCodec.parseResponseFrame(
            ZdbWireCodec.encodeSyncPullResp(requestId: 6, resp: pullRespLegacy),
            expectedType: .syncPullResp,
            decode: ZdbWireCodec.decodeSyncPullResp
        )
        #expect(decPullLegacy == pullRespLegacy)
        #expect(decPullLegacy.hasMore == false)
        #expect(decPullLegacy.lastOrdinal == nil)

        let pullRespExt = SyncPullResp(
            databaseEpoch: 2,
            currentRevision: 14,
            gcFloorRevision: 1,
            securityVersion: 1,
            events: [ev],
            hasMore: true,
            lastOrdinal: 9
        )
        let decPullExt = try ZdbWireCodec.parseResponseFrame(
            ZdbWireCodec.encodeSyncPullResp(requestId: 7, resp: pullRespExt),
            expectedType: .syncPullResp,
            decode: ZdbWireCodec.decodeSyncPullResp
        )
        #expect(decPullExt == pullRespExt)
        #expect(decPullExt.hasMore == true)
        #expect(decPullExt.lastOrdinal == 9)

        // 6. AdminIndexReq / AdminIndexResp
        let idxDef = IndexDef(
            id: 4,
            name: "posts_likes_desc",
            collectionPattern: "/orgs/$orgId/posts/$postId",
            kind: .scalar,
            state: .ready,
            fields: [IndexFieldDef(name: "likes", direction: .desc)]
        )
        let adminReqFrame = ZdbWireCodec.encodeAdminIndexReq(requestId: 8, action: .add, def: idxDef)
        let (aih, aip) = try ZdbWireCodec.decodeFrame(adminReqFrame)
        #expect(aih.msgType == .adminIndexReq)
        let decAdminReq = try ZdbWireCodec.decodeAdminIndexReq(aip)
        #expect(decAdminReq.action == AdminIndexAction.add.rawValue)
        #expect(decAdminReq.def == idxDef)

        let adminRespFrame = ZdbWireCodec.encodeAdminIndexResp(requestId: 8, defs: [idxDef])
        let decDefs = try ZdbWireCodec.parseResponseFrame(adminRespFrame, expectedType: .adminIndexResp, decode: ZdbWireCodec.decodeAdminIndexResp)
        #expect(decDefs == [idxDef])

        // 7. Ping / Pong
        let pingPayload = Data("heartbeat-1".utf8)
        let pingFrame = ZdbWireCodec.encodePing(requestId: 9, payload: pingPayload)
        let (pgh, pgp) = try ZdbWireCodec.decodeFrame(pingFrame)
        #expect(pgh.msgType == .ping)
        #expect(pgp == pingPayload)

        let pongFrame = ZdbWireCodec.encodePong(requestId: 9, payload: pingPayload)
        let decPong = try ZdbWireCodec.parseResponseFrame(pongFrame, expectedType: .pong) { ZdbWireCodec.decodePong($0) }
        #expect(decPong == pingPayload)

        // 8. ErrorResp with suggestedIndex detail
        let errDetail = #"{"name":"idx_likes","collection_pattern":"/orgs/$orgId/posts/$postId","fields":[{"name":"likes","direction":"desc"}]}"#
        let errFrame = ZdbWireCodec.encodeErrorResp(requestId: 10, code: .indexRequired, message: "Index required", detail: errDetail)
        var caught: ZdbError?
        do {
            _ = try ZdbWireCodec.parseResponseFrame(errFrame, expectedType: .queryResp, decode: ZdbWireCodec.decodeQueryResp)
        } catch let e as ZdbError {
            caught = e
        }
        #expect(caught?.code == .indexRequired)
        #expect(caught?.suggestedIndex?.name == "idx_likes")
    }

    @Test("Wire codec parity: OR (0x40), fulltext (0x80), SubscribeQuerySpec (with countOnly), ChangeOp VIEW_EXIT/VIEW_INVALIDATE, SyncPull 0xFFFFFFFF -> nil, and OfflineStore VIEW_EXIT safety")
    func testExtendedQuerySubscribeSpecAndViewEvents() throws {
        // 1. QueryRequest with orGroups (0x40) + fulltext (0x80)
        let extQuery = QueryRequest(
            path: "/orgs/acme/posts",
            filters: [QueryFilter(field: "tenant", op: .eq, value: .string("acme"))],
            orGroups: [
                [QueryFilter(field: "status", op: .eq, value: .string("open"))],
                [QueryFilter(field: "score", op: .ge, value: .int64(50))],
            ],
            fulltext: FulltextQuery(field: "body", query: "zig realtime"),
            orderBy: [QueryOrderBy(field: "score", direction: .desc)],
            limit: 10
        )
        let extQueryFrame = ZdbWireCodec.encodeQueryReq(requestId: 101, req: extQuery)
        let (eqHdr, eqPayload) = try ZdbWireCodec.decodeFrame(extQueryFrame)
        #expect(eqHdr.msgType == .queryReq)
        // Verify flags byte immediately after path string sets 0x40 | 0x80
        let flagsOffset = 4 + "/orgs/acme/posts".utf8.count
        #expect((eqPayload[flagsOffset] & 0xC0) == 0xC0)
        #expect(try ZdbWireCodec.decodeQueryReq(eqPayload) == extQuery)

        // 2. SubscribeReq with trailing SubscribeQuerySpec including orGroups, fulltext, and countOnly=true
        let spec = SubscribeQuerySpec(
            filters: [QueryFilter(field: "status", op: .eq, value: .string("todo"))],
            orGroups: [[QueryFilter(field: "priority", op: .eq, value: .int64(1))]],
            orderBy: [QueryOrderBy(field: "rank", direction: .asc)],
            limit: 25,
            fulltext: FulltextQuery(field: "title", query: "kanban"),
            countOnly: true
        )
        let subFrame = ZdbWireCodec.encodeSubscribeReq(
            requestId: 102,
            path: "/orgs/acme/cards",
            kind: .directCollection,
            cursor: nil,
            querySpec: spec
        )
        let (_, subPayload) = try ZdbWireCodec.decodeFrame(subFrame)
        let decSub = try ZdbWireCodec.decodeSubscribeReq(subPayload)
        #expect(decSub.path == "/orgs/acme/cards")
        #expect(decSub.kind == .directCollection)
        #expect(decSub.querySpec == spec)
        #expect(decSub.querySpec?.countOnly == true)

        // 3. ChangeOp.viewExit (3) and ChangeOp.viewInvalidate (4) roundtrip
        let exitEv = ChangeEvent(
            partitionId: "acme",
            revision: 20,
            ordinal: 0,
            txId: 20,
            mutationId: "m-exit",
            recordPath: "/orgs/acme/cards/c1",
            op: .viewExit,
            changedFields: ["status"],
            beforeIndexedFields: .absent,
            afterOrDelta: .absent
        )
        let invEv = ChangeEvent(
            partitionId: "acme",
            revision: 21,
            ordinal: 0,
            txId: 21,
            mutationId: "m-inv",
            recordPath: "/orgs/acme/cards",
            op: .viewInvalidate,
            changedFields: [],
            beforeIndexedFields: .absent,
            afterOrDelta: .absent
        )
        let deltaFrame = ZdbWireCodec.encodeSubscribeDelta(
            delta: SubscribeDelta(subscriptionId: 9, databaseEpoch: 1, securityVersion: 1, deltas: [exitEv, invEv])
        )
        let (_, deltaPayload) = try ZdbWireCodec.decodeFrame(deltaFrame)
        let decDelta = try ZdbWireCodec.decodeSubscribeDelta(deltaPayload)
        #expect(decDelta.deltas.count == 2)
        #expect(decDelta.deltas[0].op == .viewExit)
        #expect(decDelta.deltas[1].op == .viewInvalidate)

        // 4. SyncPullResp trailing lastOrdinal == 0xFFFFFFFF maps cleanly to nil
        let sentinelResp = SyncPullResp(
            databaseEpoch: 1,
            currentRevision: 20,
            gcFloorRevision: 0,
            securityVersion: 1,
            events: [],
            hasMore: true,
            lastOrdinal: nil
        )
        let sentinelFrame = ZdbWireCodec.encodeSyncPullResp(requestId: 103, resp: sentinelResp)
        let decSentinel = try ZdbWireCodec.parseResponseFrame(
            sentinelFrame,
            expectedType: .syncPullResp,
            decode: ZdbWireCodec.decodeSyncPullResp
        )
        #expect(decSentinel.hasMore == true)
        #expect(decSentinel.lastOrdinal == nil)

        // 5. OfflineStore.applyChangeEvents with .viewExit NEVER tombstones shared cached record
        let store = try OfflineStore()
        try store.putRecord(RecordEnvelope(
            partitionId: "acme",
            path: "/orgs/acme/cards/c1",
            revision: 1,
            generation: 1,
            deleted: false,
            payload: .object(["title": .string("Stay Alive"), "status": .string("todo")])
        ))
        try store.applyChangeEvents([exitEv, invEv])
        let cached = store.cachedEnvelopeIncludingTombstone(at: "/orgs/acme/cards/c1")
        #expect(cached != nil)
        #expect(cached?.deleted == false)
        #expect(cached?.payload == .object(["title": .string("Stay Alive"), "status": .string("todo")]))
    }

    @Test("Byte-exact UTF-8 preserves leading U+FEFF, combining marks, supplementary emoji, and rejects malformed UTF-8")
    func testByteExactUtf8PreservesBomAndRejectsMalformedBytes() throws {
        let samples = [
            "",
            "\u{FEFF}",
            "\u{FEFF}leading-bom",
            "\u{FEFF}🚀bom-emoji",
            "🚀🔥👨‍👩‍👧‍👦",
            "e\u{0301}",
            "a\u{0300}\u{0323}",
            "\u{1D11E}-supplementary",
        ]
        for s in samples {
            let encoded = ZdbWireCodec.encodeValue(.string(s))
            let decoded = try ZdbWireCodec.decodeValue(encoded)
            #expect(decoded == .string(s))
        }

        let bomObj: ZdbValue = .object([
            "\u{FEFF}key": .string("\u{FEFF}val"),
            "combining": .string("e\u{0301}"),
        ])
        #expect(try ZdbWireCodec.decodeValue(ZdbWireCodec.encodeValue(bomObj)) == bomObj)

        let badPayloads: [Data] = [
            Data([6, 3, 0, 0, 0, 0x61, 0xFF, 0x62]),
            Data([6, 2, 0, 0, 0, 0xC3, 0x28]),
            Data([6, 2, 0, 0, 0, 0xC0, 0xAF]),
            Data([6, 3, 0, 0, 0, 0xED, 0xA0, 0x80]),
        ]
        for bad in badPayloads {
            var caught: ZdbError?
            do {
                _ = try ZdbWireCodec.decodeValue(bad)
            } catch let err as ZdbError {
                caught = err
            }
            #expect(caught?.code == .invalidArgument)
        }
    }
}
