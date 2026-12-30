import Testing
import Foundation
@testable import ZDB

@Suite("ZDB Swift 5 Query Modes Wire, Builder & OfflineStore Tests")
struct ZdbQueryModesTests {

    // MARK: - Mode 3: DX Filter Operators

    @Test("Mode 3 FilterOp codes, string aliases, and QueryReq wire round-trip")
    func testMode3FilterOpWireRoundTrip() throws {
        #expect(FilterOp.startsWith.rawValue == 8)
        #expect(FilterOp.arrayContainsAny.rawValue == 9)
        #expect(FilterOp.notIn.rawValue == 10)
        #expect(FilterOp.exists.rawValue == 11)

        #expect(try FilterOp.parse("startsWith") == .startsWith)
        #expect(try FilterOp.parse("starts_with") == .startsWith)
        #expect(try FilterOp.parse("array-contains-any") == .arrayContainsAny)
        #expect(try FilterOp.parse("array_contains_any") == .arrayContainsAny)
        #expect(try FilterOp.parse("not-in") == .notIn)
        #expect(try FilterOp.parse("not_in") == .notIn)
        #expect(try FilterOp.parse("exists") == .exists)

        let req = QueryRequest(
            path: "/orgs/acme/posts",
            filters: [
                QueryFilter(field: "title", op: .startsWith, value: .string("ZDB")),
                QueryFilter(field: "tags", op: .arrayContainsAny, value: .array([.string("swift"), .string("zig")])),
                QueryFilter(field: "status", op: .notIn, value: .array([.string("archived"), .string("deleted")])),
                QueryFilter(field: "deletedAt", op: .exists, value: .bool(false)),
            ]
        )
        let frame = try ZdbWireCodec.encodeQueryReq(requestId: 101, req: req)
        let (hdr, payload) = try ZdbWireCodec.decodeFrame(frame)
        #expect(hdr.msgType == .queryReq)
        let decoded = try ZdbWireCodec.decodeQueryReq(payload)
        #expect(decoded == req)
    }

    @Test("Mode 3 OfflineStore local evaluation matches Zig matchesAllFilters semantics")
    func testMode3OfflineStoreEvaluation() throws {
        let store = try OfflineStore()
        try store.putRecords([
            RecordEnvelope(
                partitionId: "acme",
                path: "/orgs/acme/items/i1",
                revision: 1,
                generation: 1,
                deleted: false,
                payload: .object([
                    "name": .string("alpha-one"),
                    "tags": .array([.string("swift"), .string("db")]),
                    "status": .string("active"),
                    "note": .null,
                ])
            ),
            RecordEnvelope(
                partitionId: "acme",
                path: "/orgs/acme/items/i2",
                revision: 2,
                generation: 1,
                deleted: false,
                payload: .object([
                    "name": .string("alpha-two"),
                    "tags": .array([.string("rust")]),
                    "status": .string("archived"),
                    // "note" intentionally absent
                ])
            ),
            RecordEnvelope(
                partitionId: "acme",
                path: "/orgs/acme/items/i3",
                revision: 3,
                generation: 1,
                deleted: false,
                payload: .object([
                    "name": .string("beta-one"),
                    "tags": .array([.string("zig"), .string("kotlin")]),
                    // "status" intentionally absent
                    "note": .string("hello"),
                ])
            ),
        ])

        // EXISTS must be checked BEFORE absent:
        // - note exists == true -> i1 (.null IS present!) and i3 (.string), NOT i2 (absent)
        let existsTrue = try store.queryWithOverlay(QueryRequest(
            path: "/orgs/acme/items",
            filters: [QueryFilter(field: "note", op: .exists, value: .bool(true))]
        ))
        #expect(existsTrue.data.map { $0.path } == ["/orgs/acme/items/i1", "/orgs/acme/items/i3"])

        // - note exists == false -> ONLY i2 (absent), NOT i1 (.null)!
        let existsFalse = try store.queryWithOverlay(QueryRequest(
            path: "/orgs/acme/items",
            filters: [QueryFilter(field: "note", op: .exists, value: .bool(false))]
        ))
        #expect(existsFalse.data.map { $0.path } == ["/orgs/acme/items/i2"])

        // NOT_IN on absent field MUST evaluate to false (matching Zig executor.zig:109)
        let notIn = try store.queryWithOverlay(QueryRequest(
            path: "/orgs/acme/items",
            filters: [QueryFilter(field: "status", op: .notIn, value: .array([.string("archived")]))]
        ))
        #expect(notIn.data.map { $0.path } == ["/orgs/acme/items/i1"])

        // NOT_IN with empty list matches present fields only (i1, i2), NOT absent (i3)
        let notInEmpty = try store.queryWithOverlay(QueryRequest(
            path: "/orgs/acme/items",
            filters: [QueryFilter(field: "status", op: .notIn, value: .array([]))]
        ))
        #expect(notInEmpty.data.map { $0.path } == ["/orgs/acme/items/i1", "/orgs/acme/items/i2"])

        // STARTS_WITH
        let starts = try store.queryWithOverlay(QueryRequest(
            path: "/orgs/acme/items",
            filters: [QueryFilter(field: "name", op: .startsWith, value: .string("alpha-"))]
        ))
        #expect(starts.data.map { $0.path } == ["/orgs/acme/items/i1", "/orgs/acme/items/i2"])

        // ARRAY_CONTAINS_ANY
        let anyTag = try store.queryWithOverlay(QueryRequest(
            path: "/orgs/acme/items",
            filters: [QueryFilter(field: "tags", op: .arrayContainsAny, value: .array([.string("swift"), .string("kotlin")]))]
        ))
        #expect(anyTag.data.map { $0.path } == ["/orgs/acme/items/i1", "/orgs/acme/items/i3"])

        // ARRAY_CONTAINS_ANY with empty candidate list -> false
        let anyEmpty = try store.queryWithOverlay(QueryRequest(
            path: "/orgs/acme/items",
            filters: [QueryFilter(field: "tags", op: .arrayContainsAny, value: .array([]))]
        ))
        #expect(anyEmpty.data.isEmpty)
    }

    // MARK: - Mode 1: Hybrid RRF & BM25-only

    @Test("Mode 1 HybridRrfSpec (0x02) & QueryResp scores/bm25Scores (0x02) wire parity")
    func testMode1HybridRrfWireRoundTrip() throws {
        let vec = VectorQuery(field: "embedding", values: [1.0, 0.0, -0.5], metric: .cosine, efSearch: 64)
        let hyb = HybridRrfSpec(
            bm25Only: false,
            rrfK: 60,
            bm25Weight: 1.5,
            vectorWeight: 0.75,
            bm25K1: 1.4,
            bm25B: 0.65,
            bm25K: 100,
            vectorK: 120,
            candidateMultiplier: 6,
            ftMatchMode: .anyTerm
        )
        let req = QueryRequest(
            path: "/orgs/acme/docs",
            fulltext: FulltextQuery(field: "body", query: "distributed consensus"),
            vector: vec,
            hybrid: hyb,
            limit: 10
        )
        let frame = try ZdbWireCodec.encodeQueryReq(requestId: 102, req: req)
        let (_, payload) = try ZdbWireCodec.decodeFrame(frame)
        let decoded = try ZdbWireCodec.decodeQueryReq(payload)
        #expect(decoded == req)

        // BM25-only mode: vectorWeight defaults to 0.0 when bm25Only == true
        let bm25Spec = HybridRrfSpec(bm25Only: true, ftMatchMode: .allTerms)
        #expect(bm25Spec.vectorWeight == 0.0)
        let bm25Req = QueryRequest(
            path: "/orgs/acme/docs",
            fulltext: FulltextQuery(field: "body", query: "raft"),
            hybrid: bm25Spec,
            limit: 5
        )
        let bm25Frame = try ZdbWireCodec.encodeQueryReq(requestId: 103, req: bm25Req)
        let (_, bm25Payload) = try ZdbWireCodec.decodeFrame(bm25Frame)
        let decBm25 = try ZdbWireCodec.decodeQueryReq(bm25Payload)
        #expect(decBm25 == bm25Req)

        // Reserved config_flags bits (0xFC) must be rejected on decode
        var corrupted = bm25Payload
        let cfgOffset = corrupted.count - 32
        corrupted[cfgOffset] |= 0x04
        #expect(throws: ZdbError.self) {
            _ = try ZdbWireCodec.decodeQueryReq(corrupted)
        }

        // QueryResp with distances (0x01) + scores & bm25Scores (0x02)
        let respWithBm25 = QueryResponse(
            snapshotRevision: 50,
            databaseEpoch: 3,
            count: 2,
            items: [],
            distances: [0.12, 0.34],
            scores: [0.032, 0.021],
            bm25Scores: [4.25, 2.75]
        )
        let respFrame = ZdbWireCodec.encodeQueryResp(requestId: 102, resp: respWithBm25)
        let decResp = try ZdbWireCodec.parseResponseFrame(respFrame, expectedType: .queryResp, decode: ZdbWireCodec.decodeQueryResp)
        #expect(decResp == respWithBm25)

        // QueryResp with scores only (score_flags = 0x00)
        let respScoresOnly = QueryResponse(
            snapshotRevision: 51,
            databaseEpoch: 3,
            count: 1,
            items: [],
            scores: [0.045]
        )
        let respFrame2 = ZdbWireCodec.encodeQueryResp(requestId: 103, resp: respScoresOnly)
        let decResp2 = try ZdbWireCodec.parseResponseFrame(respFrame2, expectedType: .queryResp, decode: ZdbWireCodec.decodeQueryResp)
        #expect(decResp2 == respScoresOnly)
        #expect(decResp2.bm25Scores.isEmpty)
    }

    // MARK: - Mode 2: Server-Side Aggregations

    @Test("Mode 2 AggregateSpec (0x04) & AggregateResult (0x04) wire parity including absent vs null keys")
    func testMode2AggregateWireRoundTrip() throws {
        let aggSpec = AggregateSpec(
            groupBy: ["region", "tier"],
            aggs: [
                .count("total"),
                .count("with_email", field: "email"),
                .sum("revenue", field: "amount"),
                .avg("avg_amount", field: "amount"),
                .min("min_amount", field: "amount"),
                .max("max_amount", field: "amount"),
            ],
            groupLimit: 25,
            groupOrderBy: [QueryOrderBy(field: "revenue", direction: .desc)]
        )
        let req = QueryRequest(
            path: "/orgs/acme/orders",
            aggregate: aggSpec
        )
        let frame = try ZdbWireCodec.encodeQueryReq(requestId: 104, req: req)
        let (_, payload) = try ZdbWireCodec.decodeFrame(frame)
        let decoded = try ZdbWireCodec.decodeQueryReq(payload)
        #expect(decoded == req)

        // AggregateResult: group 1 has absent "tier" (omitted from key map), group 2 has .null "tier" (preserved!)
        let ar = AggregateResult(
            aliases: ["total", "revenue"],
            groupBy: ["region", "tier"],
            groups: [
                AggregateGroup(
                    key: ["region": .string("eu")], // "tier" absent -> omitted!
                    values: ["total": .int64(3), "revenue": .float64(150.5)]
                ),
                AggregateGroup(
                    key: ["region": .string("us"), "tier": .null], // "tier" null -> preserved!
                    values: ["total": .int64(2), "revenue": .int64(90)]
                ),
            ]
        )
        let resp = QueryResponse(
            snapshotRevision: 77,
            databaseEpoch: 4,
            count: 2,
            items: [],
            aggregateResult: ar
        )
        let respFrame = ZdbWireCodec.encodeQueryResp(requestId: 104, resp: resp)
        let decResp = try ZdbWireCodec.parseResponseFrame(respFrame, expectedType: .queryResp, decode: ZdbWireCodec.decodeQueryResp)
        #expect(decResp.aggregateResult == ar)
        #expect(decResp.aggregateResult?.groups[0].key["tier"] == nil)
        #expect(decResp.aggregateResult?.groups[1].key["tier"] == .null)

        // Empty groups (group_count == 0) still round-trips non-nil AggregateResult
        let emptyAr = AggregateResult(aliases: ["total"], groupBy: ["region"], groups: [])
        let emptyResp = QueryResponse(snapshotRevision: 0, databaseEpoch: 4, count: 0, items: [], aggregateResult: emptyAr)
        let emptyFrame = ZdbWireCodec.encodeQueryResp(requestId: 105, resp: emptyResp)
        let decEmpty = try ZdbWireCodec.parseResponseFrame(emptyFrame, expectedType: .queryResp, decode: ZdbWireCodec.decodeQueryResp)
        #expect(decEmpty.aggregateResult == emptyAr)
    }

    // MARK: - Mode 4: Geo / Spatial

    @Test("Mode 4 GeoQuery (0x08), geoDistances (0x08), and OfflineStore Haversine/Box evaluation")
    func testMode4GeoWireAndOfflineStore() throws {
        // 1. Wire round-trip for nearGeo & withinBox (anti-meridian wrap)
        let nearReq = try QueryRequest(path: "/orgs/acme/places")
            .nearGeo("loc", lat: 48.8566, lng: 2.3522, radiusMeters: 5_000.0)
        let nearFrame = try ZdbWireCodec.encodeQueryReq(requestId: 106, req: nearReq)
        let (_, nearPayload) = try ZdbWireCodec.decodeFrame(nearFrame)
        #expect(try ZdbWireCodec.decodeQueryReq(nearPayload) == nearReq)

        let boxReq = try QueryRequest(path: "/orgs/acme/places")
            .withinBox("loc", minLat: -20.0, minLng: 170.0, maxLat: 20.0, maxLng: -170.0)
        let boxFrame = try ZdbWireCodec.encodeQueryReq(requestId: 107, req: boxReq)
        let (_, boxPayload) = try ZdbWireCodec.decodeFrame(boxFrame)
        #expect(try ZdbWireCodec.decodeQueryReq(boxPayload) == boxReq)

        // QueryResp with geoDistances (0x08)
        let geoResp = QueryResponse(
            snapshotRevision: 10,
            databaseEpoch: 1,
            count: 2,
            items: [],
            geoDistances: [120.5, 840.25]
        )
        let geoRespFrame = ZdbWireCodec.encodeQueryResp(requestId: 106, resp: geoResp)
        let decGeoResp = try ZdbWireCodec.parseResponseFrame(geoRespFrame, expectedType: .queryResp, decode: ZdbWireCodec.decodeQueryResp)
        #expect(decGeoResp == geoResp)

        // 2. Haversine accuracy (matching core/partition/geo.zig)
        let parisLondon = OfflineStore.haversineMeters(lat1: 48.8566, lng1: 2.3522, lat2: 51.5074, lng2: -0.1278)
        #expect(abs(parisLondon - 343_556.0) < 1_000.0)
        #expect(OfflineStore.haversineMeters(lat1: 10.0, lng1: 180.0, lat2: 10.0, lng2: -180.0) < 1e-6)

        // 3. OfflineStore nearGeo & withinBox local evaluation
        let store = try OfflineStore()
        try store.putRecords([
            RecordEnvelope(
                partitionId: "acme",
                path: "/orgs/acme/places/louvre",
                revision: 1,
                generation: 1,
                deleted: false,
                payload: .object([
                    "name": .string("Louvre"),
                    "loc": .object(["lat": .float64(48.8606), "lng": .float64(2.3376)]),
                ])
            ),
            RecordEnvelope(
                partitionId: "acme",
                path: "/orgs/acme/places/eiffel",
                revision: 2,
                generation: 1,
                deleted: false,
                payload: .object([
                    "name": .string("Eiffel"),
                    // GeoJSON Point [lng, lat]
                    "loc": .object([
                        "type": .string("Point"),
                        "coordinates": .array([.float64(2.2945), .float64(48.8584)]),
                    ]),
                ])
            ),
            RecordEnvelope(
                partitionId: "acme",
                path: "/orgs/acme/places/london",
                revision: 3,
                generation: 1,
                deleted: false,
                payload: .object([
                    "name": .string("London"),
                    "loc": .object(["lat": .float64(51.5074), "lon": .float64(-0.1278)]),
                ])
            ),
            RecordEnvelope(
                partitionId: "acme",
                path: "/orgs/acme/places/fiji",
                revision: 4,
                generation: 1,
                deleted: false,
                payload: .object([
                    "name": .string("Fiji"),
                    "loc": .object(["lat": .float64(-17.7134), "lng": .float64(178.0650)]),
                ])
            ),
            RecordEnvelope(
                partitionId: "acme",
                path: "/orgs/acme/places/samoa",
                revision: 5,
                generation: 1,
                deleted: false,
                payload: .object([
                    "name": .string("Samoa"),
                    "loc": .object(["lat": .float64(-13.7590), "lng": .float64(-172.1046)]),
                ])
            ),
        ])

        // nearGeo from Notre-Dame (48.8530, 2.3499) radius 5km -> Louvre (~1.2km) before Eiffel (~4.1km), excludes London
        let nearOut = try store.queryWithOverlay(try QueryRequest(path: "/orgs/acme/places")
            .nearGeo("loc", lat: 48.8530, lng: 2.3499, radiusMeters: 5_000.0))
        #expect(nearOut.data.map { $0.path } == ["/orgs/acme/places/louvre", "/orgs/acme/places/eiffel"])
        #expect(nearOut.geoDistances.count == 2)
        #expect(nearOut.geoDistances[0] < nearOut.geoDistances[1])

        // Anti-meridian withinBox [minLng=170, maxLng=-170] matches Fiji & Samoa
        let wrapOut = try store.queryWithOverlay(boxReq)
        #expect(wrapOut.data.map { $0.path } == ["/orgs/acme/places/fiji", "/orgs/acme/places/samoa"])
    }

    // MARK: - Mode 5: Collection Group

    @Test("Mode 5 CollectionGroupSpec (0x10) wire round-trip and OfflineStore matching")
    func testMode5CollectionGroupWireAndOfflineStore() throws {
        // Default scope -> path == "/"
        let cgReq = try QueryRequest.collectionGroup("comments", minDepth: 4, maxDepth: 6)
        #expect(cgReq.path == "/")
        let frame = try ZdbWireCodec.encodeQueryReq(requestId: 108, req: cgReq)
        let (_, payload) = try ZdbWireCodec.decodeFrame(frame)
        let dec = try ZdbWireCodec.decodeQueryReq(payload)
        #expect(dec == cgReq)

        // With scopePrefix -> path == scopePrefix
        let scopedReq = try QueryRequest.collectionGroup("comments", scopePrefix: "/orgs/acme")
        #expect(scopedReq.path == "/orgs/acme")
        let sFrame = try ZdbWireCodec.encodeQueryReq(requestId: 109, req: scopedReq)
        let (_, sPayload) = try ZdbWireCodec.decodeFrame(sFrame)
        let sDec = try ZdbWireCodec.decodeQueryReq(sPayload)
        #expect(sDec == scopedReq)

        // OfflineStore cross-parent collectionGroup matching
        let store = try OfflineStore()
        try store.putRecords([
            RecordEnvelope(
                partitionId: "acme",
                path: "/orgs/acme/posts/p1/comments/c1",
                revision: 1,
                generation: 1,
                deleted: false,
                payload: .object(["author": .string("alice"), "likes": .int64(10)])
            ),
            RecordEnvelope(
                partitionId: "beta",
                path: "/orgs/beta/posts/p2/comments/c2",
                revision: 2,
                generation: 1,
                deleted: false,
                payload: .object(["author": .string("bob"), "likes": .int64(25)])
            ),
            RecordEnvelope(
                partitionId: "acme",
                path: "/orgs/acme/posts/p1",
                revision: 3,
                generation: 1,
                deleted: false,
                payload: .object(["title": .string("Not a comment")])
            ),
            RecordEnvelope(
                partitionId: "acme",
                path: "/comments/root_c1",
                revision: 4,
                generation: 1,
                deleted: false,
                payload: .object(["author": .string("carol"), "likes": .int64(5)])
            ),
        ])

        // All comments (depth 2..6)
        let allComments = try store.queryWithOverlay(try QueryRequest.collectionGroup("comments"))
        #expect(allComments.data.map { $0.path } == [
            "/comments/root_c1",
            "/orgs/acme/posts/p1/comments/c1",
            "/orgs/beta/posts/p2/comments/c2",
        ])

        // Scoped to /orgs/acme
        let acmeComments = try store.queryWithOverlay(scopedReq)
        #expect(acmeComments.data.map { $0.path } == ["/orgs/acme/posts/p1/comments/c1"])

        // Depth range 6..6 with Mode 3 filter
        let deepFiltered = try store.queryWithOverlay(QueryRequest(
            path: "/",
            filters: [QueryFilter(field: "author", op: .startsWith, value: .string("b"))],
            collectionGroup: CollectionGroupSpec(collectionId: "comments", minDepth: 6, maxDepth: 6)
        ))
        #expect(deepFiltered.data.map { $0.path } == ["/orgs/beta/posts/p2/comments/c2"])
    }

    // MARK: - Combined ext_flags & AdminIndexReq v3

    @Test("All ext_flags (0x1F) & resp_ext_flags (0x0F) round-trip in strict ascending bit order")
    func testCombinedExtFlagsAscendingOrder() throws {
        let req = QueryRequest(
            path: "/orgs/acme",
            fulltext: FulltextQuery(field: "body", query: "hello"),
            vector: VectorQuery(field: "emb", values: [0.5, 0.5], metric: .l2, efSearch: 32, maxDistance: 1.5),
            hybrid: HybridRrfSpec(rrfK: 40, bm25Weight: 1.0, vectorWeight: 2.0, ftMatchMode: .anyTerm),
            aggregate: AggregateSpec(groupBy: ["cat"], aggs: [.count("n")]),
            geo: GeoQuery.near(field: "loc", lat: 37.7749, lng: -122.4194, radiusMeters: 1000.0),
            collectionGroup: CollectionGroupSpec(collectionId: "events", scopePrefix: "/orgs/acme", minDepth: 4, maxDepth: 8)
        )
        let frame = try ZdbWireCodec.encodeQueryReq(requestId: 200, req: req)
        let (_, payload) = try ZdbWireCodec.decodeFrame(frame)
        let dec = try ZdbWireCodec.decodeQueryReq(payload)
        #expect(dec == req)

        let resp = QueryResponse(
            snapshotRevision: 99,
            databaseEpoch: 5,
            count: 1,
            items: [],
            distances: [0.1],
            scores: [0.9],
            bm25Scores: [3.2],
            aggregateResult: AggregateResult(
                aliases: ["n"],
                groupBy: ["cat"],
                groups: [AggregateGroup(key: ["cat": .string("tech")], values: ["n": .int64(4)])]
            ),
            geoDistances: [250.0]
        )
        let respFrame = ZdbWireCodec.encodeQueryResp(requestId: 200, resp: resp)
        let decResp = try ZdbWireCodec.parseResponseFrame(respFrame, expectedType: .queryResp, decode: ZdbWireCodec.decodeQueryResp)
        #expect(decResp == resp)
    }

    @Test("AdminIndexReq v3 trailer encodes/decodes GEO (0x02), collectionGroup (0x04), and Vector + v3")
    func testAdminIndexReqV3Trailer() throws {
        // 1. Geo + collectionGroup (v3_flags = 0x06)
        let geoCgDef = IndexDef(
            id: 42,
            name: "idx_places_geo_cg",
            collectionPattern: "**/places/$id",
            kind: .geo,
            state: .ready,
            fields: [IndexFieldDef(name: "loc", direction: .asc)],
            geoCurve: 0,
            geoMinLevel: 4,
            geoMaxLevel: 20,
            collectionGroup: true
        )
        let frame = try ZdbWireCodec.encodeAdminIndexReq(requestId: 300, action: .add, def: geoCgDef)
        let (hdr, payload) = try ZdbWireCodec.decodeFrame(frame)
        #expect(hdr.msgType == .adminIndexReq)
        // Last 4 bytes must be [v3_flags=0x06, curve=0, min=4, max=20]
        let tail = Array(payload.suffix(4))
        #expect(tail == [0x06, 0x00, 0x04, 0x14])
        let (action, decDef) = try ZdbWireCodec.decodeAdminIndexReq(payload)
        #expect(action == AdminIndexAction.add.rawValue)
        #expect(decDef == geoCgDef)

        // 2. Scalar + collectionGroup (v3_flags = 0x04, no geo bytes)
        let scalarCgDef = IndexDef(
            id: 43,
            name: "idx_comments_cg",
            collectionPattern: "**/comments/$id",
            kind: .scalar,
            state: .ready,
            fields: [IndexFieldDef(name: "createdAt", direction: .desc)],
            collectionGroup: true
        )
        let frame2 = try ZdbWireCodec.encodeAdminIndexReq(requestId: 301, action: .add, def: scalarCgDef)
        let (_, payload2) = try ZdbWireCodec.decodeFrame(frame2)
        #expect(payload2.last == 0x04)
        let (_, decDef2) = try ZdbWireCodec.decodeAdminIndexReq(payload2)
        #expect(decDef2 == scalarCgDef)

        // 3. Vector index block (dims, metric, m, efConstruction)
        let vecDef = IndexDef(
            id: 44,
            name: "idx_emb",
            collectionPattern: "/orgs/$org/docs/$id",
            kind: .vector,
            state: .ready,
            fields: [IndexFieldDef(name: "emb", direction: .asc)],
            vectorDimensions: 384,
            vectorMetric: .dot,
            vectorM: 24,
            vectorEfConstruction: 150
        )
        let frame3 = try ZdbWireCodec.encodeAdminIndexReq(requestId: 302, action: .add, def: vecDef)
        let (_, payload3) = try ZdbWireCodec.decodeFrame(frame3)
        let (_, decDef3) = try ZdbWireCodec.decodeAdminIndexReq(payload3)
        #expect(decDef3 == vecDef)
    }

    @Test("Fluent ZdbBuilder produces correct QueryRequest for all 5 query modes")
    func testZdbBuilderFluentApi() throws {
        let store = try OfflineStore()
        let transport = MockQueryModeTransport()
        let client = try ZdbClient(transport: transport, store: store, isOnline: false)

        let hybReq = try client.at("/orgs/acme/docs")
            .where("status", "not-in", .array([.string("draft")]))
            .where("title", "startsWith", .string("ZDB"))
            .fulltext("vector search", field: "body")
            .nearVector("emb", [1.0, 0.0], metric: .cosine)
            .hybrid(HybridRrfSpec(rrfK: 60, bm25Weight: 1.0, vectorWeight: 1.0, ftMatchMode: .anyTerm))
            .limit(10)
            .buildRequest(exactGet: false)
        #expect(hybReq.filters.count == 2)
        #expect(hybReq.filters[0].op == .notIn)
        #expect(hybReq.filters[1].op == .startsWith)
        #expect(hybReq.fulltext == FulltextQuery(field: "body", query: "vector search"))
        #expect(hybReq.vector != nil)
        #expect(hybReq.hybrid?.ftMatchMode == .anyTerm)

        let aggReq = try client.at("/orgs/acme/orders")
            .groupBy("region")
            .aggregate(.count("n"), .sum("total", field: "amount"))
            .groupOrderBy("total", "desc")
            .groupLimit(5)
            .buildRequest(exactGet: false)
        #expect(aggReq.aggregate?.groupBy == ["region"])
        #expect(aggReq.aggregate?.aggs.count == 2)
        #expect(aggReq.aggregate?.groupLimit == 5)
        #expect(aggReq.aggregate?.groupOrderBy == [QueryOrderBy(field: "total", direction: .desc)])

        let cgBuilder: ZdbCollectionGroupBuilder = try client.collectionGroup("places", scopePrefix: "/orgs/acme", minDepth: 4, maxDepth: 6)
        let cgGeoReq = try cgBuilder
            .nearGeo("loc", lat: 48.8566, lng: 2.3522, radiusMeters: 2_000.0)
            .buildRequest(exactGet: false)
        #expect(cgGeoReq.path == "/orgs/acme")
        #expect(cgGeoReq.collectionGroup?.collectionId == "places")
        #expect(cgGeoReq.geo?.kind == .near)
    }

    @Test("Cross-SDK golden-frame wire byte parity for Hybrid (ALL_TERMS default), Aggregate, Geo, and CollectionGroup")
    func testGoldenFrameWireParity() throws {
        func hex(_ data: Data) -> String {
            data.map { String(format: "%02x", $0) }.joined()
        }

        let hybridFrame = try ZdbWireCodec.encodeQueryReq(
            requestId: 42,
            req: QueryRequest(
                path: "/docs",
                fulltext: FulltextQuery(field: "body", query: "zig"),
                vector: VectorQuery(field: "emb", values: [1.0, 0.0], metric: .cosine),
                hybrid: HybridRrfSpec(),
                limit: 5
            )
        )
        #expect(
            hex(hybridFrame)
                == "445a0103000000002a00000065000000050000002f646f637388000000000000000005000000000000000000000004000000626f6479030000007a69670303000000656d6200000000020000000000803f00000000003c0000000000803f0000803f9a99993f0000403f0000000000000000040000"
        )

        let aggFrame = try ZdbWireCodec.encodeQueryReq(
            requestId: 43,
            req: QueryRequest(
                path: "/orders",
                aggregate: AggregateSpec(
                    groupBy: ["dept"],
                    aggs: [.count("cnt"), .sum("sum_amt", field: "amount")],
                    groupLimit: 10,
                    groupOrderBy: [QueryOrderBy(field: "sum_amt", direction: .desc)]
                )
            )
        )
        #expect(
            hex(aggFrame)
                == "445a0103000000002b00000062000000070000002f6f72646572730000000000000000000000000000000000040100000004000000646570740200000003000000636e7400000700000073756d5f616d74010106000000616d6f756e74010a000000010000000700000073756d5f616d7401"
        )

        let geoFrame = try ZdbWireCodec.encodeQueryReq(
            requestId: 44,
            req: QueryRequest(
                path: "/places",
                geo: GeoQuery.near(field: "loc", lat: 48.5, lng: 2.25, radiusMeters: 1000.0),
                limit: 10
            )
        )
        #expect(
            hex(geoFrame)
                == "445a0103000000002c00000041000000070000002f706c616365730800000000000000000a000000000000000000000008030000006c6f6300000000000040484000000000000002400000000000408f40"
        )

        let cgFrame = try ZdbWireCodec.encodeQueryReq(
            requestId: 45,
            req: QueryRequest(
                path: "/orgs/acme",
                collectionGroup: CollectionGroupSpec(collectionId: "comments", scopePrefix: "/orgs/acme", minDepth: 4, maxDepth: 6)
            )
        )
        #expect(
            hex(cgFrame)
                == "445a0103000000002d000000400000000a0000002f6f7267732f61636d6500000000000000000000000000000000001008000000636f6d6d656e7473010a0000002f6f7267732f61636d650104000600"
        )

        // NaN vector distance normalization helper preserves array alignment
        let nanResp = QueryResponse(
            snapshotRevision: 1,
            databaseEpoch: 1,
            count: 2,
            items: [],
            distances: [0.25, Float.nan]
        )
        let decNan = try ZdbWireCodec.parseResponseFrame(
            ZdbWireCodec.encodeQueryResp(requestId: 46, resp: nanResp),
            expectedType: .queryResp,
            decode: ZdbWireCodec.decodeQueryResp
        )
        #expect(decNan.distances.count == 2)
        #expect(decNan.distances[0] == 0.25)
        #expect(decNan.distances[1].isNaN)
        #expect(decNan.normalizedDistances == [0.25, nil])
        #expect(decNan.finiteDistance(at: 0) == 0.25)
        #expect(decNan.finiteDistance(at: 1) == nil)
    }

    @Test("Wire range validation, offline unsupported-mode rejection, pending-write overlay preservation, and watch restrictions")
    func testValidationOverlaysAndWatchGuards() async throws {
        // 1. Integer range validations
        #expect(throws: ZdbError.self) { try CollectionGroupSpec(collectionId: "comments", minDepth: 1).validate() }
        #expect(throws: ZdbError.self) { try CollectionGroupSpec(collectionId: "comments", maxDepth: 33).validate() }
        #expect(throws: ZdbError.self) { try HybridRrfSpec(rrfK: 0).validate() }
        #expect(throws: ZdbError.self) { try HybridRrfSpec(rrfK: 10_001).validate() }
        #expect(throws: ZdbError.self) { try HybridRrfSpec(candidateMultiplier: 0).validate() }
        #expect(throws: ZdbError.self) { try HybridRrfSpec(candidateMultiplier: 17).validate() }
        #expect(throws: ZdbError.self) { try HybridRrfSpec(bm25K: 1_001).validate() }
        #expect(throws: ZdbError.self) { try AggregateSpec(aggs: [.count("n")], groupLimit: 0).validate() }

        // 2. OfflineStore.queryWithOverlay rejects hybrid / vector / aggregate
        let store = try OfflineStore()
        #expect(throws: ZdbError.self) {
            _ = try store.queryWithOverlay(QueryRequest(path: "/docs", hybrid: HybridRrfSpec()))
        }
        #expect(throws: ZdbError.self) {
            _ = try store.queryWithOverlay(QueryRequest(path: "/docs", vector: VectorQuery(field: "emb", values: [1.0])))
        }
        #expect(throws: ZdbError.self) {
            _ = try store.queryWithOverlay(QueryRequest(path: "/orders", aggregate: AggregateSpec(aggs: [.count("n")])))
        }

        // 3. Pending-write overlay:
        //    - Hybrid query MUST preserve server items/ranking/scores/distances (no local overlay overwrite!)
        //    - Geo query MUST recompute aligned geoDistances over overlaid items!
        let serverDocA = RecordEnvelope(
            partitionId: "acme",
            path: "/orgs/acme/docs/a",
            revision: 1,
            generation: 1,
            deleted: false,
            payload: .object(["title": .string("Second")])
        )
        let serverDocB = RecordEnvelope(
            partitionId: "acme",
            path: "/orgs/acme/docs/b",
            revision: 2,
            generation: 1,
            deleted: false,
            payload: .object(["title": .string("First")])
        )
        let serverPlaceFar = RecordEnvelope(
            partitionId: "acme",
            path: "/orgs/acme/places/far",
            revision: 1,
            generation: 1,
            deleted: false,
            payload: .object(["loc": .object(["lat": .float64(0.0), "lng": .float64(0.004)])])
        )
        let overlayTransport = OverlayAwareMockTransport(
            hybridItems: [serverDocB, serverDocA],
            hybridScores: [0.92, 0.41],
            hybridBm25: [4.2, 1.5],
            hybridDistances: [0.1, Float.nan],
            geoItems: [serverPlaceFar],
            geoDistances: [444.8]
        )
        let client = try ZdbClient(transport: overlayTransport, store: store, isOnline: true)

        // Enqueue pending writes in both collections
        try store.enqueueMutation(PendingMutation(
            clientId: "c1",
            mutationId: "m-doc",
            op: .set,
            path: "/orgs/acme/docs/local_only",
            payload: .object(["title": .string("Local")])
        ))
        try store.enqueueMutation(PendingMutation(
            clientId: "c1",
            mutationId: "m-geo",
            op: .set,
            path: "/orgs/acme/places/origin",
            payload: .object(["loc": .object(["lat": .float64(0.0), "lng": .float64(0.0)])])
        ))

        let hybEnv = try await client.at("/orgs/acme/docs")
            .fulltext("first", field: "title")
            .nearVector("emb", [1.0, 0.0])
            .hybrid(HybridRrfSpec())
            .list()
        #expect(hybEnv.data.map { $0.path } == ["/orgs/acme/docs/b", "/orgs/acme/docs/a"])
        #expect(hybEnv.scores == [0.92, 0.41])
        #expect(hybEnv.bm25Scores == [4.2, 1.5])
        #expect(hybEnv.normalizedDistances == [0.1, nil])

        let geoEnv = try await client.at("/orgs/acme/places")
            .nearGeo("loc", lat: 0.0, lng: 0.0, radiusMeters: 1_000.0)
            .list()
        #expect(geoEnv.data.map { $0.path } == ["/orgs/acme/places/origin", "/orgs/acme/places/far"])
        #expect(geoEnv.geoDistances.count == 2)
        #expect(geoEnv.geoDistances[0] < 1.0)
        #expect(geoEnv.geoDistances[1] > 400.0)

        // 4. watch() rejects hybrid / vector / aggregate / geo / collectionGroup
        await #expect(throws: ZdbError.self) {
            _ = try await client.at("/orgs/acme/docs").fulltext("zig", field: "body").hybrid().watch { _ in }
        }
        await #expect(throws: ZdbError.self) {
            _ = try await client.at("/orgs/acme/docs").nearVector("emb", [1.0, 0.0]).watch { _ in }
        }
        await #expect(throws: ZdbError.self) {
            _ = try await client.at("/orgs/acme/orders").aggregate(.count("n")).watch { _ in }
        }
        await #expect(throws: ZdbError.self) {
            _ = try await client.at("/orgs/acme/places").nearGeo("loc", lat: 0, lng: 0, radiusMeters: 100).watch { _ in }
        }
        await #expect(throws: ZdbError.self) {
            _ = try await client.at("/").collectionGroup("comments").watch { _ in }
        }
    }

    @Test("Tour 2 parity: H7 mutation guards, M9 AdminIndexResp v3, M12 pageCursor, M13 count, M14/L1 fulltext, L2 geo f64, L3 geo levels")
    func testTour2ParityFixes() async throws {
        // 1. H7: ZdbBuilder rejects every mutation method in collectionGroup mode
        let store0 = try OfflineStore()
        let transport0 = MockQueryModeTransport()
        let client0 = try ZdbClient(transport: transport0, store: store0, isOnline: false)
        let cgBuilder = try client0.at("/").collectionGroup("comments")
        await #expect(throws: ZdbError.self) { _ = try await cgBuilder.set(.object(["a": .int64(1)])) }
        await #expect(throws: ZdbError.self) { _ = try await cgBuilder.patch(["a": .int64(2)]) }
        await #expect(throws: ZdbError.self) { _ = try await cgBuilder.increment(Int64(1)) }
        await #expect(throws: ZdbError.self) { _ = try await cgBuilder.increment(Double(1.5)) }
        await #expect(throws: ZdbError.self) {
            _ = try await cgBuilder.compareAndSet(expectedRevision: 1, expectedGeneration: 1, value: .object([:]))
        }
        await #expect(throws: ZdbError.self) { _ = try await cgBuilder.delete() }
        await #expect(throws: ZdbError.self) { _ = try await cgBuilder.transaction(partitionId: "p1", ops: []) }
        await #expect(throws: ZdbError.self) { _ = try await cgBuilder.watch { _ in } }

        // 2. L3: Geo index level validation (reject 0, 31, 200, min > max)
        for (minL, maxL) in [(UInt8(0), UInt8(20)), (UInt8(4), UInt8(31)), (UInt8(4), UInt8(200)), (UInt8(20), UInt8(4))] {
            let badGeo = IndexDef(
                id: 0,
                name: "bad_geo",
                collectionPattern: "/places/$id",
                kind: .geo,
                state: .ready,
                fields: [IndexFieldDef(name: "loc", direction: .asc)],
                geoCurve: 0,
                geoMinLevel: minL,
                geoMaxLevel: maxL
            )
            #expect(throws: ZdbError.self) {
                _ = try ZdbWireCodec.encodeAdminIndexReq(requestId: 1, action: .add, def: badGeo)
            }
        }

        // 3. M9: AdminIndexResp trailing v3 extension (ext_version == 0x01) round-trip
        let v3Defs: [IndexDef] = [
            IndexDef(
                id: 10,
                name: "idx_vec",
                collectionPattern: "/docs/$id",
                kind: .vector,
                state: .ready,
                fields: [IndexFieldDef(name: "emb", direction: .asc)],
                vectorDimensions: 128,
                vectorMetric: .dot,
                vectorM: 24,
                vectorEfConstruction: 200,
                collectionGroup: false
            ),
            IndexDef(
                id: 11,
                name: "idx_geo_cg",
                collectionPattern: "**/places/$id",
                kind: .geo,
                state: .ready,
                fields: [IndexFieldDef(name: "loc", direction: .asc)],
                geoCurve: 0,
                geoMinLevel: 5,
                geoMaxLevel: 18,
                collectionGroup: true
            ),
            IndexDef(
                id: 12,
                name: "idx_scalar",
                collectionPattern: "/users/$id",
                kind: .scalar,
                state: .ready,
                fields: [IndexFieldDef(name: "age", direction: .desc)],
                collectionGroup: false
            ),
        ]
        let respFrame = ZdbWireCodec.encodeAdminIndexResp(requestId: 77, defs: v3Defs)
        let (_, respPayload) = try ZdbWireCodec.decodeFrame(respFrame)
        let decodedDefs = try ZdbWireCodec.decodeAdminIndexResp(respPayload)
        #expect(decodedDefs == v3Defs)

        // 4. M14 & L1: OfflineStore fulltext exact token matching ("car" MUST NOT match "cart", empty -> empty)
        let ftStore = try OfflineStore()
        try ftStore.putRecords([
            RecordEnvelope(partitionId: "docs", path: "/docs/d1", revision: 1, generation: 1, deleted: false, payload: .object(["body": .string("red cart")])),
            RecordEnvelope(partitionId: "docs", path: "/docs/d2", revision: 2, generation: 1, deleted: false, payload: .object(["body": .string("red car")])),
            RecordEnvelope(partitionId: "docs", path: "/docs/d3", revision: 3, generation: 1, deleted: false, payload: .object(["body": .string("Café au lait")])),
        ], databaseEpoch: 1)
        let ftCar = try ftStore.queryWithOverlay(QueryRequest(path: "/docs", fulltext: FulltextQuery(field: "body", query: "car")))
        #expect(ftCar.data.map(\.path) == ["/docs/d2"])
        let ftCafe = try ftStore.queryWithOverlay(QueryRequest(path: "/docs", fulltext: FulltextQuery(field: "body", query: "café")))
        #expect(ftCafe.data.map(\.path) == ["/docs/d3"])
        let ftEmpty = try ftStore.queryWithOverlay(QueryRequest(path: "/docs", fulltext: FulltextQuery(field: "body", query: "   ")))
        #expect(ftEmpty.data.isEmpty)

        // 5. M12 + L2: Offline pageCursor (geo f64 precision) & M13 count before limit + incomplete cache server count preservation
        let pStore = try OfflineStore()
        try pStore.putRecords([
            RecordEnvelope(partitionId: "places", path: "/places/z_closer", revision: 1, generation: 1, deleted: false, payload: .object(["rank": .int64(1), "loc": .object(["lat": .float64(1.00000000), "lng": .float64(0.0)])])),
            RecordEnvelope(partitionId: "places", path: "/places/a_farther", revision: 2, generation: 1, deleted: false, payload: .object(["rank": .int64(2), "loc": .object(["lat": .float64(1.00000004), "lng": .float64(0.0)])])),
            RecordEnvelope(partitionId: "places", path: "/places/m_third", revision: 3, generation: 1, deleted: false, payload: .object(["rank": .int64(3), "loc": .object(["lat": .float64(1.00100000), "lng": .float64(0.0)])])),
        ], databaseEpoch: 1)

        // L2: Double precision preserves z_closer < a_farther even when Float(d1) == Float(d2)
        let d1 = OfflineStore.haversineMeters(lat1: 0, lng1: 0, lat2: 1.00000000, lng2: 0)
        let d2 = OfflineStore.haversineMeters(lat1: 0, lng1: 0, lat2: 1.00000004, lng2: 0)
        #expect(d1 < d2)
        #expect(Float(d1) == Float(d2))

        let geoPage1 = try pStore.queryWithOverlay(QueryRequest(
            path: "/places",
            geo: GeoQuery.near(field: "loc", lat: 0.0, lng: 0.0, radiusMeters: 200_000.0),
            limit: 1
        ))
        #expect(geoPage1.data.map(\.path) == ["/places/z_closer"])
        #expect(geoPage1.nextPageCursor != nil)

        let geoPage2 = try pStore.queryWithOverlay(QueryRequest(
            path: "/places",
            geo: GeoQuery.near(field: "loc", lat: 0.0, lng: 0.0, radiusMeters: 200_000.0),
            limit: 1,
            pageCursor: geoPage1.nextPageCursor
        ))
        #expect(geoPage2.data.map(\.path) == ["/places/a_farther"])
        #expect(geoPage2.nextPageCursor != nil)

        let geoPage3 = try pStore.queryWithOverlay(QueryRequest(
            path: "/places",
            geo: GeoQuery.near(field: "loc", lat: 0.0, lng: 0.0, radiusMeters: 200_000.0),
            limit: 1,
            pageCursor: geoPage2.nextPageCursor
        ))
        #expect(geoPage3.data.map(\.path) == ["/places/m_third"])
        #expect(geoPage3.nextPageCursor == nil)

        // M13: Offline count BEFORE limit truncation
        let countTransport = CountMockTransport(serverCount: 50)
        let offlineClient = try ZdbClient(transport: countTransport, store: pStore, isOnline: false)
        let offCount = try await offlineClient.at("/places").limit(1).count()
        #expect(offCount.data == 3)

        // M13: Online count with incomplete local cache + pending write MUST preserve authoritative server count (50)
        _ = try await offlineClient.at("/places/pending1").set(.object(["rank": .int64(99)]))
        offlineClient.setOnline(true)
        let onCountIncomplete = try await offlineClient.at("/places").count()
        #expect(onCountIncomplete.data == 50)
    }

    @Test("Tour 3: Zig-identical fulltext UTF-8 tokenizer and offline pageCursor online-dispatch guard")
    func testTour3TokenizerAndOfflinePageCursorGuard() async throws {
        // 1. Opus #8 / Astra M6: Server-identical UTF-8 byte tokenizer parity with core/partition/fulltext.zig
        // "CAFÉ": ASCII C,A,F fold to c,a,f; non-ASCII É (0xC3 0x89) stays untouched!
        let cafeTokens = OfflineStore.tokenizeFulltext("CAFÉ")
        #expect(cafeTokens == [[0x63, 0x61, 0x66, 0xC3, 0x89]])
        #expect(OfflineStore.matchesFulltext(payload: .object(["body": .string("CAFÉ")]), ft: FulltextQuery(field: "body", query: "cafÉ")))
        #expect(!OfflineStore.matchesFulltext(payload: .object(["body": .string("CAFÉ")]), ft: FulltextQuery(field: "body", query: "café")))

        // Smart apostrophe U+2019 (UTF-8 0xE2 0x80 0x99 >= 0x80) stays 1 token; ASCII apostrophe splits into ["don", "t"]
        let smartTokens = OfflineStore.tokenizeFulltext("don\u{2019}t")
        #expect(smartTokens == [Array("don\u{2019}t".utf8)])
        #expect(OfflineStore.matchesFulltext(payload: .object(["body": .string("don\u{2019}t")]), ft: FulltextQuery(field: "body", query: "don\u{2019}t")))
        #expect(!OfflineStore.matchesFulltext(payload: .object(["body": .string("don\u{2019}t")]), ft: FulltextQuery(field: "body", query: "don")))

        let asciiTokens = OfflineStore.tokenizeFulltext("don't")
        #expect(asciiTokens == [Array("don".utf8), Array("t".utf8)])
        #expect(OfflineStore.matchesFulltext(payload: .object(["body": .string("don't")]), ft: FulltextQuery(field: "body", query: "don t")))

        // "car" vs "cart"
        #expect(!OfflineStore.matchesFulltext(payload: .object(["body": .string("cart")]), ft: FulltextQuery(field: "body", query: "car")))
        #expect(OfflineStore.matchesFulltext(payload: .object(["body": .string("car")]), ft: FulltextQuery(field: "body", query: "car")))

        // 150-byte token truncated to 128 bytes
        let long150 = String(repeating: "A", count: 150)
        let longTokens = OfflineStore.tokenizeFulltext(long150)
        #expect(longTokens.count == 1)
        #expect(longTokens[0].count == 128)
        #expect(longTokens[0] == Array(String(repeating: "a", count: 128).utf8))
        #expect(OfflineStore.matchesFulltext(
            payload: .object(["body": .string(long150)]),
            ft: FulltextQuery(field: "body", query: String(repeating: "a", count: 128))
        ))

        // 2. Opus #9 / Astra M5: Offline pageCursor works offline and throws .invalidArgument on online dispatch
        let store = try OfflineStore()
        try store.putRecords([
            RecordEnvelope(partitionId: "notes", path: "/notes/n1", revision: 1, generation: 1, deleted: false, payload: .object(["rank": .int64(1)])),
            RecordEnvelope(partitionId: "notes", path: "/notes/n2", revision: 2, generation: 1, deleted: false, payload: .object(["rank": .int64(2)])),
        ], databaseEpoch: 1)

        let countingTransport = CountingCursorMockTransport()
        let client = try ZdbClient(transport: countingTransport, store: store, isOnline: false)

        let page1 = try await client.at("/notes").orderBy("rank", .asc).limit(1).list()
        #expect(page1.data.map(\.path) == ["/notes/n1"])
        let offlineCursor = try #require(page1.nextPageCursor)
        #expect(offlineCursor.queryHash == 0)

        // Offline continuation succeeds seamlessly
        let page2 = try await client.at("/notes").orderBy("rank", .asc).limit(1).cursor(offlineCursor).list()
        #expect(page2.data.map(\.path) == ["/notes/n2"])
        #expect(page2.nextPageCursor == nil)

        // Reconnect: passing offline cursor to online query/count/explain throws .invalidArgument without hitting transport
        client.setOnline(true)
        do {
            _ = try await client.at("/notes").orderBy("rank", .asc).limit(1).cursor(offlineCursor).list()
            Issue.record("Expected ZdbError.invalidArgument for online list with offline cursor")
        } catch let err as ZdbError {
            #expect(err.code == .invalidArgument)
            #expect(err.message.contains("offline-generated pageCursor cannot be resumed on server; restart pagination"))
        }

        do {
            _ = try await client.at("/notes").cursor(offlineCursor).count()
            Issue.record("Expected ZdbError.invalidArgument for online count with offline cursor")
        } catch let err as ZdbError {
            #expect(err.code == .invalidArgument)
        }

        do {
            _ = try await client.at("/notes").cursor(offlineCursor).explain()
            Issue.record("Expected ZdbError.invalidArgument for online explain with offline cursor")
        } catch let err as ZdbError {
            #expect(err.code == .invalidArgument)
        }

        #expect(countingTransport.queryCalls == 0)
        #expect(countingTransport.explainCalls == 0)
    }

    @Test("Tour 4: Complete-coverage count overlay and offline cursor watch/resync guards")
    func testTour4CompleteCoverageCountOverlayAndOfflineCursorWatchGuards() async throws {
        // 1. Astra HIGH: Stale/uncovered cache has doc A, server count is 1 (actually doc B),
        // pending SET B -> MUST NOT return 2 with complete=true; MUST return 1 with source=.server, complete=false, pendingWrites=true!
        let store = try OfflineStore()
        try store.putRecord(
            RecordEnvelope(partitionId: "items", path: "/items/a", revision: 10, generation: 1, deleted: false, payload: .object(["status": .string("active")])),
            databaseEpoch: 1
        )
        let covTransport = CoverageCountMockTransport(
            serverCount: 1,
            snapshotRevision: 10,
            listItems: [
                RecordEnvelope(partitionId: "items", path: "/items/a", revision: 10, generation: 1, deleted: false, payload: .object(["status": .string("active")]))
            ]
        )
        let client = try ZdbClient(transport: covTransport, store: store, isOnline: false)
        _ = try await client.at("/items/b").set(.object(["status": .string("active")]))
        client.setOnline(true)

        let staleUncovered = try await client.at("/items").where("status", .eq, .string("active")).count()
        #expect(staleUncovered.data == 1)
        #expect(staleUncovered.source == .server)
        #expect(staleUncovered.complete == false)
        #expect(staleUncovered.pendingWrites == true)

        // Complete baseline synced via full un-truncated list() -> count() overlays pending write with source=.cache, complete=true, pendingWrites=true!
        _ = try await client.at("/items").where("status", .eq, .string("active")).list()
        let completeOverlaid = try await client.at("/items").where("status", .eq, .string("active")).count()
        #expect(completeOverlaid.data == 2)
        #expect(completeOverlaid.source == .cache)
        #expect(completeOverlaid.complete == true)
        #expect(completeOverlaid.pendingWrites == true)

        // Projected query MUST NOT overwrite existing cached full records or mark coverage complete!
        let projectedTransport = CoverageCountMockTransport(
            serverCount: 1,
            snapshotRevision: 15,
            listItems: [
                RecordEnvelope(partitionId: "items", path: "/items/a", revision: 15, generation: 1, deleted: false, payload: .object(["onlyTitle": .string("partial")]))
            ]
        )
        let projectedClient = try ZdbClient(transport: projectedTransport, store: store, isOnline: true)
        _ = try await projectedClient.at("/items").select("onlyTitle").list()
        #expect(store.cachedRecord(at: "/items/a")?.payload == .object(["status": .string("active")]))
        #expect(store.hasCompleteCoverage(QueryRequest(path: "/items")) == false)

        // completedCoverageKeys MUST cap at 256 entries, evicting oldest entry on 257th insert!
        let capStore = try OfflineStore()
        for i in 0..<257 {
            try capStore.markQueryCoverageComplete(
                req: QueryRequest(path: "/cap_\(i)"),
                snapshotRevision: 1
            )
        }
        #expect(capStore.hasCompleteCoverage(QueryRequest(path: "/cap_0")) == false)
        #expect(capStore.hasCompleteCoverage(QueryRequest(path: "/cap_1")) == true)
        #expect(capStore.hasCompleteCoverage(QueryRequest(path: "/cap_256")) == true)

        // Stale complete baseline: server advances snapshotRevision (10 -> 20, e.g. deleted A and inserted B, count still 1)
        // -> MUST preserve authoritative 1 with source=.server, complete=false, pendingWrites=true!
        covTransport.snapshotRevision = 20
        let staleRevision = try await client.at("/items").where("status", .eq, .string("active")).count()
        #expect(staleRevision.data == 1)
        #expect(staleRevision.source == .server)
        #expect(staleRevision.complete == false)
        #expect(staleRevision.pendingWrites == true)

        // 2. Astra MEDIUM / Opus L2: Continuing offline from a server cursor with nonzero queryHash
        // MUST emit queryHash == 0, and watch/resync paths MUST reject queryHash == 0 without reaching transport!
        let curStore = try OfflineStore()
        try curStore.putRecords([
            RecordEnvelope(partitionId: "notes", path: "/notes/n1", revision: 1, generation: 1, deleted: false, payload: .object(["rank": .int64(1)])),
            RecordEnvelope(partitionId: "notes", path: "/notes/n2", revision: 2, generation: 1, deleted: false, payload: .object(["rank": .int64(2)])),
            RecordEnvelope(partitionId: "notes", path: "/notes/n3", revision: 3, generation: 1, deleted: false, payload: .object(["rank": .int64(3)])),
        ], databaseEpoch: 1)
        let watchTransport = CountingCursorMockTransport()
        let watchClient = try ZdbClient(transport: watchTransport, store: curStore, isOnline: false)

        let serverCursor = PageCursor(
            databaseEpoch: 1,
            queryHash: 0xdeadbeef,
            securityVersion: 1,
            snapshotRevision: 10,
            lastSortTuple: [.int64(1)],
            lastPath: "/notes/n1"
        )
        let offPage = try await watchClient.at("/notes").orderBy("rank", .asc).limit(1).cursor(serverCursor).list()
        #expect(offPage.data.map(\.path) == ["/notes/n2"])
        let offlineCursor = try #require(offPage.nextPageCursor)
        #expect(offlineCursor.queryHash == 0)

        // Register BOTH an offline-cursor watcher (queryHash == 0) AND a healthy sibling watcher while offline
        let unsubOfflineCursor = try await watchClient.at("/notes").orderBy("rank", .asc).limit(1).cursor(offlineCursor).watch { _ in }
        let unsubHealthy = try await watchClient.at("/notes").orderBy("rank", .asc).watch { _ in }

        // Going online: direct watch() with offlineCursor MUST throw .invalidArgument without hitting transport
        watchClient.setOnline(true)
        do {
            _ = try await watchClient.at("/notes").orderBy("rank", .asc).limit(1).cursor(offlineCursor).watch { _ in }
            Issue.record("Expected ZdbError.invalidArgument for online watch with offline cursor")
        } catch let err as ZdbError {
            #expect(err.code == .invalidArgument)
        }
        #expect(watchTransport.queryCalls == 0)

        // Reconnect .cursorExpired resync path MUST skip the queryHash == 0 watcher without calling transport
        // AND still complete reconnect() + resync healthy sibling watchers cleanly!
        watchTransport.expirePullOnce = true
        _ = try await watchClient.reconnect(partitions: ["notes"])
        #expect(watchTransport.watcherCursorQueryCalls == 0)
        #expect(watchTransport.healthyCollectionQueryCalls >= 1)
        unsubOfflineCursor()
        unsubHealthy()
    }
}

private final class CoverageCountMockTransport: ZdbTransport, @unchecked Sendable {
    let defaultClientId = "mock-cov-count"
    var serverCount: UInt64
    var snapshotRevision: UInt64
    let listItems: [RecordEnvelope]

    init(serverCount: UInt64, snapshotRevision: UInt64, listItems: [RecordEnvelope]) {
        self.serverCount = serverCount
        self.snapshotRevision = snapshotRevision
        self.listItems = listItems
    }

    func nextMutationId() -> String { "mc-cov-1" }
    func authenticate(_ token: String) async throws -> AuthResp {
        AuthResp(authenticated: true, subject: "tester", securityVersion: 1)
    }
    func executeQuery(_ req: QueryRequest) async throws -> QueryResponse {
        if req.countOnly {
            return QueryResponse(snapshotRevision: snapshotRevision, databaseEpoch: 1, count: serverCount, items: [])
        }
        return QueryResponse(snapshotRevision: snapshotRevision, databaseEpoch: 1, count: UInt64(listItems.count), items: listItems)
    }
    func executeExplain(_ req: QueryRequest) async throws -> ExplainReport {
        ExplainReport(planKind: 0, indexId: nil, indexName: "", recordsScanned: 0, resultsReturned: 0, rlsFiltered: 0, elapsedUs: 0, estimatedCost: 0)
    }
    func executeMutate(_ env: MutationEnvelope) async throws -> MutationReceipt {
        MutationReceipt(revision: 1, generation: 1, status: .ok, result: .absent)
    }
    func executeTx(_ tx: TxRequest) async throws -> MutationReceipt {
        MutationReceipt(revision: 1, generation: 1, status: .ok, result: .absent)
    }
    func pullChanges(partitionId: String, afterRevision: UInt64) async throws -> SyncPullResp {
        SyncPullResp(databaseEpoch: 1, currentRevision: snapshotRevision, gcFloorRevision: 0, securityVersion: 1, events: [])
    }
}

private final class CountingCursorMockTransport: ZdbTransport, @unchecked Sendable {
    let defaultClientId = "mock-cursor"
    var queryCalls = 0
    var watcherCursorQueryCalls = 0
    var healthyCollectionQueryCalls = 0
    var explainCalls = 0
    var expirePullOnce = false
    func nextMutationId() -> String { "mc-cur-1" }
    func authenticate(_ token: String) async throws -> AuthResp {
        AuthResp(authenticated: true, subject: "tester", securityVersion: 1)
    }
    func executeQuery(_ req: QueryRequest) async throws -> QueryResponse {
        queryCalls += 1
        if req.pageCursor != nil {
            watcherCursorQueryCalls += 1
        } else if !req.exactGet && req.path == "/notes" {
            healthyCollectionQueryCalls += 1
        }
        return QueryResponse(snapshotRevision: 10, databaseEpoch: 1, count: 0, items: [])
    }
    func executeExplain(_ req: QueryRequest) async throws -> ExplainReport {
        explainCalls += 1
        return ExplainReport(planKind: 0, indexId: nil, indexName: "", recordsScanned: 0, resultsReturned: 0, rlsFiltered: 0, elapsedUs: 0, estimatedCost: 0)
    }
    func executeMutate(_ env: MutationEnvelope) async throws -> MutationReceipt {
        MutationReceipt(revision: 1, generation: 1, status: .ok, result: .absent)
    }
    func executeTx(_ tx: TxRequest) async throws -> MutationReceipt {
        MutationReceipt(revision: 1, generation: 1, status: .ok, result: .absent)
    }
    func pullChanges(partitionId: String, afterRevision: UInt64) async throws -> SyncPullResp {
        if expirePullOnce {
            expirePullOnce = false
            throw ZdbError(code: .cursorExpired, message: "cursor expired")
        }
        return SyncPullResp(databaseEpoch: 1, currentRevision: 1, gcFloorRevision: 0, securityVersion: 1, events: [])
    }
}

private final class CountMockTransport: ZdbTransport, @unchecked Sendable {
    let defaultClientId = "mock-count"
    let serverCount: UInt64
    init(serverCount: UInt64) { self.serverCount = serverCount }
    func nextMutationId() -> String { "mc-1" }
    func authenticate(_ token: String) async throws -> AuthResp {
        AuthResp(authenticated: true, subject: "tester", securityVersion: 1)
    }
    func executeQuery(_ req: QueryRequest) async throws -> QueryResponse {
        QueryResponse(snapshotRevision: 10, databaseEpoch: 1, count: serverCount, items: [])
    }
    func executeExplain(_ req: QueryRequest) async throws -> ExplainReport {
        ExplainReport(planKind: 0, indexId: nil, indexName: "", recordsScanned: 0, resultsReturned: 0, rlsFiltered: 0, elapsedUs: 0, estimatedCost: 0)
    }
    func executeMutate(_ env: MutationEnvelope) async throws -> MutationReceipt {
        MutationReceipt(revision: 1, generation: 1, status: .ok, result: .absent)
    }
    func executeTx(_ tx: TxRequest) async throws -> MutationReceipt {
        MutationReceipt(revision: 1, generation: 1, status: .ok, result: .absent)
    }
    func pullChanges(partitionId: String, afterRevision: UInt64) async throws -> SyncPullResp {
        SyncPullResp(databaseEpoch: 1, currentRevision: 1, gcFloorRevision: 0, securityVersion: 1, events: [])
    }
}

private final class OverlayAwareMockTransport: ZdbTransport, @unchecked Sendable {
    let defaultClientId = "mock-overlay"
    let hybridItems: [RecordEnvelope]
    let hybridScores: [Float]
    let hybridBm25: [Float]
    let hybridDistances: [Float]
    let geoItems: [RecordEnvelope]
    let geoDistances: [Float]

    init(
        hybridItems: [RecordEnvelope],
        hybridScores: [Float],
        hybridBm25: [Float],
        hybridDistances: [Float],
        geoItems: [RecordEnvelope],
        geoDistances: [Float]
    ) {
        self.hybridItems = hybridItems
        self.hybridScores = hybridScores
        self.hybridBm25 = hybridBm25
        self.hybridDistances = hybridDistances
        self.geoItems = geoItems
        self.geoDistances = geoDistances
    }

    func nextMutationId() -> String { "m-ov" }
    func authenticate(_ token: String) async throws -> AuthResp {
        AuthResp(authenticated: true, subject: "tester", securityVersion: 1)
    }
    func executeQuery(_ req: QueryRequest) async throws -> QueryResponse {
        if req.hybrid != nil {
            return QueryResponse(
                snapshotRevision: 10,
                databaseEpoch: 1,
                count: UInt64(hybridItems.count),
                items: hybridItems,
                distances: hybridDistances,
                scores: hybridScores,
                bm25Scores: hybridBm25
            )
        }
        if req.geo != nil {
            return QueryResponse(
                snapshotRevision: 10,
                databaseEpoch: 1,
                count: UInt64(geoItems.count),
                items: geoItems,
                geoDistances: geoDistances
            )
        }
        return QueryResponse(snapshotRevision: 10, databaseEpoch: 1, count: 0, items: [])
    }
    func executeExplain(_ req: QueryRequest) async throws -> ExplainReport {
        ExplainReport(planKind: 0, indexId: nil, indexName: "", recordsScanned: 0, resultsReturned: 0, rlsFiltered: 0, elapsedUs: 0, estimatedCost: 0)
    }
    func executeMutate(_ env: MutationEnvelope) async throws -> MutationReceipt {
        MutationReceipt(revision: 1, generation: 1, status: .ok, result: .absent)
    }
    func executeTx(_ tx: TxRequest) async throws -> MutationReceipt {
        MutationReceipt(revision: 1, generation: 1, status: .ok, result: .absent)
    }
    func pullChanges(partitionId: String, afterRevision: UInt64) async throws -> SyncPullResp {
        SyncPullResp(databaseEpoch: 1, currentRevision: 1, gcFloorRevision: 0, securityVersion: 1, events: [])
    }
}

private final class MockQueryModeTransport: ZdbTransport, @unchecked Sendable {
    let defaultClientId = "mock-swift"
    func nextMutationId() -> String { "m-1" }
    func authenticate(_ token: String) async throws -> AuthResp {
        AuthResp(authenticated: true, subject: "tester", securityVersion: 1)
    }
    func executeQuery(_ req: QueryRequest) async throws -> QueryResponse {
        QueryResponse(snapshotRevision: 1, databaseEpoch: 1, count: 0, items: [])
    }
    func executeExplain(_ req: QueryRequest) async throws -> ExplainReport {
        ExplainReport(planKind: 0, indexId: nil, indexName: "", recordsScanned: 0, resultsReturned: 0, rlsFiltered: 0, elapsedUs: 0, estimatedCost: 0)
    }
    func executeMutate(_ env: MutationEnvelope) async throws -> MutationReceipt {
        MutationReceipt(revision: 1, generation: 1, status: .ok, result: .absent)
    }
    func executeTx(_ tx: TxRequest) async throws -> MutationReceipt {
        MutationReceipt(revision: 1, generation: 1, status: .ok, result: .absent)
    }
    func pullChanges(partitionId: String, afterRevision: UInt64) async throws -> SyncPullResp {
        SyncPullResp(databaseEpoch: 1, currentRevision: 1, gcFloorRevision: 0, securityVersion: 1, events: [])
    }
}
