package dev.zdb

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.nio.charset.StandardCharsets
import kotlin.math.abs

class ZdbQueryModesTest {

    // --- Mode 3: DX Filter Operators ---

    @Test
    fun mode3FilterOpCodesAliasesAndWireRoundTrip() {
        assertEquals(8, FilterOp.STARTS_WITH.code)
        assertEquals(9, FilterOp.ARRAY_CONTAINS_ANY.code)
        assertEquals(10, FilterOp.NOT_IN.code)
        assertEquals(11, FilterOp.EXISTS.code)

        assertEquals(FilterOp.STARTS_WITH, FilterOp.parse("startsWith"))
        assertEquals(FilterOp.STARTS_WITH, FilterOp.parse("starts_with"))
        assertEquals(FilterOp.ARRAY_CONTAINS_ANY, FilterOp.parse("array-contains-any"))
        assertEquals(FilterOp.ARRAY_CONTAINS_ANY, FilterOp.parse("array_contains_any"))
        assertEquals(FilterOp.NOT_IN, FilterOp.parse("not-in"))
        assertEquals(FilterOp.NOT_IN, FilterOp.parse("not_in"))
        assertEquals(FilterOp.EXISTS, FilterOp.parse("exists"))

        val req = QueryRequest(
            path = "/orgs/acme/posts",
            filters = listOf(
                QueryFilter("title", FilterOp.STARTS_WITH, ZdbValue.Str("ZDB")),
                QueryFilter("tags", FilterOp.ARRAY_CONTAINS_ANY, ZdbValue.ArrayVal(listOf(ZdbValue.Str("kotlin"), ZdbValue.Str("zig")))),
                QueryFilter("status", FilterOp.NOT_IN, ZdbValue.ArrayVal(listOf(ZdbValue.Str("archived"), ZdbValue.Str("deleted")))),
                QueryFilter("deletedAt", FilterOp.EXISTS, ZdbValue.Bool(false))
            )
        )
        val frame = ZdbWireCodec.encodeQueryReq(101L, req)
        val decodedFrame = ZdbWireCodec.decodeFrame(frame)
        assertEquals(MsgType.QUERY_REQ, decodedFrame.header.msgType)
        assertEquals(req, ZdbWireCodec.decodeQueryReq(decodedFrame.payload))
    }

    @Test
    fun mode3OfflineStoreMatchesZigMatchesAllFiltersSemantics() {
        val store = OfflineStore()
        store.putRecords(
            listOf(
                RecordEnvelope(
                    partitionId = "acme",
                    path = "/orgs/acme/items/i1",
                    revision = 1L,
                    generation = 1L,
                    deleted = false,
                    payload = ZdbValue.ObjectVal(
                        mapOf(
                            "name" to ZdbValue.Str("alpha-one"),
                            "tags" to ZdbValue.ArrayVal(listOf(ZdbValue.Str("kotlin"), ZdbValue.Str("db"))),
                            "status" to ZdbValue.Str("active"),
                            "note" to ZdbValue.Null
                        )
                    )
                ),
                RecordEnvelope(
                    partitionId = "acme",
                    path = "/orgs/acme/items/i2",
                    revision = 2L,
                    generation = 1L,
                    deleted = false,
                    payload = ZdbValue.ObjectVal(
                        mapOf(
                            "name" to ZdbValue.Str("alpha-two"),
                            "tags" to ZdbValue.ArrayVal(listOf(ZdbValue.Str("rust"))),
                            "status" to ZdbValue.Str("archived")
                            // "note" intentionally absent
                        )
                    )
                ),
                RecordEnvelope(
                    partitionId = "acme",
                    path = "/orgs/acme/items/i3",
                    revision = 3L,
                    generation = 1L,
                    deleted = false,
                    payload = ZdbValue.ObjectVal(
                        mapOf(
                            "name" to ZdbValue.Str("beta-one"),
                            "tags" to ZdbValue.ArrayVal(listOf(ZdbValue.Str("zig"), ZdbValue.Str("swift"))),
                            // "status" intentionally absent
                            "note" to ZdbValue.Str("hello")
                        )
                    )
                )
            )
        )

        // EXISTS checked BEFORE Absent:
        // note exists == true -> i1 (Null IS present) and i3, NOT i2 (Absent)
        val existsTrue = store.queryWithOverlay(
            QueryRequest(
                path = "/orgs/acme/items",
                filters = listOf(QueryFilter("note", FilterOp.EXISTS, ZdbValue.Bool(true)))
            )
        )
        assertEquals(listOf("/orgs/acme/items/i1", "/orgs/acme/items/i3"), existsTrue.data.map { it.path })

        // note exists == false -> ONLY i2 (Absent), NOT i1 (Null)
        val existsFalse = store.queryWithOverlay(
            QueryRequest(
                path = "/orgs/acme/items",
                filters = listOf(QueryFilter("note", FilterOp.EXISTS, ZdbValue.Bool(false)))
            )
        )
        assertEquals(listOf("/orgs/acme/items/i2"), existsFalse.data.map { it.path })

        // NOT_IN on absent field evaluates to false (matching Zig executor.zig:109)
        val notIn = store.queryWithOverlay(
            QueryRequest(
                path = "/orgs/acme/items",
                filters = listOf(QueryFilter("status", FilterOp.NOT_IN, ZdbValue.ArrayVal(listOf(ZdbValue.Str("archived")))))
            )
        )
        assertEquals(listOf("/orgs/acme/items/i1"), notIn.data.map { it.path })

        // NOT_IN with empty list matches present fields only (i1, i2), NOT absent (i3)
        val notInEmpty = store.queryWithOverlay(
            QueryRequest(
                path = "/orgs/acme/items",
                filters = listOf(QueryFilter("status", FilterOp.NOT_IN, ZdbValue.ArrayVal(emptyList())))
            )
        )
        assertEquals(listOf("/orgs/acme/items/i1", "/orgs/acme/items/i2"), notInEmpty.data.map { it.path })

        // STARTS_WITH
        val starts = store.queryWithOverlay(
            QueryRequest(
                path = "/orgs/acme/items",
                filters = listOf(QueryFilter("name", FilterOp.STARTS_WITH, ZdbValue.Str("alpha-")))
            )
        )
        assertEquals(listOf("/orgs/acme/items/i1", "/orgs/acme/items/i2"), starts.data.map { it.path })

        // ARRAY_CONTAINS_ANY
        val anyTag = store.queryWithOverlay(
            QueryRequest(
                path = "/orgs/acme/items",
                filters = listOf(
                    QueryFilter(
                        "tags",
                        FilterOp.ARRAY_CONTAINS_ANY,
                        ZdbValue.ArrayVal(listOf(ZdbValue.Str("kotlin"), ZdbValue.Str("swift")))
                    )
                )
            )
        )
        assertEquals(listOf("/orgs/acme/items/i1", "/orgs/acme/items/i3"), anyTag.data.map { it.path })

        // ARRAY_CONTAINS_ANY with empty candidates -> false
        val anyEmpty = store.queryWithOverlay(
            QueryRequest(
                path = "/orgs/acme/items",
                filters = listOf(QueryFilter("tags", FilterOp.ARRAY_CONTAINS_ANY, ZdbValue.ArrayVal(emptyList())))
            )
        )
        assertTrue(anyEmpty.data.isEmpty())
    }

    // --- Mode 1: Hybrid RRF & BM25-only ---

    @Test
    fun mode1HybridRrfAndResponseScoresWireRoundTrip() {
        val vec = VectorQuery(field = "embedding", values = floatArrayOf(1.0f, 0.0f, -0.5f), metric = VectorMetric.COSINE, efSearch = 64)
        val hyb = HybridRrfSpec(
            bm25Only = false,
            rrfK = 60,
            bm25Weight = 1.5f,
            vectorWeight = 0.75f,
            bm25K1 = 1.4f,
            bm25B = 0.65f,
            bm25K = 100,
            vectorK = 120,
            candidateMultiplier = 6,
            ftMatchMode = FulltextMatchMode.ANY_TERM
        )
        val req = QueryRequest(
            path = "/orgs/acme/docs",
            fulltext = FulltextQuery(field = "body", query = "distributed consensus"),
            vector = vec,
            hybrid = hyb,
            limit = 10
        )
        val dec = ZdbWireCodec.decodeQueryReq(ZdbWireCodec.decodeFrame(ZdbWireCodec.encodeQueryReq(102L, req)).payload)
        assertEquals(req, dec)

        // BM25-only mode defaults vectorWeight to 0.0f
        val bm25Spec = HybridRrfSpec(bm25Only = true, ftMatchMode = FulltextMatchMode.ALL_TERMS)
        assertEquals(0.0f, bm25Spec.vectorWeight)
        val bm25Req = QueryRequest(
            path = "/orgs/acme/docs",
            fulltext = FulltextQuery(field = "body", query = "raft"),
            hybrid = bm25Spec,
            limit = 5
        )
        val decBm25 = ZdbWireCodec.decodeQueryReq(ZdbWireCodec.decodeFrame(ZdbWireCodec.encodeQueryReq(103L, bm25Req)).payload)
        assertEquals(bm25Req, decBm25)

        // Reserved config_flags bits (0xFC) must be rejected on decode
        val rawPayload = ZdbWireCodec.decodeFrame(ZdbWireCodec.encodeQueryReq(103L, bm25Req)).payload
        val corrupted = rawPayload.copyOf()
        // HybridRrfSpec is 32 bytes right after ext_flags (0x02): [ext_flags, cfg_flags, ...]
        val cfgOffset = corrupted.size - 32
        corrupted[cfgOffset] = (corrupted[cfgOffset].toInt() or 0x04).toByte()
        assertThrows(ZdbException::class.java) {
            ZdbWireCodec.decodeQueryReq(corrupted)
        }

        // QueryResp with distances (0x01) + scores & bm25Scores (0x02)
        val respWithBm25 = QueryResponse(
            snapshotRevision = 50L,
            databaseEpoch = 3L,
            count = 2L,
            items = emptyList(),
            nextPageCursor = null,
            includedRefs = emptyList(),
            distances = listOf(0.12f, 0.34f),
            scores = listOf(0.032f, 0.021f),
            bm25Scores = listOf(4.25f, 2.75f)
        )
        val parsed = ZdbWireCodec.parseResponseFrame(
            ZdbWireCodec.encodeQueryResp(102L, respWithBm25),
            MsgType.QUERY_RESP,
            ZdbWireCodec::decodeQueryResp
        )
        assertEquals(respWithBm25, parsed)

        // QueryResp with scores only (score_flags = 0x00)
        val respScoresOnly = QueryResponse(
            snapshotRevision = 51L,
            databaseEpoch = 3L,
            count = 1L,
            items = emptyList(),
            nextPageCursor = null,
            includedRefs = emptyList(),
            scores = listOf(0.045f)
        )
        val parsed2 = ZdbWireCodec.parseResponseFrame(
            ZdbWireCodec.encodeQueryResp(103L, respScoresOnly),
            MsgType.QUERY_RESP,
            ZdbWireCodec::decodeQueryResp
        )
        assertEquals(respScoresOnly, parsed2)
        assertTrue(parsed2.bm25Scores.isEmpty())
    }

    // --- Mode 2: Server-Side Aggregations ---

    @Test
    fun mode2AggregateSpecAndResultWireRoundTripWithAbsentVsNullKeys() {
        val aggSpec = AggregateSpec(
            groupBy = listOf("region", "tier"),
            aggs = listOf(
                AggExpr.count("total"),
                AggExpr.count("with_email", field = "email"),
                AggExpr.sum("revenue", field = "amount"),
                AggExpr.avg("avg_amount", field = "amount"),
                AggExpr.min("min_amount", field = "amount"),
                AggExpr.max("max_amount", field = "amount")
            ),
            groupLimit = 25,
            groupOrderBy = listOf(QueryOrderBy("revenue", SortDirection.DESC))
        )
        val req = QueryRequest(path = "/orgs/acme/orders", aggregate = aggSpec)
        val dec = ZdbWireCodec.decodeQueryReq(ZdbWireCodec.decodeFrame(ZdbWireCodec.encodeQueryReq(104L, req)).payload)
        assertEquals(req, dec)

        val ar = AggregateResult(
            aliases = listOf("total", "revenue"),
            groupBy = listOf("region", "tier"),
            groups = listOf(
                AggregateGroup(
                    key = mapOf("region" to ZdbValue.Str("eu")), // "tier" absent -> omitted!
                    values = mapOf("total" to ZdbValue.Int64(3L), "revenue" to ZdbValue.Float64(150.5))
                ),
                AggregateGroup(
                    key = mapOf("region" to ZdbValue.Str("us"), "tier" to ZdbValue.Null), // "tier" null -> preserved!
                    values = mapOf("total" to ZdbValue.Int64(2L), "revenue" to ZdbValue.Int64(90L))
                )
            )
        )
        val resp = QueryResponse(
            snapshotRevision = 77L,
            databaseEpoch = 4L,
            count = 2L,
            items = emptyList(),
            nextPageCursor = null,
            includedRefs = emptyList(),
            aggregateResult = ar
        )
        val decResp = ZdbWireCodec.parseResponseFrame(
            ZdbWireCodec.encodeQueryResp(104L, resp),
            MsgType.QUERY_RESP,
            ZdbWireCodec::decodeQueryResp
        )
        assertEquals(ar, decResp.aggregateResult)
        assertNull(decResp.aggregateResult!!.groups[0].key["tier"])
        assertEquals(ZdbValue.Null, decResp.aggregateResult!!.groups[1].key["tier"])

        // Empty groups (group_count == 0) still round-trips non-null AggregateResult
        val emptyAr = AggregateResult(aliases = listOf("total"), groupBy = listOf("region"), groups = emptyList())
        val emptyResp = QueryResponse(0L, 4L, 0L, emptyList(), null, emptyList(), aggregateResult = emptyAr)
        val decEmpty = ZdbWireCodec.parseResponseFrame(
            ZdbWireCodec.encodeQueryResp(105L, emptyResp),
            MsgType.QUERY_RESP,
            ZdbWireCodec::decodeQueryResp
        )
        assertEquals(emptyAr, decEmpty.aggregateResult)
    }

    // --- Mode 4: Geo / Spatial ---

    @Test
    fun mode4GeoWireRoundTripAndOfflineStoreHaversineBox() {
        val nearReq = QueryRequest(path = "/orgs/acme/places")
            .nearGeo("loc", 48.8566, 2.3522, 5_000.0)
        assertEquals(
            nearReq,
            ZdbWireCodec.decodeQueryReq(ZdbWireCodec.decodeFrame(ZdbWireCodec.encodeQueryReq(106L, nearReq)).payload)
        )

        val boxReq = QueryRequest(path = "/orgs/acme/places")
            .withinBox("loc", -20.0, 170.0, 20.0, -170.0)
        assertEquals(
            boxReq,
            ZdbWireCodec.decodeQueryReq(ZdbWireCodec.decodeFrame(ZdbWireCodec.encodeQueryReq(107L, boxReq)).payload)
        )

        val geoResp = QueryResponse(10L, 1L, 2L, emptyList(), null, emptyList(), geoDistances = listOf(120.5f, 840.25f))
        val decGeoResp = ZdbWireCodec.parseResponseFrame(
            ZdbWireCodec.encodeQueryResp(106L, geoResp),
            MsgType.QUERY_RESP,
            ZdbWireCodec::decodeQueryResp
        )
        assertEquals(geoResp, decGeoResp)

        // Haversine accuracy (matching core/partition/geo.zig)
        val parisLondon = OfflineStore.haversineMeters(48.8566, 2.3522, 51.5074, -0.1278)
        assertTrue(abs(parisLondon - 343_556.0) < 1_000.0)
        assertTrue(OfflineStore.haversineMeters(10.0, 180.0, 10.0, -180.0) < 1e-6)

        val store = OfflineStore()
        store.putRecords(
            listOf(
                RecordEnvelope(
                    "acme",
                    "/orgs/acme/places/louvre",
                    1L,
                    1L,
                    false,
                    ZdbValue.ObjectVal(
                        mapOf(
                            "name" to ZdbValue.Str("Louvre"),
                            "loc" to ZdbValue.ObjectVal(mapOf("lat" to ZdbValue.Float64(48.8606), "lng" to ZdbValue.Float64(2.3376)))
                        )
                    )
                ),
                RecordEnvelope(
                    "acme",
                    "/orgs/acme/places/eiffel",
                    2L,
                    1L,
                    false,
                    ZdbValue.ObjectVal(
                        mapOf(
                            "name" to ZdbValue.Str("Eiffel"),
                            "loc" to ZdbValue.ObjectVal(
                                mapOf(
                                    "type" to ZdbValue.Str("Point"),
                                    "coordinates" to ZdbValue.ArrayVal(listOf(ZdbValue.Float64(2.2945), ZdbValue.Float64(48.8584)))
                                )
                            )
                        )
                    )
                ),
                RecordEnvelope(
                    "acme",
                    "/orgs/acme/places/london",
                    3L,
                    1L,
                    false,
                    ZdbValue.ObjectVal(
                        mapOf(
                            "name" to ZdbValue.Str("London"),
                            "loc" to ZdbValue.ObjectVal(mapOf("lat" to ZdbValue.Float64(51.5074), "lon" to ZdbValue.Float64(-0.1278)))
                        )
                    )
                ),
                RecordEnvelope(
                    "acme",
                    "/orgs/acme/places/fiji",
                    4L,
                    1L,
                    false,
                    ZdbValue.ObjectVal(
                        mapOf(
                            "name" to ZdbValue.Str("Fiji"),
                            "loc" to ZdbValue.ObjectVal(mapOf("lat" to ZdbValue.Float64(-17.7134), "lng" to ZdbValue.Float64(178.0650)))
                        )
                    )
                ),
                RecordEnvelope(
                    "acme",
                    "/orgs/acme/places/samoa",
                    5L,
                    1L,
                    false,
                    ZdbValue.ObjectVal(
                        mapOf(
                            "name" to ZdbValue.Str("Samoa"),
                            "loc" to ZdbValue.ObjectVal(mapOf("lat" to ZdbValue.Float64(-13.7590), "lng" to ZdbValue.Float64(-172.1046)))
                        )
                    )
                )
            )
        )

        val nearOut = store.queryWithOverlay(
            QueryRequest(path = "/orgs/acme/places").nearGeo("loc", 48.8530, 2.3499, 5_000.0)
        )
        assertEquals(listOf("/orgs/acme/places/louvre", "/orgs/acme/places/eiffel"), nearOut.data.map { it.path })
        assertEquals(2, nearOut.geoDistances.size)
        assertTrue(nearOut.geoDistances[0] < nearOut.geoDistances[1])

        // Anti-meridian wrap box
        val wrapOut = store.queryWithOverlay(boxReq)
        assertEquals(listOf("/orgs/acme/places/fiji", "/orgs/acme/places/samoa"), wrapOut.data.map { it.path })
    }

    // --- Mode 5: Collection Group ---

    @Test
    fun mode5CollectionGroupWireRoundTripAndOfflineStore() {
        val cgReq = QueryRequest.collectionGroup("comments", minDepth = 4, maxDepth = 6)
        assertEquals("/", cgReq.path)
        assertEquals(
            cgReq,
            ZdbWireCodec.decodeQueryReq(ZdbWireCodec.decodeFrame(ZdbWireCodec.encodeQueryReq(108L, cgReq)).payload)
        )

        val scopedReq = QueryRequest.collectionGroup("comments", scopePrefix = "/orgs/acme")
        assertEquals("/orgs/acme", scopedReq.path)
        assertEquals(
            scopedReq,
            ZdbWireCodec.decodeQueryReq(ZdbWireCodec.decodeFrame(ZdbWireCodec.encodeQueryReq(109L, scopedReq)).payload)
        )

        val store = OfflineStore()
        store.putRecords(
            listOf(
                RecordEnvelope(
                    "acme",
                    "/orgs/acme/posts/p1/comments/c1",
                    1L,
                    1L,
                    false,
                    ZdbValue.ObjectVal(mapOf("author" to ZdbValue.Str("alice"), "likes" to ZdbValue.Int64(10L)))
                ),
                RecordEnvelope(
                    "beta",
                    "/orgs/beta/posts/p2/comments/c2",
                    2L,
                    1L,
                    false,
                    ZdbValue.ObjectVal(mapOf("author" to ZdbValue.Str("bob"), "likes" to ZdbValue.Int64(25L)))
                ),
                RecordEnvelope(
                    "acme",
                    "/orgs/acme/posts/p1",
                    3L,
                    1L,
                    false,
                    ZdbValue.ObjectVal(mapOf("title" to ZdbValue.Str("Not a comment")))
                ),
                RecordEnvelope(
                    "acme",
                    "/comments/root_c1",
                    4L,
                    1L,
                    false,
                    ZdbValue.ObjectVal(mapOf("author" to ZdbValue.Str("carol"), "likes" to ZdbValue.Int64(5L)))
                )
            )
        )

        val allComments = store.queryWithOverlay(QueryRequest.collectionGroup("comments"))
        assertEquals(
            listOf("/comments/root_c1", "/orgs/acme/posts/p1/comments/c1", "/orgs/beta/posts/p2/comments/c2"),
            allComments.data.map { it.path }
        )

        val acmeComments = store.queryWithOverlay(scopedReq)
        assertEquals(listOf("/orgs/acme/posts/p1/comments/c1"), acmeComments.data.map { it.path })

        val deepFiltered = store.queryWithOverlay(
            QueryRequest(
                path = "/",
                filters = listOf(QueryFilter("author", FilterOp.STARTS_WITH, ZdbValue.Str("b"))),
                collectionGroup = CollectionGroupSpec("comments", minDepth = 6, maxDepth = 6)
            )
        )
        assertEquals(listOf("/orgs/beta/posts/p2/comments/c2"), deepFiltered.data.map { it.path })
    }

    // --- Combined ext_flags & AdminIndexReq v3 ---

    @Test
    fun combinedExtFlagsAndRespExtFlagsAscendingBitOrder() {
        val req = QueryRequest(
            path = "/orgs/acme",
            fulltext = FulltextQuery("body", "hello"),
            vector = VectorQuery("emb", floatArrayOf(0.5f, 0.5f), VectorMetric.L2, 32, 1.5f),
            hybrid = HybridRrfSpec(rrfK = 40, bm25Weight = 1.0f, vectorWeight = 2.0f, ftMatchMode = FulltextMatchMode.ANY_TERM),
            aggregate = AggregateSpec(groupBy = listOf("cat"), aggs = listOf(AggExpr.count("n"))),
            geo = GeoQuery.near("loc", 37.7749, -122.4194, 1000.0),
            collectionGroup = CollectionGroupSpec("events", scopePrefix = "/orgs/acme", minDepth = 4, maxDepth = 8)
        )
        val dec = ZdbWireCodec.decodeQueryReq(ZdbWireCodec.decodeFrame(ZdbWireCodec.encodeQueryReq(200L, req)).payload)
        assertEquals(req, dec)

        val resp = QueryResponse(
            snapshotRevision = 99L,
            databaseEpoch = 5L,
            count = 1L,
            items = emptyList(),
            nextPageCursor = null,
            includedRefs = emptyList(),
            distances = listOf(0.1f),
            scores = listOf(0.9f),
            bm25Scores = listOf(3.2f),
            aggregateResult = AggregateResult(
                aliases = listOf("n"),
                groupBy = listOf("cat"),
                groups = listOf(AggregateGroup(mapOf("cat" to ZdbValue.Str("tech")), mapOf("n" to ZdbValue.Int64(4L))))
            ),
            geoDistances = listOf(250.0f)
        )
        val decResp = ZdbWireCodec.parseResponseFrame(
            ZdbWireCodec.encodeQueryResp(200L, resp),
            MsgType.QUERY_RESP,
            ZdbWireCodec::decodeQueryResp
        )
        assertEquals(resp, decResp)
    }

    @Test
    fun adminIndexReqV3TrailerGeoCollectionGroupAndVector() {
        val geoCgDef = IndexDef(
            id = 42,
            name = "idx_places_geo_cg",
            collectionPattern = "**/places/\$id",
            kind = IndexKind.GEO,
            state = IndexState.READY,
            fields = listOf(IndexFieldDef("loc", SortDirection.ASC)),
            geoCurve = 0,
            geoMinLevel = 4,
            geoMaxLevel = 20,
            collectionGroup = true
        )
        val frame = ZdbWireCodec.encodeAdminIndexReq(300L, AdminIndexAction.ADD, geoCgDef)
        val decodedFrame = ZdbWireCodec.decodeFrame(frame)
        assertEquals(MsgType.ADMIN_INDEX_REQ, decodedFrame.header.msgType)
        val payload = decodedFrame.payload
        assertArrayEquals(
            byteArrayOf(0x06, 0x00, 0x04, 0x14),
            payload.copyOfRange(payload.size - 4, payload.size)
        )
        val (action, decDef) = ZdbWireCodec.decodeAdminIndexReq(payload)
        assertEquals(AdminIndexAction.ADD.code, action)
        assertEquals(geoCgDef, decDef)

        val scalarCgDef = IndexDef(
            id = 43,
            name = "idx_comments_cg",
            collectionPattern = "**/comments/\$id",
            kind = IndexKind.SCALAR,
            state = IndexState.READY,
            fields = listOf(IndexFieldDef("createdAt", SortDirection.DESC)),
            collectionGroup = true
        )
        val payload2 = ZdbWireCodec.decodeFrame(ZdbWireCodec.encodeAdminIndexReq(301L, AdminIndexAction.ADD, scalarCgDef)).payload
        assertEquals(0x04.toByte(), payload2[payload2.size - 1])
        assertEquals(scalarCgDef, ZdbWireCodec.decodeAdminIndexReq(payload2).second)

        val vecDef = IndexDef(
            id = 44,
            name = "idx_emb",
            collectionPattern = "/orgs/\$org/docs/\$id",
            kind = IndexKind.VECTOR,
            state = IndexState.READY,
            fields = listOf(IndexFieldDef("emb", SortDirection.ASC)),
            vectorDimensions = 384,
            vectorMetric = VectorMetric.DOT,
            vectorM = 24,
            vectorEfConstruction = 150
        )
        val payload3 = ZdbWireCodec.decodeFrame(ZdbWireCodec.encodeAdminIndexReq(302L, AdminIndexAction.ADD, vecDef)).payload
        assertEquals(vecDef, ZdbWireCodec.decodeAdminIndexReq(payload3).second)
    }

    @Test
    fun zdbBuilderFluentApiForAllFiveQueryModes() {
        val store = OfflineStore()
        val transport = MockQueryModeTransport()
        val client = ZdbClient(transport = transport, store = store, online = true)

        val hybReq = client.at("/orgs/acme/docs")
            .where("status", "not-in", ZdbValue.ArrayVal(listOf(ZdbValue.Str("draft"))))
            .where("title", "startsWith", ZdbValue.Str("ZDB"))
            .fulltext("vector search", field = "body")
            .nearVector("emb", floatArrayOf(1.0f, 0.0f), metric = VectorMetric.COSINE)
            .hybrid(HybridRrfSpec(rrfK = 60, bm25Weight = 1.0f, vectorWeight = 1.0f, ftMatchMode = FulltextMatchMode.ANY_TERM))
            .limit(10)
            .buildRequest(exactGet = false)
        assertEquals(2, hybReq.filters.size)
        assertEquals(FilterOp.NOT_IN, hybReq.filters[0].op)
        assertEquals(FilterOp.STARTS_WITH, hybReq.filters[1].op)
        assertEquals(FulltextQuery("body", "vector search"), hybReq.fulltext)
        assertNotNull(hybReq.vector)
        assertEquals(FulltextMatchMode.ANY_TERM, hybReq.hybrid?.ftMatchMode)

        val aggReq = client.at("/orgs/acme/orders")
            .groupBy("region")
            .aggregate(AggExpr.count("n"), AggExpr.sum("total", field = "amount"))
            .groupOrderBy("total", "desc")
            .groupLimit(5)
            .buildRequest(exactGet = false)
        assertEquals(listOf("region"), aggReq.aggregate?.groupBy)
        assertEquals(2, aggReq.aggregate?.aggs?.size)
        assertEquals(5, aggReq.aggregate?.groupLimit)
        assertEquals(listOf(QueryOrderBy("total", SortDirection.DESC)), aggReq.aggregate?.groupOrderBy)

        val aggEnv = client.at("/orgs/acme/orders")
            .groupBy("region")
            .aggregate(AggExpr.count("n"))
            .executeAggregate()
        assertEquals(listOf("n"), aggEnv.data.aliases)
        assertEquals(1, aggEnv.data.groups.size)

        val cgBuilder: ZdbCollectionGroupBuilder = client.collectionGroup("places", scopePrefix = "/orgs/acme", minDepth = 4, maxDepth = 6)
        val cgGeoReq = cgBuilder
            .nearGeo("loc", 48.8566, 2.3522, 2_000.0)
            .buildRequest(exactGet = false)
        assertEquals("/orgs/acme", cgGeoReq.path)
        assertEquals("places", cgGeoReq.collectionGroup?.collectionId)
        assertEquals(GeoQueryKind.NEAR, cgGeoReq.geo?.kind)
    }

    @Test
    fun goldenFrameWireParityAndNanDistanceNormalization() {
        fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it.toInt() and 0xff) }

        val hybridFrame = ZdbWireCodec.encodeQueryReq(
            42L,
            QueryRequest(
                path = "/docs",
                fulltext = FulltextQuery(field = "body", query = "zig"),
                vector = VectorQuery(field = "emb", values = floatArrayOf(1.0f, 0.0f), metric = VectorMetric.COSINE),
                hybrid = HybridRrfSpec(),
                limit = 5
            )
        )
        assertEquals(
            "445a0103000000002a00000065000000050000002f646f637388000000000000000005000000000000000000000004000000626f6479030000007a69670303000000656d6200000000020000000000803f00000000003c0000000000803f0000803f9a99993f0000403f0000000000000000040000",
            hybridFrame.toHex()
        )

        val aggFrame = ZdbWireCodec.encodeQueryReq(
            43L,
            QueryRequest(
                path = "/orders",
                aggregate = AggregateSpec(
                    groupBy = listOf("dept"),
                    aggs = listOf(AggExpr.count("cnt"), AggExpr.sum("sum_amt", field = "amount")),
                    groupLimit = 10,
                    groupOrderBy = listOf(QueryOrderBy("sum_amt", SortDirection.DESC))
                )
            )
        )
        assertEquals(
            "445a0103000000002b00000062000000070000002f6f72646572730000000000000000000000000000000000040100000004000000646570740200000003000000636e7400000700000073756d5f616d74010106000000616d6f756e74010a000000010000000700000073756d5f616d7401",
            aggFrame.toHex()
        )

        val geoFrame = ZdbWireCodec.encodeQueryReq(
            44L,
            QueryRequest(
                path = "/places",
                geo = GeoQuery.near("loc", 48.5, 2.25, 1000.0),
                limit = 10
            )
        )
        assertEquals(
            "445a0103000000002c00000041000000070000002f706c616365730800000000000000000a000000000000000000000008030000006c6f6300000000000040484000000000000002400000000000408f40",
            geoFrame.toHex()
        )

        val cgFrame = ZdbWireCodec.encodeQueryReq(
            45L,
            QueryRequest(
                path = "/orgs/acme",
                collectionGroup = CollectionGroupSpec("comments", scopePrefix = "/orgs/acme", minDepth = 4, maxDepth = 6)
            )
        )
        assertEquals(
            "445a0103000000002d000000400000000a0000002f6f7267732f61636d6500000000000000000000000000000000001008000000636f6d6d656e7473010a0000002f6f7267732f61636d650104000600",
            cgFrame.toHex()
        )

        // NaN vector distance normalization helper preserves array alignment
        val nanResp = QueryResponse(
            snapshotRevision = 1L,
            databaseEpoch = 1L,
            count = 2L,
            items = emptyList(),
            nextPageCursor = null,
            includedRefs = emptyList(),
            distances = listOf(0.25f, Float.NaN)
        )
        val decNan = ZdbWireCodec.parseResponseFrame(
            ZdbWireCodec.encodeQueryResp(46L, nanResp),
            MsgType.QUERY_RESP,
            ZdbWireCodec::decodeQueryResp
        )
        assertEquals(2, decNan.distances.size)
        assertEquals(0.25f, decNan.distances[0])
        assertTrue(decNan.distances[1].isNaN())
        assertEquals(listOf(0.25f, null), decNan.normalizedDistances)
        assertEquals(0.25f, decNan.finiteDistanceAt(0))
        assertNull(decNan.finiteDistanceAt(1))
    }

    @Test
    fun wireRangeValidationOfflineRejectionsPendingOverlaysAndWatchGuards() {
        // 1. Integer range validations
        assertThrows(ZdbException::class.java) { CollectionGroupSpec("comments", minDepth = 1).validate() }
        assertThrows(ZdbException::class.java) { CollectionGroupSpec("comments", maxDepth = 33).validate() }
        assertThrows(ZdbException::class.java) { HybridRrfSpec(rrfK = 0).validate() }
        assertThrows(ZdbException::class.java) { HybridRrfSpec(rrfK = 10_001).validate() }
        assertThrows(ZdbException::class.java) { HybridRrfSpec(candidateMultiplier = 0).validate() }
        assertThrows(ZdbException::class.java) { HybridRrfSpec(candidateMultiplier = 17).validate() }
        assertThrows(ZdbException::class.java) { HybridRrfSpec(bm25K = 1_001).validate() }
        assertThrows(ZdbException::class.java) { AggregateSpec(aggs = listOf(AggExpr.count("n")), groupLimit = 0).validate() }

        // 2. OfflineStore.queryWithOverlay rejects hybrid / vector / aggregate
        val store = OfflineStore()
        assertThrows(ZdbException::class.java) {
            store.queryWithOverlay(QueryRequest(path = "/docs", hybrid = HybridRrfSpec()))
        }
        assertThrows(ZdbException::class.java) {
            store.queryWithOverlay(QueryRequest(path = "/docs", vector = VectorQuery("emb", floatArrayOf(1.0f))))
        }
        assertThrows(ZdbException::class.java) {
            store.queryWithOverlay(QueryRequest(path = "/orders", aggregate = AggregateSpec(aggs = listOf(AggExpr.count("n")))))
        }

        // 3. Pending-write overlay:
        //    - Hybrid query preserves server items/ranking/scores/distances
        //    - Geo query recomputes aligned geoDistances over overlaid items
        val serverDocA = RecordEnvelope(
            partitionId = "acme",
            path = "/orgs/acme/docs/a",
            revision = 1L,
            generation = 1L,
            deleted = false,
            payload = ZdbValue.ObjectVal(mapOf("title" to ZdbValue.Str("Second")))
        )
        val serverDocB = RecordEnvelope(
            partitionId = "acme",
            path = "/orgs/acme/docs/b",
            revision = 2L,
            generation = 1L,
            deleted = false,
            payload = ZdbValue.ObjectVal(mapOf("title" to ZdbValue.Str("First")))
        )
        val serverPlaceFar = RecordEnvelope(
            partitionId = "acme",
            path = "/orgs/acme/places/far",
            revision = 1L,
            generation = 1L,
            deleted = false,
            payload = ZdbValue.ObjectVal(
                mapOf("loc" to ZdbValue.ObjectVal(mapOf("lat" to ZdbValue.Float64(0.0), "lng" to ZdbValue.Float64(0.004))))
            )
        )
        val overlayTransport = OverlayAwareMockTransport(
            hybridItems = listOf(serverDocB, serverDocA),
            hybridScores = listOf(0.92f, 0.41f),
            hybridBm25 = listOf(4.2f, 1.5f),
            hybridDistances = listOf(0.1f, Float.NaN),
            geoItems = listOf(serverPlaceFar),
            geoDistances = listOf(444.8f)
        )
        val client = ZdbClient(transport = overlayTransport, store = store, online = true)

        store.enqueueMutation(
            PendingMutation(
                clientId = "c1",
                mutationId = "m-doc",
                op = MutationOp.SET,
                path = "/orgs/acme/docs/local_only",
                payload = ZdbValue.ObjectVal(mapOf("title" to ZdbValue.Str("Local")))
            )
        )
        store.enqueueMutation(
            PendingMutation(
                clientId = "c1",
                mutationId = "m-geo",
                op = MutationOp.SET,
                path = "/orgs/acme/places/origin",
                payload = ZdbValue.ObjectVal(
                    mapOf("loc" to ZdbValue.ObjectVal(mapOf("lat" to ZdbValue.Float64(0.0), "lng" to ZdbValue.Float64(0.0))))
                )
            )
        )

        val hybEnv = client.at("/orgs/acme/docs")
            .fulltext("first", field = "title")
            .nearVector("emb", floatArrayOf(1.0f, 0.0f))
            .hybrid(HybridRrfSpec())
            .list()
        assertEquals(listOf("/orgs/acme/docs/b", "/orgs/acme/docs/a"), hybEnv.data.map { it.path })
        assertEquals(listOf(0.92f, 0.41f), hybEnv.scores)
        assertEquals(listOf(4.2f, 1.5f), hybEnv.bm25Scores)
        assertEquals(listOf(0.1f, null), hybEnv.normalizedDistances)

        val geoEnv = client.at("/orgs/acme/places")
            .nearGeo("loc", 0.0, 0.0, 1_000.0)
            .list()
        assertEquals(listOf("/orgs/acme/places/origin", "/orgs/acme/places/far"), geoEnv.data.map { it.path })
        assertEquals(2, geoEnv.geoDistances.size)
        assertTrue(geoEnv.geoDistances[0] < 1.0f)
        assertTrue(geoEnv.geoDistances[1] > 400.0f)

        // 4. watch() rejects hybrid / vector / aggregate / geo / collectionGroup
        assertThrows(ZdbException::class.java) {
            client.at("/orgs/acme/docs").fulltext("zig", field = "body").hybrid().watch {}
        }
        assertThrows(ZdbException::class.java) {
            client.at("/orgs/acme/docs").nearVector("emb", floatArrayOf(1.0f, 0.0f)).watch {}
        }
        assertThrows(ZdbException::class.java) {
            client.at("/orgs/acme/orders").aggregate(AggExpr.count("n")).watch {}
        }
        assertThrows(ZdbException::class.java) {
            client.at("/orgs/acme/places").nearGeo("loc", 0.0, 0.0, 100.0).watch {}
        }
        assertThrows(ZdbException::class.java) {
            client.at("/").collectionGroup("comments").watch {}
        }
    }

    @Test
    fun tour2ParityGuardsAdminV3PageCursorCountFulltextGeoPrecisionAndLevels() {
        // 1. H7: ZdbBuilder rejects every mutation method in collectionGroup mode
        val store0 = OfflineStore()
        val transport0 = MockQueryModeTransport()
        val client0 = ZdbClient(transport0, store0, online = false)
        val cgBuilder = client0.at("/").collectionGroup("comments")
        assertThrows(ZdbException::class.java) { cgBuilder.set(ZdbValue.ObjectVal(mapOf("a" to ZdbValue.Int64(1L)))) }
        assertThrows(ZdbException::class.java) { cgBuilder.patch(mapOf("a" to ZdbValue.Int64(2L))) }
        assertThrows(ZdbException::class.java) { cgBuilder.increment(1L) }
        assertThrows(ZdbException::class.java) { cgBuilder.increment(1.5) }
        assertThrows(ZdbException::class.java) { cgBuilder.compareAndSet(1L, 1L, ZdbValue.ObjectVal(emptyMap())) }
        assertThrows(ZdbException::class.java) { cgBuilder.delete() }
        assertThrows(ZdbException::class.java) { cgBuilder.transaction("p1", emptyList()) }
        assertThrows(ZdbException::class.java) { cgBuilder.watch {} }

        // 2. L3: Geo index level validation (reject 0, 31, 260, min > max)
        for ((minL, maxL) in listOf(0 to 20, 4 to 31, 4 to 260, 20 to 4)) {
            val badGeo = IndexDef(
                id = 0,
                name = "bad_geo",
                collectionPattern = "/places/\$id",
                kind = IndexKind.GEO,
                state = IndexState.READY,
                fields = listOf(IndexFieldDef("loc", SortDirection.ASC)),
                geoCurve = 0,
                geoMinLevel = minL,
                geoMaxLevel = maxL
            )
            assertThrows(ZdbException::class.java) {
                ZdbWireCodec.encodeAdminIndexReq(1L, AdminIndexAction.ADD, badGeo)
            }
        }

        // 3. M9: AdminIndexResp trailing v3 extension (ext_version == 0x01) round-trip
        val v3Defs = listOf(
            IndexDef(
                id = 10,
                name = "idx_vec",
                collectionPattern = "/docs/\$id",
                kind = IndexKind.VECTOR,
                state = IndexState.READY,
                fields = listOf(IndexFieldDef("emb", SortDirection.ASC)),
                vectorDimensions = 128,
                vectorMetric = VectorMetric.DOT,
                vectorM = 24,
                vectorEfConstruction = 200,
                collectionGroup = false
            ),
            IndexDef(
                id = 11,
                name = "idx_geo_cg",
                collectionPattern = "**/places/\$id",
                kind = IndexKind.GEO,
                state = IndexState.READY,
                fields = listOf(IndexFieldDef("loc", SortDirection.ASC)),
                geoCurve = 0,
                geoMinLevel = 5,
                geoMaxLevel = 18,
                collectionGroup = true
            ),
            IndexDef(
                id = 12,
                name = "idx_scalar",
                collectionPattern = "/users/\$id",
                kind = IndexKind.SCALAR,
                state = IndexState.READY,
                fields = listOf(IndexFieldDef("age", SortDirection.DESC)),
                collectionGroup = false
            )
        )
        val respFrame = ZdbWireCodec.encodeAdminIndexResp(77L, v3Defs)
        val respPayload = ZdbWireCodec.decodeFrame(respFrame).payload
        val decodedDefs = ZdbWireCodec.decodeAdminIndexResp(respPayload)
        assertEquals(v3Defs, decodedDefs)

        // 4. M14 & L1: OfflineStore fulltext exact token matching ("car" MUST NOT match "cart", empty -> empty)
        val ftStore = OfflineStore()
        ftStore.putRecords(
            listOf(
                RecordEnvelope("docs", "/docs/d1", 1L, 1L, false, ZdbValue.ObjectVal(mapOf("body" to ZdbValue.Str("red cart")))),
                RecordEnvelope("docs", "/docs/d2", 2L, 1L, false, ZdbValue.ObjectVal(mapOf("body" to ZdbValue.Str("red car")))),
                RecordEnvelope("docs", "/docs/d3", 3L, 1L, false, ZdbValue.ObjectVal(mapOf("body" to ZdbValue.Str("Café au lait"))))
            ),
            databaseEpoch = 1L
        )
        val ftCar = ftStore.queryWithOverlay(QueryRequest(path = "/docs", fulltext = FulltextQuery(field = "body", query = "car")))
        assertEquals(listOf("/docs/d2"), ftCar.data.map { it.path })
        val ftCafe = ftStore.queryWithOverlay(QueryRequest(path = "/docs", fulltext = FulltextQuery(field = "body", query = "café")))
        assertEquals(listOf("/docs/d3"), ftCafe.data.map { it.path })
        val ftEmpty = ftStore.queryWithOverlay(QueryRequest(path = "/docs", fulltext = FulltextQuery(field = "body", query = "   ")))
        assertTrue(ftEmpty.data.isEmpty())

        // 5. M12 + L2: Offline pageCursor (geo f64 precision) & M13 count before limit + incomplete cache server count preservation
        val pStore = OfflineStore()
        pStore.putRecords(
            listOf(
                RecordEnvelope("places", "/places/z_closer", 1L, 1L, false, ZdbValue.ObjectVal(mapOf("rank" to ZdbValue.Int64(1L), "loc" to ZdbValue.ObjectVal(mapOf("lat" to ZdbValue.Float64(1.00000000), "lng" to ZdbValue.Float64(0.0)))))),
                RecordEnvelope("places", "/places/a_farther", 2L, 1L, false, ZdbValue.ObjectVal(mapOf("rank" to ZdbValue.Int64(2L), "loc" to ZdbValue.ObjectVal(mapOf("lat" to ZdbValue.Float64(1.00000004), "lng" to ZdbValue.Float64(0.0)))))),
                RecordEnvelope("places", "/places/m_third", 3L, 1L, false, ZdbValue.ObjectVal(mapOf("rank" to ZdbValue.Int64(3L), "loc" to ZdbValue.ObjectVal(mapOf("lat" to ZdbValue.Float64(1.00100000), "lng" to ZdbValue.Float64(0.0))))))
            ),
            databaseEpoch = 1L
        )
        val d1 = OfflineStore.haversineMeters(0.0, 0.0, 1.00000000, 0.0)
        val d2 = OfflineStore.haversineMeters(0.0, 0.0, 1.00000004, 0.0)
        assertTrue(d1 < d2)
        assertEquals(d1.toFloat(), d2.toFloat())

        val geoPage1 = pStore.queryWithOverlay(
            QueryRequest(
                path = "/places",
                geo = GeoQuery.near("loc", 0.0, 0.0, 200_000.0),
                limit = 1
            )
        )
        assertEquals(listOf("/places/z_closer"), geoPage1.data.map { it.path })
        assertNotNull(geoPage1.nextPageCursor)

        val geoPage2 = pStore.queryWithOverlay(
            QueryRequest(
                path = "/places",
                geo = GeoQuery.near("loc", 0.0, 0.0, 200_000.0),
                limit = 1,
                pageCursor = geoPage1.nextPageCursor
            )
        )
        assertEquals(listOf("/places/a_farther"), geoPage2.data.map { it.path })
        assertNotNull(geoPage2.nextPageCursor)

        val geoPage3 = pStore.queryWithOverlay(
            QueryRequest(
                path = "/places",
                geo = GeoQuery.near("loc", 0.0, 0.0, 200_000.0),
                limit = 1,
                pageCursor = geoPage2.nextPageCursor
            )
        )
        assertEquals(listOf("/places/m_third"), geoPage3.data.map { it.path })
        assertNull(geoPage3.nextPageCursor)

        // M13: Offline count BEFORE limit truncation
        val countTransport = CountMockTransport(serverCount = 50L)
        val offlineClient = ZdbClient(countTransport, pStore, online = false)
        val offCount = offlineClient.at("/places").limit(1).count()
        assertEquals(3L, offCount.data)

        // M13: Online count with incomplete local cache + pending write MUST preserve authoritative server count (50L)
        offlineClient.at("/places/pending1").set(ZdbValue.ObjectVal(mapOf("rank" to ZdbValue.Int64(99L))))
        offlineClient.isOnline = true
        val onCountIncomplete = offlineClient.at("/places").count()
        assertEquals(50L, onCountIncomplete.data)
    }

    @Test
    fun tour3ZigIdenticalFulltextTokenizerAndOfflinePageCursorGuard() {
        // 1. Opus #8 / Astra M6: Server-identical UTF-8 byte tokenizer parity with core/partition/fulltext.zig
        // "CAFÉ": ASCII C,A,F fold to c,a,f; non-ASCII É (0xC3 0x89) stays untouched!
        val cafeTokens = OfflineStore.tokenizeFulltext("CAFÉ")
        assertEquals(1, cafeTokens.size)
        assertArrayEquals(
            byteArrayOf(0x63, 0x61, 0x66, 0xC3.toByte(), 0x89.toByte()),
            cafeTokens[0]
        )
        assertTrue(
            OfflineStore.matchesFulltext(
                ZdbValue.ObjectVal(mapOf("body" to ZdbValue.Str("CAFÉ"))),
                FulltextQuery("body", "cafÉ")
            )
        )
        assertFalse(
            OfflineStore.matchesFulltext(
                ZdbValue.ObjectVal(mapOf("body" to ZdbValue.Str("CAFÉ"))),
                FulltextQuery("body", "café")
            )
        )

        // Smart apostrophe U+2019 (UTF-8 0xE2 0x80 0x99 >= 0x80) stays 1 token; ASCII apostrophe splits into ["don", "t"]
        val smartTokens = OfflineStore.tokenizeFulltext("don\u2019t")
        assertEquals(1, smartTokens.size)
        assertArrayEquals("don\u2019t".toByteArray(StandardCharsets.UTF_8), smartTokens[0])
        assertTrue(
            OfflineStore.matchesFulltext(
                ZdbValue.ObjectVal(mapOf("body" to ZdbValue.Str("don\u2019t"))),
                FulltextQuery("body", "don\u2019t")
            )
        )
        assertFalse(
            OfflineStore.matchesFulltext(
                ZdbValue.ObjectVal(mapOf("body" to ZdbValue.Str("don\u2019t"))),
                FulltextQuery("body", "don")
            )
        )

        val asciiTokens = OfflineStore.tokenizeFulltext("don't")
        assertEquals(2, asciiTokens.size)
        assertArrayEquals("don".toByteArray(StandardCharsets.UTF_8), asciiTokens[0])
        assertArrayEquals("t".toByteArray(StandardCharsets.UTF_8), asciiTokens[1])
        assertTrue(
            OfflineStore.matchesFulltext(
                ZdbValue.ObjectVal(mapOf("body" to ZdbValue.Str("don't"))),
                FulltextQuery("body", "don t")
            )
        )

        // "car" vs "cart"
        assertFalse(
            OfflineStore.matchesFulltext(
                ZdbValue.ObjectVal(mapOf("body" to ZdbValue.Str("cart"))),
                FulltextQuery("body", "car")
            )
        )
        assertTrue(
            OfflineStore.matchesFulltext(
                ZdbValue.ObjectVal(mapOf("body" to ZdbValue.Str("car"))),
                FulltextQuery("body", "car")
            )
        )

        // 150-byte token truncated to 128 bytes
        val long150 = "A".repeat(150)
        val longTokens = OfflineStore.tokenizeFulltext(long150)
        assertEquals(1, longTokens.size)
        assertEquals(128, longTokens[0].size)
        assertArrayEquals("a".repeat(128).toByteArray(StandardCharsets.UTF_8), longTokens[0])
        assertTrue(
            OfflineStore.matchesFulltext(
                ZdbValue.ObjectVal(mapOf("body" to ZdbValue.Str(long150))),
                FulltextQuery("body", "a".repeat(128))
            )
        )

        // 2. Opus #9 / Astra M5: Offline pageCursor works offline and throws INVALID_ARGUMENT on online dispatch
        val store = OfflineStore()
        store.putRecords(
            listOf(
                RecordEnvelope("notes", "/notes/n1", 1L, 1L, false, ZdbValue.ObjectVal(mapOf("rank" to ZdbValue.Int64(1L)))),
                RecordEnvelope("notes", "/notes/n2", 2L, 1L, false, ZdbValue.ObjectVal(mapOf("rank" to ZdbValue.Int64(2L))))
            ),
            databaseEpoch = 1L
        )
        val countingTransport = CountingCursorMockTransport()
        val client = ZdbClient(countingTransport, store, online = false)

        val page1 = client.at("/notes").orderBy("rank", SortDirection.ASC).limit(1).list()
        assertEquals(listOf("/notes/n1"), page1.data.map { it.path })
        val offlineCursor = requireNotNull(page1.nextPageCursor)
        assertEquals(0L, offlineCursor.queryHash)

        // Offline continuation succeeds seamlessly
        val page2 = client.at("/notes").orderBy("rank", SortDirection.ASC).limit(1).cursor(offlineCursor).list()
        assertEquals(listOf("/notes/n2"), page2.data.map { it.path })
        assertNull(page2.nextPageCursor)

        // Reconnect: passing offline cursor to online query/count/explain throws INVALID_ARGUMENT without hitting transport
        client.isOnline = true
        val listEx = assertThrows(ZdbException::class.java) {
            client.at("/notes").orderBy("rank", SortDirection.ASC).limit(1).cursor(offlineCursor).list()
        }
        assertEquals(ZdbStatus.INVALID_ARGUMENT, listEx.status)
        assertTrue(listEx.message!!.contains("offline-generated pageCursor cannot be resumed on server; restart pagination"))

        val countEx = assertThrows(ZdbException::class.java) {
            client.at("/notes").cursor(offlineCursor).count()
        }
        assertEquals(ZdbStatus.INVALID_ARGUMENT, countEx.status)

        val explainEx = assertThrows(ZdbException::class.java) {
            client.at("/notes").cursor(offlineCursor).explain()
        }
        assertEquals(ZdbStatus.INVALID_ARGUMENT, explainEx.status)
        assertEquals(0, countingTransport.queryCalls)
        assertEquals(0, countingTransport.explainCalls)
    }

    @Test
    fun tour4CompleteCoverageCountOverlayAndOfflineCursorWatchGuards() {
        // 1. Astra HIGH: Stale/uncovered cache has doc A, server count is 1 (actually doc B),
        // pending SET B -> MUST NOT return 2 with complete=true; MUST return 1 with source=SERVER, complete=false, pendingWrites=true!
        val store = OfflineStore()
        store.putRecord(
            RecordEnvelope("items", "/items/a", 10L, 1L, false, ZdbValue.ObjectVal(mapOf("status" to ZdbValue.Str("active")))),
            databaseEpoch = 1L
        )
        val covTransport = CoverageCountMockTransport(
            serverCount = 1L,
            snapshotRevision = 10L,
            listItems = listOf(
                RecordEnvelope("items", "/items/a", 10L, 1L, false, ZdbValue.ObjectVal(mapOf("status" to ZdbValue.Str("active"))))
            )
        )
        val client = ZdbClient(covTransport, store, online = false)
        client.at("/items/b").set(ZdbValue.ObjectVal(mapOf("status" to ZdbValue.Str("active"))))
        client.isOnline = true

        val staleUncovered = client.at("/items").where("status", FilterOp.EQ, ZdbValue.Str("active")).count()
        assertEquals(1L, staleUncovered.data)
        assertEquals(ResultSource.SERVER, staleUncovered.source)
        assertFalse(staleUncovered.complete)
        assertTrue(staleUncovered.pendingWrites)

        // Complete baseline synced via full un-truncated list() -> count() overlays pending write with source=CACHE, complete=true, pendingWrites=true!
        client.at("/items").where("status", FilterOp.EQ, ZdbValue.Str("active")).list()
        val completeOverlaid = client.at("/items").where("status", FilterOp.EQ, ZdbValue.Str("active")).count()
        assertEquals(2L, completeOverlaid.data)
        assertEquals(ResultSource.CACHE, completeOverlaid.source)
        assertTrue(completeOverlaid.complete)
        assertTrue(completeOverlaid.pendingWrites)

        // Projected query MUST NOT overwrite existing cached full records or mark coverage complete!
        val projectedClient = ZdbClient(
            CoverageCountMockTransport(
                serverCount = 1L,
                snapshotRevision = 15L,
                listItems = listOf(
                    RecordEnvelope(
                        "items",
                        "/items/a",
                        15L,
                        1L,
                        false,
                        ZdbValue.ObjectVal(mapOf("onlyTitle" to ZdbValue.Str("partial")))
                    )
                )
            ),
            store,
            online = true
        )
        projectedClient.at("/items").select("onlyTitle").list()
        assertEquals(
            ZdbValue.ObjectVal(mapOf("status" to ZdbValue.Str("active"))),
            store.cachedRecord("/items/a")?.payload
        )
        assertFalse(store.hasCompleteCoverage(QueryRequest(path = "/items")))

        // completedCoverageKeys MUST cap at 256 entries, evicting oldest entry on 257th insert!
        val capStore = OfflineStore()
        for (i in 0 until 257) {
            capStore.markQueryCoverageComplete(
                req = QueryRequest(path = "/cap_$i"),
                snapshotRevision = 1L
            )
        }
        assertFalse(capStore.hasCompleteCoverage(QueryRequest(path = "/cap_0")))
        assertTrue(capStore.hasCompleteCoverage(QueryRequest(path = "/cap_1")))
        assertTrue(capStore.hasCompleteCoverage(QueryRequest(path = "/cap_256")))

        // Stale complete baseline: server advances snapshotRevision (10L -> 20L, e.g. deleted A and inserted B, count still 1L)
        // -> MUST preserve authoritative 1L with source=SERVER, complete=false, pendingWrites=true!
        covTransport.snapshotRevision = 20L
        val staleRevision = client.at("/items").where("status", FilterOp.EQ, ZdbValue.Str("active")).count()
        assertEquals(1L, staleRevision.data)
        assertEquals(ResultSource.SERVER, staleRevision.source)
        assertFalse(staleRevision.complete)
        assertTrue(staleRevision.pendingWrites)

        // 2. Astra MEDIUM / Opus L2: Continuing offline from a server cursor with nonzero queryHash
        // MUST emit queryHash == 0L, and watch/resync paths MUST reject queryHash == 0L without reaching transport!
        val curStore = OfflineStore()
        curStore.putRecords(
            listOf(
                RecordEnvelope("notes", "/notes/n1", 1L, 1L, false, ZdbValue.ObjectVal(mapOf("rank" to ZdbValue.Int64(1L)))),
                RecordEnvelope("notes", "/notes/n2", 2L, 1L, false, ZdbValue.ObjectVal(mapOf("rank" to ZdbValue.Int64(2L)))),
                RecordEnvelope("notes", "/notes/n3", 3L, 1L, false, ZdbValue.ObjectVal(mapOf("rank" to ZdbValue.Int64(3L))))
            ),
            databaseEpoch = 1L
        )
        val watchTransport = CountingCursorMockTransport()
        val watchClient = ZdbClient(watchTransport, curStore, online = false)

        val serverCursor = PageCursor(
            databaseEpoch = 1L,
            queryHash = 0xdeadbeefL,
            securityVersion = 1L,
            snapshotRevision = 10L,
            lastSortTuple = listOf(ZdbValue.Int64(1L)),
            lastPath = "/notes/n1"
        )
        val offPage = watchClient.at("/notes").orderBy("rank", SortDirection.ASC).limit(1).cursor(serverCursor).list()
        assertEquals(listOf("/notes/n2"), offPage.data.map { it.path })
        val offlineCursor = requireNotNull(offPage.nextPageCursor)
        assertEquals(0L, offlineCursor.queryHash)

        // Register BOTH an offline-cursor watcher (queryHash == 0L) AND a healthy sibling watcher while offline
        val unsubOfflineCursor = watchClient.at("/notes").orderBy("rank", SortDirection.ASC).limit(1).cursor(offlineCursor).watch {}
        val unsubHealthy = watchClient.at("/notes").orderBy("rank", SortDirection.ASC).watch {}

        // Going online: direct watch() with offlineCursor MUST throw INVALID_ARGUMENT without hitting transport
        watchClient.isOnline = true
        val watchInitEx = assertThrows(ZdbException::class.java) {
            watchClient.at("/notes").orderBy("rank", SortDirection.ASC).limit(1).cursor(offlineCursor).watch {}
        }
        assertEquals(ZdbStatus.INVALID_ARGUMENT, watchInitEx.status)
        assertEquals(0, watchTransport.queryCalls)

        // Reconnect CURSOR_EXPIRED resync path MUST skip the queryHash == 0L watcher without calling transport
        // AND still complete reconnect() + resync healthy sibling watchers cleanly!
        watchTransport.expirePullOnce = true
        watchClient.reconnect(partitions = listOf("notes"))
        assertEquals(0, watchTransport.watcherCursorQueryCalls)
        assertTrue(watchTransport.healthyCollectionQueryCalls >= 1)
        unsubOfflineCursor()
        unsubHealthy()
    }

    private class CoverageCountMockTransport(
        var serverCount: Long,
        var snapshotRevision: Long,
        private val listItems: List<RecordEnvelope>
    ) : ZdbTransport {
        override val defaultClientId: String = "mock-cov-count"
        override fun nextMutationId(): String = "mc-cov-1"
        override fun authenticate(token: String): AuthResp = AuthResp(true, "tester", 1L)
        override fun executeQuery(req: QueryRequest): QueryResponse {
            return if (req.countOnly) {
                QueryResponse(snapshotRevision, 1L, serverCount, emptyList(), null, emptyList())
            } else {
                QueryResponse(snapshotRevision, 1L, listItems.size.toLong(), listItems, null, emptyList())
            }
        }
        override fun executeExplain(req: QueryRequest): ExplainReport =
            ExplainReport(0, null, "", 0L, 0L, 0L, 0L, 0L)
        override fun executeMutate(env: MutationEnvelope): MutationReceipt =
            MutationReceipt(1L, 1L, ZdbStatus.OK, ZdbValue.Absent)
        override fun executeTx(tx: TxRequest): MutationReceipt =
            MutationReceipt(1L, 1L, ZdbStatus.OK, ZdbValue.Absent)
        override fun pullChanges(partitionId: String, afterRevision: Long): SyncPullResp =
            SyncPullResp(1L, snapshotRevision, 0L, 1L, emptyList())
        override fun close() {}
    }

    private class CountingCursorMockTransport : ZdbTransport {
        var queryCalls: Int = 0
        var watcherCursorQueryCalls: Int = 0
        var healthyCollectionQueryCalls: Int = 0
        var explainCalls: Int = 0
        var expirePullOnce: Boolean = false
        override val defaultClientId: String = "mock-cursor"
        override fun nextMutationId(): String = "mc-cur-1"
        override fun authenticate(token: String): AuthResp = AuthResp(true, "tester", 1L)
        override fun executeQuery(req: QueryRequest): QueryResponse {
            queryCalls += 1
            if (req.pageCursor != null) {
                watcherCursorQueryCalls += 1
            } else if (!req.exactGet && req.path == "/notes") {
                healthyCollectionQueryCalls += 1
            }
            return QueryResponse(10L, 1L, 0L, emptyList(), null, emptyList())
        }
        override fun executeExplain(req: QueryRequest): ExplainReport {
            explainCalls += 1
            return ExplainReport(0, null, "", 0L, 0L, 0L, 0L, 0L)
        }
        override fun executeMutate(env: MutationEnvelope): MutationReceipt =
            MutationReceipt(1L, 1L, ZdbStatus.OK, ZdbValue.Absent)
        override fun executeTx(tx: TxRequest): MutationReceipt =
            MutationReceipt(1L, 1L, ZdbStatus.OK, ZdbValue.Absent)
        override fun pullChanges(partitionId: String, afterRevision: Long): SyncPullResp {
            if (expirePullOnce) {
                expirePullOnce = false
                throw ZdbException(ZdbStatus.CURSOR_EXPIRED, "cursor expired")
            }
            return SyncPullResp(1L, 1L, 0L, 1L, emptyList())
        }
        override fun close() {}
    }

    private class CountMockTransport(private val serverCount: Long) : ZdbTransport {
        override val defaultClientId: String = "mock-count"
        override fun nextMutationId(): String = "mc-1"
        override fun authenticate(token: String): AuthResp = AuthResp(true, "tester", 1L)
        override fun executeQuery(req: QueryRequest): QueryResponse =
            QueryResponse(10L, 1L, serverCount, emptyList(), null, emptyList())
        override fun executeExplain(req: QueryRequest): ExplainReport =
            ExplainReport(0, null, "", 0L, 0L, 0L, 0L, 0L)
        override fun executeMutate(env: MutationEnvelope): MutationReceipt =
            MutationReceipt(1L, 1L, ZdbStatus.OK, ZdbValue.Absent)
        override fun executeTx(tx: TxRequest): MutationReceipt =
            MutationReceipt(1L, 1L, ZdbStatus.OK, ZdbValue.Absent)
        override fun pullChanges(partitionId: String, afterRevision: Long): SyncPullResp =
            SyncPullResp(1L, 1L, 0L, 1L, emptyList())
        override fun close() {}
    }

    private class OverlayAwareMockTransport(
        private val hybridItems: List<RecordEnvelope>,
        private val hybridScores: List<Float>,
        private val hybridBm25: List<Float>,
        private val hybridDistances: List<Float>,
        private val geoItems: List<RecordEnvelope>,
        private val geoDistances: List<Float>
    ) : ZdbTransport {
        override val defaultClientId: String = "mock-overlay"
        override fun nextMutationId(): String = "m-ov"
        override fun authenticate(token: String): AuthResp = AuthResp(true, "tester", 1L)
        override fun executeQuery(req: QueryRequest): QueryResponse {
            if (req.hybrid != null) {
                return QueryResponse(
                    snapshotRevision = 10L,
                    databaseEpoch = 1L,
                    count = hybridItems.size.toLong(),
                    items = hybridItems,
                    nextPageCursor = null,
                    includedRefs = emptyList(),
                    distances = hybridDistances,
                    scores = hybridScores,
                    bm25Scores = hybridBm25
                )
            }
            if (req.geo != null) {
                return QueryResponse(
                    snapshotRevision = 10L,
                    databaseEpoch = 1L,
                    count = geoItems.size.toLong(),
                    items = geoItems,
                    nextPageCursor = null,
                    includedRefs = emptyList(),
                    geoDistances = geoDistances
                )
            }
            return QueryResponse(10L, 1L, 0L, emptyList(), null, emptyList())
        }
        override fun executeExplain(req: QueryRequest): ExplainReport =
            ExplainReport(0, null, "", 0L, 0L, 0L, 0L, 0L)
        override fun executeMutate(env: MutationEnvelope): MutationReceipt =
            MutationReceipt(1L, 1L, ZdbStatus.OK, ZdbValue.Absent)
        override fun executeTx(tx: TxRequest): MutationReceipt =
            MutationReceipt(1L, 1L, ZdbStatus.OK, ZdbValue.Absent)
        override fun pullChanges(partitionId: String, afterRevision: Long): SyncPullResp =
            SyncPullResp(1L, 1L, 0L, 1L, emptyList())
        override fun close() {}
    }

    private class MockQueryModeTransport : ZdbTransport {
        override val defaultClientId: String = "mock-kotlin"
        override fun nextMutationId(): String = "m-1"
        override fun authenticate(token: String): AuthResp = AuthResp(true, "tester", 1L)
        override fun executeQuery(req: QueryRequest): QueryResponse {
            val ar = req.aggregate?.let { spec ->
                AggregateResult(
                    aliases = spec.aggs.map { it.alias },
                    groupBy = spec.groupBy,
                    groups = listOf(
                        AggregateGroup(
                            key = mapOf("region" to ZdbValue.Str("eu")),
                            values = mapOf("n" to ZdbValue.Int64(7L))
                        )
                    )
                )
            }
            return QueryResponse(
                snapshotRevision = 1L,
                databaseEpoch = 1L,
                count = 0L,
                items = emptyList(),
                nextPageCursor = null,
                includedRefs = emptyList(),
                aggregateResult = ar
            )
        }
        override fun executeExplain(req: QueryRequest): ExplainReport =
            ExplainReport(0, null, "", 0L, 0L, 0L, 0L, 0L)
        override fun executeMutate(env: MutationEnvelope): MutationReceipt =
            MutationReceipt(1L, 1L, ZdbStatus.OK, ZdbValue.Absent)
        override fun executeTx(tx: TxRequest): MutationReceipt =
            MutationReceipt(1L, 1L, ZdbStatus.OK, ZdbValue.Absent)
        override fun pullChanges(partitionId: String, afterRevision: Long): SyncPullResp =
            SyncPullResp(1L, 1L, 0L, 1L, emptyList())
        override fun close() {}
    }
}
