package dev.zdb

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.nio.charset.StandardCharsets

class ZdbWireCodecTest {
    @Test
    fun frameHeaderExactLittleEndianByteParity() {
        val payload = byteArrayOf(0xDE.toByte(), 0xAD.toByte(), 0xBE.toByte(), 0xEF.toByte())
        val frame = ZdbWireCodec.encodeFrame(MsgType.MUTATE_REQ, 0x01020304L, payload, flags = 0x0506)

        val expected = byteArrayOf(
            0x44, 0x5A,             // magic 0x5A44 LE
            0x01,                   // version 1
            0x05,                   // MUTATE_REQ = 5
            0x06, 0x05,             // flags 0x0506 LE
            0x00, 0x00,             // reserved 0
            0x04, 0x03, 0x02, 0x01, // requestId 0x01020304 LE
            0x04, 0x00, 0x00, 0x00, // payloadLen 4 LE
            0xDE.toByte(), 0xAD.toByte(), 0xBE.toByte(), 0xEF.toByte()
        )
        assertArrayEquals(expected, frame)

        val decoded = ZdbWireCodec.decodeFrame(frame)
        assertEquals(WireConstants.MAGIC_BYTES, decoded.header.magic)
        assertEquals(WireConstants.PROTOCOL_VERSION, decoded.header.version)
        assertEquals(MsgType.MUTATE_REQ, decoded.header.msgType)
        assertEquals(0x0506, decoded.header.flags)
        assertEquals(0x01020304L, decoded.header.requestId)
        assertEquals(4L, decoded.header.payloadLen)
        assertArrayEquals(payload, decoded.payload)
    }

    @Test
    fun allValueTagsByteParityAndCanonicalKeySorting() {
        assertArrayEquals(byteArrayOf(0), ZdbWireCodec.encodeValue(ZdbValue.Absent))
        assertArrayEquals(byteArrayOf(1), ZdbWireCodec.encodeValue(ZdbValue.Null))
        assertArrayEquals(byteArrayOf(2, 0), ZdbWireCodec.encodeValue(ZdbValue.Bool(false)))
        assertArrayEquals(byteArrayOf(2, 1), ZdbWireCodec.encodeValue(ZdbValue.Bool(true)))
        assertArrayEquals(
            byteArrayOf(3, -1, -1, -1, -1, -1, -1, -1, -1),
            ZdbWireCodec.encodeValue(ZdbValue.Int64(-1L))
        )
        assertArrayEquals(
            byteArrayOf(4, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xF0.toByte(), 0x3F),
            ZdbWireCodec.encodeValue(ZdbValue.Float64(1.0))
        )
        assertArrayEquals(
            byteArrayOf(5, 0x40, 0x42, 0x0F, 0x00, 0x00, 0x00, 0x00, 0x00),
            ZdbWireCodec.encodeValue(ZdbValue.Timestamp(1_000_000L))
        )
        assertArrayEquals(
            byteArrayOf(6, 2, 0, 0, 0, 0x68, 0x69),
            ZdbWireCodec.encodeValue(ZdbValue.Str("hi"))
        )
        assertArrayEquals(
            byteArrayOf(7, 2, 0, 0, 0, 0xAA.toByte(), 0xBB.toByte()),
            ZdbWireCodec.encodeValue(ZdbValue.Bytes(byteArrayOf(0xAA.toByte(), 0xBB.toByte())))
        )
        assertArrayEquals(
            byteArrayOf(8, 2, 0, 0, 0, 0x2F, 0x61),
            ZdbWireCodec.encodeValue(ZdbValue.Reference("/a"))
        )

        val complex = ZdbValue.ObjectVal(
            mapOf(
                "z" to ZdbValue.Int64(-42L),
                "a" to ZdbValue.Str("alpha"),
                "gone" to ZdbValue.Absent,
                "arr" to ZdbValue.ArrayVal(
                    listOf(
                        ZdbValue.Null,
                        ZdbValue.Bool(true),
                        ZdbValue.Float64(3.14159),
                        ZdbValue.Timestamp(1_700_000_000_000_000L),
                        ZdbValue.Bytes(byteArrayOf(1, 2, 3)),
                        ZdbValue.Reference("/orgs/acme/users/u1")
                    )
                )
            )
        )
        val encoded = ZdbWireCodec.encodeValue(complex)
        val decoded = ZdbWireCodec.decodeValue(encoded) as ZdbValue.ObjectVal
        assertEquals(3, decoded.fields.size)
        assertNull(decoded.fields["gone"])
        assertEquals(ZdbValue.Str("alpha"), decoded.fields["a"])
        assertEquals(ZdbValue.Int64(-42L), decoded.fields["z"])
    }

    @Test
    fun allProtocolFramesRoundTripIncludingSyncPullTrailingFields() {
        // 1. Auth
        val authReqFrame = ZdbWireCodec.encodeAuthReq(1L, "jwt-secret")
        val decAuthReq = ZdbWireCodec.decodeFrame(authReqFrame)
        assertEquals(MsgType.AUTH_REQ, decAuthReq.header.msgType)
        assertEquals("jwt-secret", ZdbWireCodec.decodeAuthReq(decAuthReq.payload))

        val authResp = AuthResp(authenticated = true, subject = "alice", securityVersion = 7L)
        val parsedAuth = ZdbWireCodec.parseResponseFrame(
            ZdbWireCodec.encodeAuthResp(1L, authResp),
            MsgType.AUTH_RESP,
            ZdbWireCodec::decodeAuthResp
        )
        assertEquals(authResp, parsedAuth)

        // 2. QueryReq / QueryResp
        val pc = PageCursor(
            databaseEpoch = 2L,
            queryHash = 0x1234L,
            securityVersion = 3L,
            snapshotRevision = 55L,
            lastSortTuple = listOf(ZdbValue.Int64(99L), ZdbValue.Str("p9")),
            lastPath = "/orgs/acme/posts/p9"
        )
        val qReq = QueryRequest(
            path = "/orgs/acme/posts",
            shallow = true,
            depth = 2,
            filters = listOf(
                QueryFilter("likes", FilterOp.GE, ZdbValue.Int64(10L)),
                QueryFilter("tags", FilterOp.ARRAY_CONTAINS, ZdbValue.Str("kotlin"))
            ),
            orderBy = listOf(QueryOrderBy("likes", SortDirection.DESC)),
            limit = 25,
            pageCursor = pc,
            projection = listOf("title", "likes"),
            countOnly = false,
            includeRefs = listOf("authorRef"),
            exactGet = false
        )
        val decQReqFrame = ZdbWireCodec.decodeFrame(ZdbWireCodec.encodeQueryReq(2L, qReq))
        assertEquals(qReq, ZdbWireCodec.decodeQueryReq(decQReqFrame.payload))

        val rec = RecordEnvelope(
            partitionId = "acme",
            path = "/orgs/acme/posts/p1",
            revision = 12L,
            generation = 1L,
            deleted = false,
            payload = ZdbValue.ObjectVal(mapOf("title" to ZdbValue.Str("Kotlin"), "likes" to ZdbValue.Int64(100L)))
        )
        val qResp = QueryResponse(
            snapshotRevision = 12L,
            databaseEpoch = 2L,
            count = 1L,
            items = listOf(rec),
            nextPageCursor = pc,
            includedRefs = listOf(RefResult("/orgs/acme/users/u1", RefStatus.NOT_FOUND, null))
        )
        val parsedQResp = ZdbWireCodec.parseResponseFrame(
            ZdbWireCodec.encodeQueryResp(2L, qResp),
            MsgType.QUERY_RESP,
            ZdbWireCodec::decodeQueryResp
        )
        assertEquals(qResp, parsedQResp)

        // 3. MutateReq (PATCH preserves top-level Absent) / MutationReceipt
        val mutEnv = MutationEnvelope(
            clientId = "kt-1",
            mutationId = "m-1",
            baseRevision = 12L,
            recordGeneration = 1L,
            op = MutationOp.PATCH,
            path = "/orgs/acme/posts/p1",
            payload = ZdbValue.ObjectVal(mapOf("drop" to ZdbValue.Absent, "keep" to ZdbValue.Str("yes")))
        )
        val decMut = ZdbWireCodec.decodeMutateReq(ZdbWireCodec.decodeFrame(ZdbWireCodec.encodeMutateReq(3L, mutEnv)).payload)
        assertEquals(MutationOp.PATCH, decMut.op)
        val decMutObj = decMut.payload as ZdbValue.ObjectVal
        assertEquals(ZdbValue.Absent, decMutObj.fields["drop"])
        assertEquals(ZdbValue.Str("yes"), decMutObj.fields["keep"])

        val receipt = MutationReceipt(13L, 1L, ZdbStatus.OK, ZdbValue.Int64(42L))
        val parsedReceipt = ZdbWireCodec.parseResponseFrame(
            ZdbWireCodec.encodeMutationReceipt(3L, receipt),
            MsgType.MUTATE_RESP,
            ZdbWireCodec::decodeMutationReceipt
        )
        assertEquals(receipt, parsedReceipt)

        // 4. Subscribe / Ack / Delta / Resync / Unsubscribe
        val cursor = Cursor(
            databaseEpoch = 2L,
            partitionId = "acme",
            revision = 13L,
            queryHash = 0xAAL,
            securityVersion = 1L,
            partitionCursors = listOf(PartitionRevision("acme#b0", 5L))
        )
        val subReqFrame = ZdbWireCodec.encodeSubscribeReq(4L, "/orgs/acme/posts", SubscriptionKind.DIRECT_COLLECTION, cursor)
        assertEquals(
            SubscribeRequest("/orgs/acme/posts", SubscriptionKind.DIRECT_COLLECTION, cursor),
            ZdbWireCodec.decodeSubscribeReq(ZdbWireCodec.decodeFrame(subReqFrame).payload)
        )

        val ev = ChangeEvent(
            partitionId = "acme",
            revision = 14L,
            ordinal = 2,
            txId = 100L,
            mutationId = "m-2",
            recordPath = "/orgs/acme/posts/p2",
            op = ChangeOp.INSERT,
            changedFields = listOf("title"),
            beforeIndexedFields = ZdbValue.Absent,
            afterOrDelta = ZdbValue.ObjectVal(mapOf("title" to ZdbValue.Str("New")))
        )
        val ack = SubscribeAck(77L, cursor, listOf(rec), listOf(ev))
        val parsedAck = ZdbWireCodec.parseResponseFrame(
            ZdbWireCodec.encodeSubscribeAck(4L, ack),
            MsgType.SUBSCRIBE_ACK,
            ZdbWireCodec::decodeSubscribeAck
        )
        assertEquals(ack, parsedAck)

        val delta = SubscribeDelta(77L, 2L, 1L, listOf(ev))
        val decDeltaFrame = ZdbWireCodec.decodeFrame(ZdbWireCodec.encodeSubscribeDelta(0L, delta))
        assertEquals(MsgType.SUBSCRIBE_DELTA, decDeltaFrame.header.msgType)
        assertEquals(delta, ZdbWireCodec.decodeSubscribeDelta(decDeltaFrame.payload))

        val resync = SubscribeResync(77L, ZdbStatus.CURSOR_EXPIRED, SubscribeResyncReason.CURSOR_EXPIRED, "expired")
        val decResyncFrame = ZdbWireCodec.decodeFrame(ZdbWireCodec.encodeSubscribeResync(0L, resync))
        assertEquals(MsgType.SUBSCRIBE_RESYNC, decResyncFrame.header.msgType)
        assertEquals(resync, ZdbWireCodec.decodeSubscribeResync(decResyncFrame.payload))

        val unsubFrame = ZdbWireCodec.encodeUnsubscribeReq(5L, 77L)
        assertEquals(77L, ZdbWireCodec.decodeUnsubscribeReq(ZdbWireCodec.decodeFrame(unsubFrame).payload))

        // 5. SyncPullReq / SyncPullResp — legacy AND trailing afterOrdinal/hasMore/lastOrdinal
        val legacyPullReq = ZdbWireCodec.encodeSyncPullReq(6L, "acme", 10L)
        assertEquals(
            SyncPullRequest("acme", 10L, null, null),
            ZdbWireCodec.decodeSyncPullReq(ZdbWireCodec.decodeFrame(legacyPullReq).payload)
        )

        val extPullReq = ZdbWireCodec.encodeSyncPullReq(7L, "acme", 10L, expectedEpoch = 2L, afterOrdinal = 5L)
        assertEquals(
            SyncPullRequest("acme", 10L, 2L, 5L),
            ZdbWireCodec.decodeSyncPullReq(ZdbWireCodec.decodeFrame(extPullReq).payload)
        )

        val legacyPullResp = SyncPullResp(2L, 14L, 1L, 1L, listOf(ev))
        val parsedLegacyPull = ZdbWireCodec.parseResponseFrame(
            ZdbWireCodec.encodeSyncPullResp(6L, legacyPullResp),
            MsgType.SYNC_PULL_RESP,
            ZdbWireCodec::decodeSyncPullResp
        )
        assertEquals(legacyPullResp, parsedLegacyPull)
        assertFalse(parsedLegacyPull.hasMore)
        assertNull(parsedLegacyPull.lastOrdinal)

        val extPullResp = SyncPullResp(2L, 14L, 1L, 1L, listOf(ev), hasMore = true, lastOrdinal = 9L)
        val parsedExtPull = ZdbWireCodec.parseResponseFrame(
            ZdbWireCodec.encodeSyncPullResp(7L, extPullResp),
            MsgType.SYNC_PULL_RESP,
            ZdbWireCodec::decodeSyncPullResp
        )
        assertEquals(extPullResp, parsedExtPull)
        assertTrue(parsedExtPull.hasMore)
        assertEquals(9L, parsedExtPull.lastOrdinal)

        // 6. AdminIndexReq / AdminIndexResp
        val idxDef = IndexDef(
            id = 4,
            name = "posts_likes_desc",
            collectionPattern = "/orgs/\$orgId/posts/\$postId",
            kind = IndexKind.SCALAR,
            state = IndexState.READY,
            fields = listOf(IndexFieldDef("likes", SortDirection.DESC))
        )
        val adminReqFrame = ZdbWireCodec.encodeAdminIndexReq(8L, AdminIndexAction.ADD, idxDef)
        val (act, decDef) = ZdbWireCodec.decodeAdminIndexReq(ZdbWireCodec.decodeFrame(adminReqFrame).payload)
        assertEquals(AdminIndexAction.ADD.code, act)
        assertEquals(idxDef, decDef)

        val parsedDefs = ZdbWireCodec.parseResponseFrame(
            ZdbWireCodec.encodeAdminIndexResp(8L, listOf(idxDef)),
            MsgType.ADMIN_INDEX_RESP,
            ZdbWireCodec::decodeAdminIndexResp
        )
        assertEquals(listOf(idxDef), parsedDefs)

        // 7. Ping / Pong
        val pingData = "heartbeat-1".toByteArray(StandardCharsets.UTF_8)
        val pingFrame = ZdbWireCodec.encodePing(9L, pingData)
        assertEquals(MsgType.PING, ZdbWireCodec.decodeFrame(pingFrame).header.msgType)
        val parsedPong = ZdbWireCodec.parseResponseFrame(
            ZdbWireCodec.encodePong(9L, pingData),
            MsgType.PONG,
            ZdbWireCodec::decodePong
        )
        assertArrayEquals(pingData, parsedPong)

        // 8. ErrorResp with suggestedIndex
        val errDetail = """{"name":"idx_likes","collection_pattern":"/orgs/${'$'}orgId/posts/${'$'}postId","fields":[{"name":"likes","direction":"desc"}]}"""
        val errFrame = ZdbWireCodec.encodeErrorResp(10L, ZdbStatus.INDEX_REQUIRED, "Index required", errDetail)
        val ex = assertThrows(ZdbException::class.java) {
            ZdbWireCodec.parseResponseFrame(errFrame, MsgType.QUERY_RESP, ZdbWireCodec::decodeQueryResp)
        }
        assertEquals(ZdbStatus.INDEX_REQUIRED, ex.status)
        assertEquals("idx_likes", ex.suggestedIndex?.name)
    }

    @Test
    fun extendedQueryOrFulltextSubscribeSpecViewOpsAndUnsignedLastOrdinal() {
        // 1. QueryRequest with orGroups (0x40) + fulltext (0x80)
        val extQuery = QueryRequest(
            path = "/orgs/acme/posts",
            filters = listOf(QueryFilter("tenant", FilterOp.EQ, ZdbValue.Str("acme"))),
            orGroups = listOf(
                listOf(QueryFilter("status", FilterOp.EQ, ZdbValue.Str("open"))),
                listOf(QueryFilter("score", FilterOp.GE, ZdbValue.Int64(50L)))
            ),
            fulltext = FulltextQuery("body", "zig realtime"),
            orderBy = listOf(QueryOrderBy("score", SortDirection.DESC)),
            limit = 10
        )
        val extFrame = ZdbWireCodec.decodeFrame(ZdbWireCodec.encodeQueryReq(101L, extQuery))
        assertEquals(MsgType.QUERY_REQ, extFrame.header.msgType)
        val flagsOffset = 4 + "/orgs/acme/posts".toByteArray(StandardCharsets.UTF_8).size
        assertEquals(0xC0, extFrame.payload[flagsOffset].toInt() and 0xC0)
        assertEquals(extQuery, ZdbWireCodec.decodeQueryReq(extFrame.payload))

        // 2. SubscribeReq with trailing SubscribeQuerySpec including orGroups, fulltext, and countOnly = true
        val spec = SubscribeQuerySpec(
            filters = listOf(QueryFilter("status", FilterOp.EQ, ZdbValue.Str("todo"))),
            orGroups = listOf(listOf(QueryFilter("priority", FilterOp.EQ, ZdbValue.Int64(1L)))),
            orderBy = listOf(QueryOrderBy("rank", SortDirection.ASC)),
            limit = 25,
            fulltext = FulltextQuery("title", "kanban"),
            countOnly = true
        )
        val subFrame = ZdbWireCodec.decodeFrame(
            ZdbWireCodec.encodeSubscribeReq(102L, "/orgs/acme/cards", SubscriptionKind.DIRECT_COLLECTION, null, spec)
        )
        val decSub = ZdbWireCodec.decodeSubscribeReq(subFrame.payload)
        assertEquals("/orgs/acme/cards", decSub.path)
        assertEquals(SubscriptionKind.DIRECT_COLLECTION, decSub.kind)
        assertEquals(spec, decSub.querySpec)
        assertTrue(decSub.querySpec?.countOnly == true)

        // 3. ChangeOp.VIEW_EXIT (3) and ChangeOp.VIEW_INVALIDATE (4)
        val exitEv = ChangeEvent(
            partitionId = "acme",
            revision = 20L,
            ordinal = 0,
            txId = 20L,
            mutationId = "m-exit",
            recordPath = "/orgs/acme/cards/c1",
            op = ChangeOp.VIEW_EXIT,
            changedFields = listOf("status"),
            beforeIndexedFields = ZdbValue.Absent,
            afterOrDelta = ZdbValue.Absent
        )
        val invEv = ChangeEvent(
            partitionId = "acme",
            revision = 21L,
            ordinal = 0,
            txId = 21L,
            mutationId = "m-inv",
            recordPath = "/orgs/acme/cards",
            op = ChangeOp.VIEW_INVALIDATE,
            changedFields = emptyList(),
            beforeIndexedFields = ZdbValue.Absent,
            afterOrDelta = ZdbValue.Absent
        )
        val deltaFrame = ZdbWireCodec.decodeFrame(
            ZdbWireCodec.encodeSubscribeDelta(0L, SubscribeDelta(9L, 1L, 1L, listOf(exitEv, invEv)))
        )
        val decDelta = ZdbWireCodec.decodeSubscribeDelta(deltaFrame.payload)
        assertEquals(2, decDelta.deltas.size)
        assertEquals(ChangeOp.VIEW_EXIT, decDelta.deltas[0].op)
        assertEquals(ChangeOp.VIEW_INVALIDATE, decDelta.deltas[1].op)

        // 4. Kotlin unsigned 0xFFFFFFFF lastOrdinal sentinel MUST decode as null (NOT -1!),
        //    and high unsigned u32 ordinals > Int.MAX_VALUE MUST stay positive Long values!
        val w = ByteWriter(64)
        w.writeU64(1L) // databaseEpoch
        w.writeU64(20L) // currentRevision
        w.writeU64(0L) // gcFloorRevision
        w.writeU64(1L) // securityVersion
        w.writeU32(0) // eventCount
        w.writeU8(1) // hasMore = true
        w.writeU32(-1) // 0xFFFFFFFF LE sentinel
        val decSentinel = ZdbWireCodec.decodeSyncPullResp(w.toByteArray())
        assertTrue(decSentinel.hasMore)
        assertNull(decSentinel.lastOrdinal)

        val highOrd = 0x80000001L // 2147483649L > Int.MAX_VALUE
        val highReqFrame = ZdbWireCodec.encodeSyncPullReq(103L, "acme", 20L, expectedEpoch = 1L, afterOrdinal = highOrd)
        val decHighReq = ZdbWireCodec.decodeSyncPullReq(ZdbWireCodec.decodeFrame(highReqFrame).payload)
        assertEquals(highOrd, decHighReq.afterOrdinal)
        assertTrue((decHighReq.afterOrdinal ?: -1L) > Int.MAX_VALUE.toLong())

        val maxValidOrd = 0xFFFFFFFEL // 4294967294L
        val highResp = SyncPullResp(1L, 20L, 0L, 1L, emptyList(), hasMore = true, lastOrdinal = maxValidOrd)
        val decHighResp = ZdbWireCodec.parseResponseFrame(
            ZdbWireCodec.encodeSyncPullResp(104L, highResp),
            MsgType.SYNC_PULL_RESP,
            ZdbWireCodec::decodeSyncPullResp
        )
        assertEquals(maxValidOrd, decHighResp.lastOrdinal)
        assertTrue((decHighResp.lastOrdinal ?: -1L) > Int.MAX_VALUE.toLong())

        // 5. OfflineStore VIEW_EXIT never tombstones shared cache
        val store = OfflineStore()
        store.putRecord(
            RecordEnvelope(
                partitionId = "orgs",
                path = "/orgs/acme/cards/c1",
                revision = 1L,
                generation = 1L,
                deleted = false,
                payload = ZdbValue.ObjectVal(mapOf("title" to ZdbValue.Str("Stay Alive"), "status" to ZdbValue.Str("todo")))
            )
        )
        store.applyChangeEvents(listOf(exitEv, invEv))
        val cached = store.cachedEnvelopeIncludingTombstone("/orgs/acme/cards/c1")
        assertEquals(false, cached?.deleted)

        // 6. Unified WireCodec surface matches ZdbWireCodec facade byte-for-byte
        assertArrayEquals(
            WireCodec.encodeAuthReq(42L, "tok"),
            ZdbWireCodec.encodeAuthReq(42L, "tok")
        )
        assertArrayEquals(
            WireCodec.encodeSyncPullReq(43L, "tasks", 10L, expectedEpoch = 2L, afterOrdinal = 7L),
            ZdbWireCodec.encodeSyncPullReq(43L, "tasks", 10L, expectedEpoch = 2L, afterOrdinal = 7L)
        )
        assertArrayEquals(
            WireCodec.encodePing(44L, "ok".toByteArray(StandardCharsets.UTF_8)),
            ZdbWireCodec.encodePing(44L, "ok".toByteArray(StandardCharsets.UTF_8))
        )
    }

    @Test
    fun byteExactUtf8PreservesLeadingBomAndRejectsMalformedBytes() {
        val samples = listOf(
            "",
            "\uFEFF",
            "\uFEFFleading-bom",
            "\uFEFF🚀bom-emoji",
            "🚀🔥👨\u200D👩\u200D👧\u200D👦",
            "e\u0301",
            "a\u0300\u0323",
            "\uD834\uDD1E-supplementary"
        )
        for (s in samples) {
            val encoded = WireCodec.encodeValue(ZdbValue.Str(s))
            val decoded = WireCodec.decodeValue(encoded)
            assertEquals(ZdbValue.Str(s), decoded)
        }

        val bomObj = ZdbValue.ObjectVal(
            mapOf(
                "\uFEFFkey" to ZdbValue.Str("\uFEFFval"),
                "combining" to ZdbValue.Str("e\u0301")
            )
        )
        assertEquals(bomObj, WireCodec.decodeValue(WireCodec.encodeValue(bomObj)))

        val badPayloads = listOf(
            byteArrayOf(6, 3, 0, 0, 0, 0x61, 0xFF.toByte(), 0x62),
            byteArrayOf(6, 2, 0, 0, 0, 0xC3.toByte(), 0x28),
            byteArrayOf(6, 2, 0, 0, 0, 0xC0.toByte(), 0xAF.toByte()),
            byteArrayOf(6, 3, 0, 0, 0, 0xED.toByte(), 0xA0.toByte(), 0x80.toByte())
        )
        for (bad in badPayloads) {
            val ex = assertThrows(ZdbException::class.java) {
                WireCodec.decodeValue(bad)
            }
            assertEquals(ZdbStatus.INVALID_ARGUMENT, ex.status)
        }
    }
}
