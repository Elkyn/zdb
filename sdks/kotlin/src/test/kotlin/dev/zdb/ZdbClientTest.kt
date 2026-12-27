package dev.zdb

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.File
import java.nio.file.Files

class ZdbClientTest {
    private fun tempDir(prefix: String): File =
        Files.createTempDirectory("zdb_kt_${prefix}_").toFile()

    @Test
    fun canonicalValueCompareAndBucketParityWithNative() {
        val two53 = 9_007_199_254_740_992L
        val samples = listOf(
            ZdbValue.Absent,
            ZdbValue.Null,
            ZdbValue.Bool(false),
            ZdbValue.Bool(true),
            ZdbValue.Float64(Double.NEGATIVE_INFINITY),
            ZdbValue.Float64(-9223372036854775808.0),
            ZdbValue.Int64(Long.MIN_VALUE),
            ZdbValue.Float64(-1.5),
            ZdbValue.Int64(-1L),
            ZdbValue.Float64(-0.5),
            ZdbValue.Float64(-0.0),
            ZdbValue.Int64(0L),
            ZdbValue.Float64(0.0),
            ZdbValue.Float64(0.5),
            ZdbValue.Int64(5L),
            ZdbValue.Float64(5.0),
            ZdbValue.Int64(two53),
            ZdbValue.Float64(two53.toDouble()),
            ZdbValue.Int64(two53 + 1L),
            ZdbValue.Float64(9007199254740994.0),
            ZdbValue.Int64(Long.MAX_VALUE),
            ZdbValue.Float64(9223372036854775808.0),
            ZdbValue.Float64(Double.POSITIVE_INFINITY),
            ZdbValue.Float64(Double.NaN),
            ZdbValue.Timestamp(Long.MIN_VALUE),
            ZdbValue.Timestamp(1_700_000_000_000_000L),
            ZdbValue.Str(""),
            ZdbValue.Str("a"),
            ZdbValue.Str("z"),
            ZdbValue.Bytes(byteArrayOf()),
            ZdbValue.Bytes(byteArrayOf(0x00, 0xff.toByte())),
            ZdbValue.Reference("/"),
            ZdbValue.Reference("/orgs/acme/posts/p1"),
            ZdbValue.ArrayVal(emptyList()),
            ZdbValue.ArrayVal(listOf(ZdbValue.Int64(1L))),
            ZdbValue.ObjectVal(emptyMap()),
            ZdbValue.ObjectVal(mapOf("a" to ZdbValue.Null, "gone" to ZdbValue.Absent)),
            ZdbValue.ObjectVal(mapOf("a" to ZdbValue.Null, "z" to ZdbValue.Int64(1L)))
        )

        for (a in samples) {
            for (b in samples) {
                val ktCmp = ZdbValue.compare(a, b)
                val nativeCmp = ZdbEmbeddedEngine.valueCompare(a, b)
                assertEquals(nativeCmp, ktCmp, "Mismatch comparing $a vs $b")
            }
        }

        assertEquals(-0x7a6bbeb808c69818L, ZdbValue.fnv1a64("foobar")) // 0x85944171f73967e8
        for (id in listOf("", "a", "foobar", "msg-1", "msg-42")) {
            for (n in listOf(1, 2, 8, 16, 64)) {
                assertEquals(ZdbEmbeddedEngine.bucketFnv1a(id, n), ZdbValue.bucketFnv1a(id, n))
            }
        }
    }

    @Test
    fun wireCodecFrameAndCursorRoundtrips() {
        val payload = "hello-wire".toByteArray()
        val frame = WireCodec.encodeFrame(MsgType.QUERY_REQ, 42L, payload, flags = 0x03)
        val decoded = WireCodec.decodeFrame(frame)
        assertEquals(WireConstants.MAGIC_BYTES, decoded.header.magic)
        assertEquals(WireConstants.PROTOCOL_VERSION, decoded.header.version)
        assertEquals(MsgType.QUERY_REQ, decoded.header.msgType)
        assertEquals(0x03, decoded.header.flags)
        assertEquals(42L, decoded.header.requestId)
        assertArrayEquals(payload, decoded.payload)

        val cursor = Cursor(
            databaseEpoch = 7L,
            partitionId = "acme",
            revision = 99L,
            queryHash = 0xdeadbeefL,
            securityVersion = 3L,
            partitionCursors = listOf(
                PartitionRevision("acme#b0", 11L),
                PartitionRevision("acme#b1", 12L)
            )
        )
        assertEquals(cursor, WireCodec.decodeCursor(WireCodec.encodeCursor(cursor)))

        val pc = PageCursor(
            databaseEpoch = 7L,
            queryHash = 123L,
            securityVersion = 4L,
            snapshotRevision = 50L,
            lastSortTuple = listOf(ZdbValue.Int64(10L), ZdbValue.Str("hi")),
            lastPath = "/orgs/acme/posts/p9"
        )
        assertEquals(pc, WireCodec.decodePageCursor(WireCodec.encodePageCursor(pc)))
    }

    @Test
    fun embeddedCrudIndexRequiredRlsIncludeAndOfflineResync() {
        val dbDir = tempDir("db")
        val offlineDir = tempDir("offline")
        try {
            ZdbEmbeddedEngine.open(dbDir.absolutePath).use { engine ->
                val store = OfflineStore(offlineDir)
                val db = ZdbClient(engine, store, online = true)

                val r1 = db.at("/orgs/acme/posts/p1").set(
                    ZdbValue.ObjectVal(
                        mapOf(
                            "title" to ZdbValue.Str("Hello"),
                            "likes" to ZdbValue.Int64(42L),
                            "temp" to ZdbValue.Str("drop-me"),
                            "authorRef" to ZdbValue.Reference("/orgs/acme/users/u1")
                        )
                    )
                )
                assertEquals(ZdbStatus.OK, r1.status)
                assertEquals(1L, r1.generation)

                db.at("/orgs/acme/posts/p1/likes").increment(1L)
                db.at("/orgs/acme/posts/p1").patch(
                    mapOf("temp" to ZdbValue.Absent, "subtitle" to ZdbValue.Null)
                )

                val env = db.at("/orgs/acme/posts/p1").get()
                assertEquals(ResultSource.SERVER, env.source)
                assertTrue(env.complete)
                assertFalse(env.pendingWrites)
                val obj = (env.data as ZdbValue.ObjectVal).fields
                assertEquals(ZdbValue.Int64(43L), obj["likes"])
                assertNull(obj["temp"])
                assertEquals(ZdbValue.Null, obj["subtitle"])

                // Batch include ref
                db.at("/orgs/acme/users/u1").set(ZdbValue.ObjectVal(mapOf("name" to ZdbValue.Str("Alice"))))
                val withRefs = db.at("/orgs/acme/posts/p1").include("authorRef").get()
                assertEquals(1, withRefs.includedRefs.size)
                assertEquals(RefStatus.OK, withRefs.includedRefs[0].status)

                // INDEX_REQUIRED then register index
                val idxErr = assertThrows(ZdbException::class.java) {
                    db.at("/orgs/beta/posts").where("likes", ">=", ZdbValue.Int64(20L)).orderBy("likes", "desc").list()
                }
                assertEquals(ZdbStatus.INDEX_REQUIRED, idxErr.status)
                assertNotNull(idxErr.suggestedIndex)

                engine.registerIndex(
                    IndexDef(
                        id = 1,
                        name = "posts_by_likes_desc",
                        collectionPattern = "/orgs/\$orgId/posts/\$postId",
                        kind = IndexKind.SCALAR,
                        state = IndexState.READY,
                        fields = listOf(IndexFieldDef("likes", SortDirection.DESC))
                    )
                )

                for (i in 1..4) {
                    db.at("/orgs/beta/posts/p$i").set(ZdbValue.ObjectVal(mapOf("likes" to ZdbValue.Int64(i * 10L))))
                }
                val sorted = db.at("/orgs/beta/posts")
                    .where("likes", ">=", ZdbValue.Int64(20L))
                    .orderBy("likes", "desc")
                    .limit(2)
                    .list()
                assertEquals(2, sorted.data.size)
                assertEquals(ZdbValue.Int64(40L), (sorted.data[0].payload as ZdbValue.ObjectVal).fields["likes"])

                // RLS enforcement
                db.at("/orgs/acme/posts/p2").set(ZdbValue.ObjectVal(mapOf("authorId" to ZdbValue.Str("bob"))))
                db.at("/orgs/acme/posts/p1").patch(mapOf("authorId" to ZdbValue.Str("alice")))
                engine.registerPolicy(
                    "/orgs/\$orgId/posts/\$postId",
                    PolicyDef(canGet = "record.authorId == auth.uid")
                )
                val aliceAllowed = engine.getDirect("/orgs/acme/posts/p1", """{"uid":"alice","authenticated":true}""")
                assertEquals(ZdbValue.Str("alice"), (aliceAllowed as ZdbValue.ObjectVal).fields["authorId"])

                val denied = assertThrows(ZdbException::class.java) {
                    engine.getDirect("/orgs/acme/posts/p2", """{"uid":"alice","authenticated":true}""")
                }
                assertEquals(ZdbStatus.PERMISSION_DENIED, denied.status)

                // Offline outbox + optimistic overlay + generation/delete rejection
                val p9 = db.at("/orgs/acme/posts/p9").set(ZdbValue.ObjectVal(mapOf("name" to ZdbValue.Str("Alice"))))
                db.at("/orgs/acme/posts/p9").get()
                db.isOnline = false
                db.at("/orgs/acme/posts/p9").patch(
                    mapOf("name" to ZdbValue.Str("Offline")),
                    MutationOptions(recordGeneration = p9.generation)
                )
                val overlay = db.at("/orgs/acme/posts/p9").get()
                assertEquals(ResultSource.CACHE, overlay.source)
                assertTrue(overlay.pendingWrites)
                assertEquals(ZdbValue.Str("Offline"), (overlay.data as ZdbValue.ObjectVal).fields["name"])

                val reloadedStore = OfflineStore(offlineDir)
                assertEquals(1, reloadedStore.pendingCount())
                val db2 = ZdbClient(engine, reloadedStore, online = false)

                engine.executeMutate(
                    MutationEnvelope("admin", "del-p9", op = MutationOp.DELETE, path = "/orgs/acme/posts/p9")
                )
                val report = db2.reconnect(partitions = listOf("acme"))
                assertEquals(1, report.rejected.size)
                assertEquals(ZdbStatus.RECORD_DELETED, report.rejected[0].error.status)
                assertTrue(db2.at("/orgs/acme/posts/p9").get().data is ZdbValue.Absent)

                // database_epoch change triggers clean cache reset
                reloadedStore.putRecord(
                    RecordEnvelope("acme", "/orgs/acme/posts/stale", 999L, 1L, false, ZdbValue.ObjectVal(emptyMap())),
                    databaseEpoch = 1L
                )
                assertTrue(reloadedStore.checkAndResetOnEpochChange(2L))
                assertNull(reloadedStore.cachedRecord("/orgs/acme/posts/stale"))

                // Subpath offline overlay without pre-cached parent + FIFO drain + ChangeEvent.update + tombstone + offline includeRefs
                val store3 = OfflineStore()
                val db3 = ZdbClient(engine, store3, online = false)
                db3.at("/orgs/acme/posts/p_uncached/likes").set(ZdbValue.Int64(42L))
                val uncachedParent = db3.at("/orgs/acme/posts/p_uncached").get()
                assertEquals(ResultSource.CACHE, uncachedParent.source)
                assertTrue(uncachedParent.pendingWrites)
                assertEquals(ZdbValue.Int64(42L), (uncachedParent.data as ZdbValue.ObjectVal).fields["likes"])

                db3.isOnline = true
                db3.at("/orgs/acme/posts/p_uncached").patch(mapOf("title" to ZdbValue.Str("FIFO-Ordered")))
                assertEquals(0, store3.pendingCount())
                val fifoRes = db3.at("/orgs/acme/posts/p_uncached").get()
                assertEquals(ZdbValue.Str("FIFO-Ordered"), (fifoRes.data as ZdbValue.ObjectVal).fields["title"])

                // ChangeEvent.update replaces payload (deleting removed fields)
                store3.applyChangeEvents(
                    listOf(
                        ChangeEvent(
                            partitionId = "acme",
                            revision = 99L,
                            ordinal = 0,
                            txId = 10L,
                            mutationId = "m-del",
                            recordPath = "/orgs/acme/posts/p_uncached",
                            op = ChangeOp.UPDATE,
                            changedFields = listOf("title"),
                            beforeIndexedFields = ZdbValue.Absent,
                            afterOrDelta = ZdbValue.ObjectVal(mapOf("likes" to ZdbValue.Int64(42L)))
                        )
                    )
                )
                val afterEv = store3.cachedRecord("/orgs/acme/posts/p_uncached")
                assertNull((afterEv!!.payload as ZdbValue.ObjectVal).fields["title"])

                // Tombstone anti-resurrection in overlay (patch and CAS after delete)
                val preDel = store3.cachedRecord("/orgs/acme/posts/p_uncached")!!
                db3.isOnline = false
                db3.at("/orgs/acme/posts/p_uncached").delete()
                db3.at("/orgs/acme/posts/p_uncached").patch(
                    mapOf("title" to ZdbValue.Str("NoResurrect")),
                    MutationOptions(recordGeneration = preDel.generation)
                )
                db3.at("/orgs/acme/posts/p_uncached").compareAndSet(
                    expectedRevision = preDel.revision,
                    expectedGeneration = preDel.generation,
                    value = ZdbValue.ObjectVal(mapOf("title" to ZdbValue.Str("CasNoResurrect")))
                )
                assertTrue(db3.at("/orgs/acme/posts/p_uncached").get().data is ZdbValue.Absent)

                // Offline includeRefs
                db3.isOnline = true
                db3.at("/orgs/acme/users/u1").get()
                db3.at("/orgs/acme/posts/p_ref").set(
                    ZdbValue.ObjectVal(mapOf("authorRef" to ZdbValue.Reference("/orgs/acme/users/u1")))
                )
                db3.at("/orgs/acme/posts/p_ref").get()
                db3.isOnline = false
                val offlineRefs = db3.at("/orgs/acme/posts/p_ref").include("authorRef").get()
                assertEquals(1, offlineRefs.includedRefs.size)
                assertEquals(RefStatus.OK, offlineRefs.includedRefs[0].status)
            }
        } finally {
            dbDir.deleteRecursively()
            offlineDir.deleteRecursively()
        }
    }
}
