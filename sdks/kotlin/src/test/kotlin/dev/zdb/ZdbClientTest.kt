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
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.util.Base64
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

class ZdbClientTest {
    private fun tempDir(prefix: String): File =
        Files.createTempDirectory("zdb_kt_${prefix}_").toFile()

    @Test
    fun embeddedAndWirePullUseTheSameUtf8KeysAndCursorBounds() {
        val dir = tempDir("files_📝")
        val engine = ZdbEmbeddedEngine.open(dir.absolutePath)
        try {
            val id = "mémo-東京-📝"
            val path = "/$id/🦊"
            val payload = ZdbValue.ObjectVal(mapOf("value" to ZdbValue.Str(id)))
            engine.executeMutate(MutationEnvelope("utf8", "create", op = MutationOp.SET, path = path, payload = payload))
            assertEquals(payload, engine.getDirect(path))
            val event = engine.pullChanges(id, -1L, null, null).events.single()
            assertEquals(id, event.partitionId)
            assertEquals(path, event.recordPath)
            val full = "🍏".repeat(64)
            engine.pullChanges(full, 0L, null, null)
            WireCodec.encodeSyncPullReq(1L, full, -1L)
            for (invalid in listOf("", full + "a", "x\u0000y", "\uD800", "\uD800x", "\uDC00")) {
                val embedded = assertThrows(ZdbException::class.java) {
                    engine.pullChanges(invalid, 0L, null, null)
                }
                assertEquals(ZdbStatus.INVALID_ARGUMENT, embedded.status)
                val wire = assertThrows(ZdbException::class.java) {
                    WireCodec.encodeSyncPullReq(1L, invalid, 0L)
                }
                assertEquals(ZdbStatus.INVALID_ARGUMENT, wire.status)
            }
            for ((rev, epoch) in listOf(-2L to 0L, 0L to -1L)) {
                assertThrows(ZdbException::class.java) { WireCodec.encodeSyncPullReq(1L, id, rev, epoch) }
                assertThrows(ZdbException::class.java) { engine.pullChanges(id, rev, epoch, null) }
            }
            assertEquals(0, ZdbEmbeddedEngine.bucketFnv1a(id, -1))
        } finally {
            engine.close()
            dir.deleteRecursively()
        }
    }

    @Test
    fun nativeAuthScopesSharedReadersAndLocksAfterFailedSwitch() {
        val dir = tempDir("identity")
        val alice = """{"uid":"alice","authenticated":true}"""
        val bob = """{"uid":"bob","authenticated":true}"""
        val engine = ZdbEmbeddedEngine.open(dir.absolutePath, EmbeddedOpenOptions(allowAnonymous = false))
        val readers = java.util.concurrent.Executors.newFixedThreadPool(6)
        try {
            engine.registerIndex(IndexDef(
                id = 1, name = "notes_by_owner", collectionPattern = "/notes/\$id", kind = IndexKind.SCALAR,
                state = IndexState.READY, fields = listOf(IndexFieldDef("owner", SortDirection.ASC))
            ))
            engine.registerPolicy("/notes/\$id", PolicyDef(
                canGet = "record.owner == auth.uid", canList = "record.owner == auth.uid",
                canCreate = "auth != null && newRecord.owner == auth.uid"
            ))
            assertEquals("alice", engine.authenticate(alice).subject)
            engine.executeMutate(MutationEnvelope(
                "kotlin", "create", op = MutationOp.SET, path = "/notes/a",
                payload = ZdbValue.ObjectVal(mapOf("owner" to ZdbValue.Str("alice")))
            ))
            val list = QueryRequest(path = "/notes")
            val first = engine.pullChanges("notes", -1L, null, 7L)
            assertEquals(1, first.events.size)
            val stale = assertThrows(ZdbException::class.java) {
                engine.pullChanges("notes", 0L, first.databaseEpoch + 1L, null)
            }
            assertEquals(ZdbStatus.FORCE_RESYNC, stale.status)
            val tasks = (0 until 24).map { i ->
                readers.submit {
                    val own = i % 2 == 0
                    val reply = engine.executeQuery(list, if (own) alice else bob)
                    assertEquals(if (own) 1 else 0, reply.items.size)
                }
            }
            engine.authenticate(bob)
            tasks.forEach { it.get(10, TimeUnit.SECONDS) }
            assertTrue(engine.executeQuery(list).items.isEmpty())
            val invalid = assertThrows(ZdbException::class.java) { engine.authenticate("invalid") }
            assertEquals(ZdbStatus.PERMISSION_DENIED, invalid.status)
            val locked = assertThrows(ZdbException::class.java) { engine.executeQuery(list) }
            assertEquals(ZdbStatus.PERMISSION_DENIED, locked.status)
            engine.authenticate(alice)
            assertEquals(1, engine.executeQuery(list).items.size)
            assertTrue(engine.pullChanges("notes", 0L, null, null, bob).snapshotRequired)
            engine.close()
            assertThrows(ZdbException::class.java) { engine.executeQuery(list) }
        } finally {
            readers.shutdownNow()
            engine.close()
            dir.deleteRecursively()
        }
    }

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

        assertEquals(-0x7a6bbe8e08c69818L, ZdbValue.fnv1a64("foobar")) // 0x85944171f73967e8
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

                // RLS-denied direct read returns Absent identically to missing record (zero existence oracle)
                val hidden = engine.getDirect("/orgs/acme/posts/p2", """{"uid":"alice","authenticated":true}""")
                assertEquals(ZdbValue.Absent, hidden)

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
                val report = db2.reconnect(partitions = listOf("orgs"))
                assertEquals(1, report.rejected.size)
                assertEquals(ZdbStatus.RECORD_DELETED, report.rejected[0].error.status)
                assertTrue(db2.at("/orgs/acme/posts/p9").get().data is ZdbValue.Absent)

                // database_epoch change triggers clean cache reset
                reloadedStore.putRecord(
                    RecordEnvelope("orgs", "/orgs/acme/posts/stale", 999L, 1L, false, ZdbValue.ObjectVal(emptyMap())),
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
                            partitionId = "orgs",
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

    private fun makeFakeJwt(claimsJson: String): String {
        val enc = Base64.getUrlEncoder().withoutPadding()
        val hdr = enc.encodeToString("""{"alg":"HS256","typ":"JWT"}""".toByteArray(StandardCharsets.UTF_8))
        val pay = enc.encodeToString(claimsJson.toByteArray(StandardCharsets.UTF_8))
        return "$hdr.$pay.sig"
    }

    private class MockIdentityTransport(initialRecords: List<RecordEnvelope> = emptyList()) : ZdbTransport {
        override val defaultClientId: String = "kt-mock"
        private var seq = 1L
        private var currentSubject: String = ""
        private val records = LinkedHashMap<String, RecordEnvelope>().apply {
            for (r in initialRecords) put(r.path, r)
        }
        val sentMutations = ArrayList<Pair<String, MutationEnvelope>>()

        override fun close() {}
        override fun nextMutationId(): String = "mock-${seq++}"

        override fun authenticate(token: String): AuthResp {
            val claims = OfflineIdentityBinding.decodeJwtClaims(token)
            val sub = claims.subject.ifEmpty { token }
            currentSubject = sub
            return AuthResp(authenticated = true, subject = sub, securityVersion = 1L)
        }

        override fun executeQuery(req: QueryRequest): QueryResponse {
            if (req.exactGet) {
                val items = records[req.path]?.let { listOf(it) } ?: emptyList()
                return QueryResponse(1L, 1L, items.size.toLong(), items, null, emptyList())
            }
            val items = records.values.filter { !it.deleted && it.path.startsWith("${req.path}/") }.sortedBy { it.path }
            return QueryResponse(1L, 1L, items.size.toLong(), items, null, emptyList())
        }

        override fun executeExplain(req: QueryRequest): ExplainReport =
            ExplainReport(0, null, "", 0L, 0L, 0L, 0L, 0L)

        override fun executeMutate(env: MutationEnvelope): MutationReceipt {
            sentMutations.add(currentSubject to env)
            return MutationReceipt(2L, 1L, ZdbStatus.OK, ZdbValue.Absent)
        }

        override fun executeTx(tx: TxRequest): MutationReceipt =
            MutationReceipt(2L, 1L, ZdbStatus.OK, ZdbValue.Absent)

        override fun pullChanges(partitionId: String, afterRevision: Long): SyncPullResp =
            SyncPullResp(1L, 1L, 0L, 1L, emptyList())
    }

    @Test
    fun offlineIdentityIsolationAcrossAccountsAndTenants() {
        val offlineDir = tempDir("identity_isolation")
        try {
            val secretRec = RecordEnvelope(
                partitionId = "acme",
                path = "/orgs/acme/posts/secret-a",
                revision = 1L,
                generation = 1L,
                deleted = false,
                payload = ZdbValue.ObjectVal(mapOf("title" to ZdbValue.Str("Alice Top Secret")))
            )
            val transport = MockIdentityTransport(listOf(secretRec))
            val tokenA = makeFakeJwt("""{"iss":"https://auth.example.com","aud":"zdb-api","tenant_id":"tenant-1","sub":"alice"}""")
            val tokenB = makeFakeJwt("""{"iss":"https://auth.example.com","aud":"zdb-api","tenant_id":"tenant-1","sub":"bob"}""")

            // 1. Account A authenticates, caches record, queues offline mutation
            val storeA = OfflineStore(offlineDir)
            val clientA = ZdbClient(
                transport = transport,
                store = storeA,
                online = true,
                endpoint = "ws://127.0.0.1:7654/v1/ws",
                database = "prod"
            )
            clientA.authenticate(tokenA)
            val readA = clientA.at("/orgs/acme/posts/secret-a").get()
            assertEquals(ZdbValue.Str("Alice Top Secret"), (readA.data as ZdbValue.ObjectVal).fields["title"])

            clientA.isOnline = false
            clientA.at("/orgs/acme/posts/alice-draft").set(ZdbValue.ObjectVal(mapOf("title" to ZdbValue.Str("Alice Draft"))))
            assertEquals(1, storeA.pendingCount())

            // 2. Unauthenticated reopen MUST be locked
            val storeAnon = OfflineStore(offlineDir)
            assertTrue(storeAnon.isIdentityLocked)
            assertNull(storeAnon.cachedRecord("/orgs/acme/posts/secret-a"))
            assertTrue(storeAnon.readWithOverlay("/orgs/acme/posts/secret-a").data is ZdbValue.Absent)
            assertTrue(storeAnon.pendingOutbox().isEmpty())

            val clientAnon = ZdbClient(
                transport = transport,
                store = storeAnon,
                online = false,
                endpoint = "ws://127.0.0.1:7654/v1/ws",
                database = "prod"
            )
            val deniedRead = assertThrows(ZdbException::class.java) {
                clientAnon.at("/orgs/acme/posts/secret-a").get()
            }
            assertEquals(ZdbStatus.PERMISSION_DENIED, deniedRead.status)

            var leakedEvents = 0
            val unwatch = clientAnon.at("/orgs/acme/posts/secret-a").watch { leakedEvents++ }
            assertEquals(0, leakedEvents)
            unwatch()

            val deniedReconnect = assertThrows(ZdbException::class.java) {
                clientAnon.reconnect()
            }
            assertEquals(ZdbStatus.PERMISSION_DENIED, deniedReconnect.status)
            assertTrue(transport.sentMutations.isEmpty())

            // 3. Account B reconnects -> quarantines A's outbox & clears A's cache
            val storeB = OfflineStore(offlineDir)
            val clientB = ZdbClient(
                transport = transport,
                store = storeB,
                online = false,
                endpoint = "ws://127.0.0.1:7654/v1/ws",
                database = "prod"
            )
            val reportB = clientB.reconnect(onTokenRefresh = { tokenB })
            assertTrue(reportB.identityReset)
            assertEquals(0, reportB.flushedCount)
            assertTrue(transport.sentMutations.isEmpty())
            assertNull(storeB.cachedRecord("/orgs/acme/posts/secret-a"))
            assertEquals("bob", storeB.boundIdentity()?.subject)
            assertEquals(1, storeB.quarantinedOutbox().size)
            assertEquals(1, storeB.quarantinedOutbox()[0].entries.size)

            // 4. Tenant change with same subject isolates storage immediately
            clientB.isOnline = false
            clientB.at("/orgs/acme/posts/bob-draft").set(ZdbValue.ObjectVal(mapOf("title" to ZdbValue.Str("Bob Draft"))))
            assertEquals(1, storeB.pendingCount())

            val otherTenantId = OfflineIdentityBinding(
                endpoint = "ws://127.0.0.1:7654/v1/ws",
                database = "prod",
                issuer = "https://auth.example.com",
                audience = "zdb-api",
                tenantId = "tenant-2",
                subject = "bob"
            )
            val storeOtherTenant = OfflineStore(offlineDir, expectedIdentity = otherTenantId)
            assertFalse(storeOtherTenant.isIdentityLocked)
            assertEquals(0, storeOtherTenant.pendingCount())
            assertTrue(storeOtherTenant.readWithOverlay("/orgs/acme/posts/bob-draft").data is ZdbValue.Absent)
        } finally {
            offlineDir.deleteRecursively()
        }
    }

    @Test
    fun wireCodecRejectsHostileCountsTruncationDepthAndNodeBombs() {
        // 1. Array count = 0xffffffff
        val hugeArr = byteArrayOf(ZdbValueTag.ARRAY.code.toByte(), -1, -1, -1, -1)
        assertThrows(ZdbException::class.java) { WireCodec.decodeValue(hugeArr) }

        // 2. Object count = 0xffffffff
        val hugeObj = byteArrayOf(ZdbValueTag.OBJECT.code.toByte(), -1, -1, -1, -1)
        assertThrows(ZdbException::class.java) { WireCodec.decodeValue(hugeObj) }

        // 3. QueryResp itemCount = 0xffffffff
        val hugeQueryResp = ByteArray(28)
        hugeQueryResp[24] = -1; hugeQueryResp[25] = -1; hugeQueryResp[26] = -1; hugeQueryResp[27] = -1
        assertThrows(ZdbException::class.java) { WireCodec.decodeQueryResp(hugeQueryResp) }

        // 4. Truncated frame
        val validFrame = WireCodec.encodeFrame(MsgType.QUERY_RESP, 1L, ByteArray(10))
        assertThrows(ZdbException::class.java) { WireCodec.decodeFrame(validFrame.copyOfRange(0, 20)) }

        // 5. Depth 64 allowed, depth 65 rejected
        var okNested: ZdbValue = ZdbValue.Null
        for (i in 0 until WireConstants.MAX_DEPTH) {
            okNested = ZdbValue.ArrayVal(listOf(okNested))
        }
        assertEquals(okNested, WireCodec.decodeValue(WireCodec.encodeValue(okNested)))

        val depth65 = ByteArray((WireConstants.MAX_DEPTH + 1) * 5 + 1)
        for (i in 0 until WireConstants.MAX_DEPTH + 1) {
            depth65[i * 5] = ZdbValueTag.ARRAY.code.toByte()
            depth65[i * 5 + 1] = 1
        }
        depth65[(WireConstants.MAX_DEPTH + 1) * 5] = ZdbValueTag.NULL.code.toByte()
        assertThrows(ZdbException::class.java) { WireCodec.decodeValue(depth65) }

        // 6. Dense null array exceeding MAX_DECODE_NODES
        val overNodes = WireConstants.MAX_DECODE_NODES + 1
        val dense = ByteArray(5 + overNodes)
        dense[0] = ZdbValueTag.ARRAY.code.toByte()
        ByteBuffer.wrap(dense, 1, 4).order(ByteOrder.LITTLE_ENDIAN).putInt(overNodes)
        for (i in 5 until dense.size) dense[i] = ZdbValueTag.NULL.code.toByte()
        assertThrows(ZdbException::class.java) { WireCodec.decodeValue(dense) }
    }

    @Test
    fun staleGenerationCacheAndOutboxFlush() {
        val tokenAlice = makeFakeJwt("""{"iss":"https://auth.example.com","aud":"zdb-api","tenant_id":"tenant-1","sub":"alice"}""")
        val tokenBob = makeFakeJwt("""{"iss":"https://auth.example.com","aud":"zdb-api","tenant_id":"tenant-1","sub":"bob"}""")

        val aliceSecret = RecordEnvelope(
            partitionId = "acme",
            path = "/orgs/acme/posts/alice-secret",
            revision = 10L,
            generation = 1L,
            deleted = false,
            payload = ZdbValue.ObjectVal(mapOf("title" to ZdbValue.Str("Alice Top Secret")))
        )

        val queryEntered = CountDownLatch(1)
        val queryRelease = CountDownLatch(1)
        val mutateEntered = CountDownLatch(1)
        val mutateRelease = CountDownLatch(1)
        val holdQuery = AtomicBoolean(false)
        val holdMutate = AtomicBoolean(false)

        val transport = object : ZdbTransport {
            override val defaultClientId: String = "kt-gated"
            private val lock = Any()
            private var seq = 1L
            private var currentSubject = ""
            val sentMutations = ArrayList<Pair<String, MutationEnvelope>>()

            override fun close() {}
            override fun nextMutationId(): String = synchronized(lock) { "gated-${seq++}" }

            override fun authenticate(token: String): AuthResp {
                val claims = OfflineIdentityBinding.decodeJwtClaims(token)
                val sub = claims.subject.ifEmpty { token }
                synchronized(lock) { currentSubject = sub }
                return AuthResp(authenticated = true, subject = sub, securityVersion = 1L)
            }

            override fun executeQuery(req: QueryRequest): QueryResponse {
                if (holdQuery.compareAndSet(true, false)) {
                    queryEntered.countDown()
                    assertTrue(queryRelease.await(5, TimeUnit.SECONDS))
                    return QueryResponse(10L, 1L, 1L, listOf(aliceSecret), null, emptyList())
                }
                return QueryResponse(1L, 1L, 0L, emptyList(), null, emptyList())
            }

            override fun executeExplain(req: QueryRequest): ExplainReport =
                ExplainReport(0, null, "", 0L, 0L, 0L, 0L, 0L)

            override fun executeMutate(env: MutationEnvelope): MutationReceipt {
                synchronized(lock) {
                    sentMutations.add(currentSubject to env)
                }
                if (holdMutate.compareAndSet(true, false)) {
                    mutateEntered.countDown()
                    assertTrue(mutateRelease.await(5, TimeUnit.SECONDS))
                }
                return MutationReceipt(20L, 1L, ZdbStatus.OK, ZdbValue.Absent)
            }

            override fun executeTx(tx: TxRequest): MutationReceipt =
                MutationReceipt(2L, 1L, ZdbStatus.OK, ZdbValue.Absent)

            override fun pullChanges(partitionId: String, afterRevision: Long): SyncPullResp =
                SyncPullResp(1L, 1L, 0L, 1L, emptyList())
        }

        val store = OfflineStore()
        val client = ZdbClient(
            transport = transport,
            store = store,
            online = true,
            endpoint = "ws://127.0.0.1:7654/v1/ws",
            database = "prod"
        )

        // 1. Alice authenticates and starts a blocked query on a worker thread
        client.authenticate(tokenAlice)
        val aliceGen = store.authGeneration
        holdQuery.set(true)
        val queryErr = AtomicReference<Throwable?>(null)
        val queryThread = Thread {
            try {
                client.at("/orgs/acme/posts/alice-secret").get()
            } catch (t: Throwable) {
                queryErr.set(t)
            }
        }
        queryThread.start()
        assertTrue(queryEntered.await(5, TimeUnit.SECONDS))

        // 2. While Alice's query is in flight, Bob authenticates on the same client/store
        client.authenticate(tokenBob)
        assertEquals("bob", store.boundIdentity()?.subject)
        assertTrue(store.authGeneration > aliceGen)

        // 3. Release Alice's delayed query response -> must fail & NEVER populate Bob's cache!
        queryRelease.countDown()
        queryThread.join(5000)
        val qEx = queryErr.get() as? ZdbException
        assertNotNull(qEx)
        assertEquals(ZdbStatus.PERMISSION_DENIED, qEx!!.status)
        assertNull(store.cachedRecord("/orgs/acme/posts/alice-secret"))

        // Direct store-boundary stale generation write must also fail
        val directEx = assertThrows(ZdbException::class.java) {
            store.putRecord(aliceSecret, databaseEpoch = 1L, expectedGeneration = aliceGen)
        }
        assertEquals(ZdbStatus.PERMISSION_DENIED, directEx.status)

        client.isOnline = false
        assertTrue(client.at("/orgs/acme/posts/alice-secret").get().data is ZdbValue.Absent)

        // 4. In-flight outbox flush stops immediately when identity switches mid-drain
        client.isOnline = true
        client.authenticate(tokenAlice)
        client.isOnline = false
        client.at("/orgs/acme/posts/alice-m1").set(ZdbValue.ObjectVal(mapOf("title" to ZdbValue.Str("M1"))))
        client.at("/orgs/acme/posts/alice-m2").set(ZdbValue.ObjectVal(mapOf("title" to ZdbValue.Str("M2"))))
        assertEquals(2, store.pendingCount())

        holdMutate.set(true)
        val flushErr = AtomicReference<Throwable?>(null)
        val flushThread = Thread {
            try {
                client.reconnect()
            } catch (t: Throwable) {
                flushErr.set(t)
            }
        }
        flushThread.start()
        assertTrue(mutateEntered.await(5, TimeUnit.SECONDS))

        // Switch to Bob while M1 is suspended in transport.executeMutate
        client.authenticate(tokenBob)
        assertEquals("bob", store.boundIdentity()?.subject)
        assertEquals(0, store.pendingCount())

        mutateRelease.countDown()
        flushThread.join(5000)
        val fEx = flushErr.get() as? ZdbException
        assertNotNull(fEx)
        assertEquals(ZdbStatus.PERMISSION_DENIED, fEx!!.status)
        assertEquals(1, transport.sentMutations.size, "Second Alice mutation must never be sent after account switch")
        assertTrue(transport.sentMutations.none { it.first == "bob" }, "No Alice mutation may be sent under Bob")
        assertEquals(0, store.pendingCount())
        assertNull(store.cachedRecord("/orgs/acme/posts/alice-m1"))
    }

    @Test
    fun unsignedLongOrdinalsMultiPageReconnectCrashResumeAndConflictResolver() {
        val offlineDir = tempDir("midrev_crash_resume")
        try {
            val pullCalls = ArrayList<Triple<String, Long, Long?>>()
            val sentMutations = ArrayList<MutationEnvelope>()
            val serverRecords = LinkedHashMap<String, RecordEnvelope>()
            val conflictByMutId = LinkedHashMap<String, ZdbStatus>()
            val journalEvents = listOf(
                ChangeEvent("orgs", 5L, 0, 5L, "tx5", "/orgs/acme/posts/p1", ChangeOp.INSERT, emptyList(), ZdbValue.Absent, ZdbValue.ObjectVal(mapOf("title" to ZdbValue.Str("Ord0")))),
                ChangeEvent("orgs", 5L, 1, 5L, "tx5", "/orgs/acme/posts/p2", ChangeOp.INSERT, emptyList(), ZdbValue.Absent, ZdbValue.ObjectVal(mapOf("title" to ZdbValue.Str("Ord1")))),
                ChangeEvent("orgs", 5L, 2, 5L, "tx5", "/orgs/acme/posts/p3", ChangeOp.INSERT, emptyList(), ZdbValue.Absent, ZdbValue.ObjectVal(mapOf("title" to ZdbValue.Str("Ord2")))),
                ChangeEvent("orgs", 5L, 3, 5L, "tx5", "/orgs/acme/posts/p4", ChangeOp.INSERT, emptyList(), ZdbValue.Absent, ZdbValue.ObjectVal(mapOf("title" to ZdbValue.Str("Ord3")))),
                ChangeEvent("orgs", 6L, 0, 6L, "tx6", "/orgs/acme/posts/p5", ChangeOp.INSERT, emptyList(), ZdbValue.Absent, ZdbValue.ObjectVal(mapOf("title" to ZdbValue.Str("Rev6"))))
            )
            var crashOnPullCall: Int? = 1
            var mutSeq = 1L

            val transport = object : ZdbTransport {
                override val defaultClientId: String = "reconnect-kt"
                override fun nextMutationId(): String = "reconnect-kt-m${mutSeq++}"
                override fun authenticate(token: String): AuthResp = AuthResp(true, "sync-user", 1L)
                override fun executeQuery(req: QueryRequest): QueryResponse {
                    val rec = if (req.exactGet) serverRecords[req.path] else null
                    val items = if (rec != null) listOf(rec) else emptyList()
                    return QueryResponse(rec?.revision ?: 1L, 1L, items.size.toLong(), items, null, emptyList())
                }
                override fun executeExplain(req: QueryRequest): ExplainReport =
                    ExplainReport(0, null, "", 0L, 0L, 0L, 0L, 0L)
                override fun executeMutate(env: MutationEnvelope): MutationReceipt {
                    sentMutations.add(env)
                    val forced = conflictByMutId[env.mutationId]
                    if (forced != null) {
                        throw ZdbException(forced, "Forced conflict $forced")
                    }
                    val rec = RecordEnvelope("orgs", env.path, maxOf(env.baseRevision + 1L, 20L), env.recordGeneration ?: 1L, false, env.payload)
                    serverRecords[env.path] = rec
                    return MutationReceipt(rec.revision, rec.generation, ZdbStatus.OK, env.payload)
                }
                override fun executeTx(tx: TxRequest): MutationReceipt =
                    MutationReceipt(1L, 1L, ZdbStatus.OK, ZdbValue.Absent)
                override fun pullChanges(partitionId: String, afterRevision: Long): SyncPullResp =
                    pullChanges(partitionId, afterRevision, null)
                override fun pullChanges(partitionId: String, afterRevision: Long, afterOrdinal: Long?): SyncPullResp {
                    val callIdx = pullCalls.size
                    pullCalls.add(Triple(partitionId, afterRevision, afterOrdinal))
                    if (crashOnPullCall == callIdx) {
                        throw ZdbException(ZdbStatus.INTERNAL_ERROR, "Simulated crash on pull page $callIdx")
                    }
                    val matching = journalEvents.filter { ev ->
                        if (ev.partitionId != partitionId) return@filter false
                        val evOrd = ev.ordinal.toLong() and 0xFFFFFFFFL
                        if (afterOrdinal != null) {
                            ev.revision > afterRevision || (ev.revision == afterRevision && evOrd > afterOrdinal)
                        } else {
                            ev.revision > afterRevision
                        }
                    }
                    val page = matching.take(2)
                    val hasMore = matching.size > 2
                    val lastEv = page.lastOrNull()
                        ?: return SyncPullResp(1L, afterRevision, 0L, 1L, emptyList(), hasMore = false, lastOrdinal = null)
                    val moreInSameRev = matching.drop(page.size).any { it.revision == lastEv.revision }
                    val lastOrd = if (moreInSameRev) (lastEv.ordinal.toLong() and 0xFFFFFFFFL) else null
                    return SyncPullResp(1L, lastEv.revision, 0L, 1L, page, hasMore = hasMore, lastOrdinal = lastOrd)
                }
                override fun close() {}
            }

            // 1. Multi-page mid-revision reconnect + crash-resume without losing events
            val store1 = OfflineStore(offlineDir)
            val client1 = ZdbClient(transport, store1, online = false)
            assertThrows(ZdbException::class.java) {
                client1.reconnect(partitions = listOf("orgs"))
            }
            assertEquals(PartitionJournalCheckpoint(5L, 1L), store1.partitionCheckpoint("orgs"))
            assertNotNull(store1.cachedRecord("/orgs/acme/posts/p1"))
            assertNotNull(store1.cachedRecord("/orgs/acme/posts/p2"))
            assertNull(store1.cachedRecord("/orgs/acme/posts/p3"))

            // Reload from disk -> durable (5L, 1L) checkpoint survives crash
            crashOnPullCall = null
            val store2 = OfflineStore(offlineDir)
            assertEquals(PartitionJournalCheckpoint(5L, 1L), store2.partitionCheckpoint("orgs"))
            val client2 = ZdbClient(transport, store2, online = false)
            val rep = client2.reconnect(partitions = listOf("orgs"))
            assertEquals(3, rep.pulledEvents)
            assertEquals(PartitionJournalCheckpoint(6L, null), store2.partitionCheckpoint("orgs"))
            assertEquals(Triple("orgs", 0L, null), pullCalls[0])
            assertEquals(Triple("orgs", 5L, 1L), pullCalls[2])
            assertEquals(Triple("orgs", 5L, null), pullCalls[3])
            for (i in 1..5) {
                assertNotNull(store2.cachedRecord("/orgs/acme/posts/p$i"), "Missing p$i after crash-resume")
            }

            // 2. Unsigned Long ordinal > Int.MAX_VALUE persists durably in OfflineStore without becoming negative
            val highOrd = 0x80000005L
            store2.applySyncPull(
                SyncPullResp(1L, 7L, 0L, 1L, emptyList(), hasMore = true, lastOrdinal = highOrd),
                partitionId = "orgs"
            )
            val reloadedHigh = OfflineStore(offlineDir)
            assertEquals(PartitionJournalCheckpoint(7L, highOrd), reloadedHigh.partitionCheckpoint("orgs"))
            assertTrue((reloadedHigh.partitionCheckpoint("orgs").ordinal ?: -1L) > Int.MAX_VALUE.toLong())

            // 3. RECEIPT_EXPIRED onConflict resolver retryWith fresh mutationId, discard, and durable pendingConflicts
            serverRecords["/orgs/acme/posts/p1"] = RecordEnvelope(
                "orgs",
                "/orgs/acme/posts/p1",
                12L,
                2L,
                false,
                ZdbValue.ObjectVal(mapOf("title" to ZdbValue.Str("ServerV2")))
            )
            conflictByMutId["m-expired-retry"] = ZdbStatus.RECEIPT_EXPIRED
            conflictByMutId["m-cas-discard"] = ZdbStatus.CAS_CONFLICT
            conflictByMutId["m-no-resolver"] = ZdbStatus.RECEIPT_EXPIRED

            val seenStatuses = ArrayList<ZdbStatus>()
            val conflictStoreDir = tempDir("offline_conflicts")
            try {
                val cStore = OfflineStore(conflictStoreDir)
                val cClient = ZdbClient(
                    transport = transport,
                    store = cStore,
                    online = false,
                    onConflict = { ctx ->
                        seenStatuses.add(ctx.status)
                        if (ctx.status == ZdbStatus.RECEIPT_EXPIRED) {
                            ctx.retryWith(ZdbValue.ObjectVal(mapOf("title" to ZdbValue.Str("MergedAfterExpired"))))
                        } else {
                            ctx.discard()
                        }
                    }
                )
                cClient.at("/orgs/acme/posts/p1").set(
                    ZdbValue.ObjectVal(mapOf("title" to ZdbValue.Str("LocalOld"))),
                    MutationOptions(mutationId = "m-expired-retry")
                )
                cClient.at("/orgs/acme/posts/p2").set(
                    ZdbValue.ObjectVal(mapOf("title" to ZdbValue.Str("DiscardMe"))),
                    MutationOptions(mutationId = "m-cas-discard")
                )

                val cRep = cClient.reconnect(partitions = listOf("orgs"))
                assertEquals(1, cRep.flushedCount)
                assertEquals(1, cRep.rejected.size)
                assertEquals(ZdbStatus.CAS_CONFLICT, cRep.rejected[0].error.status)
                assertEquals(listOf(ZdbStatus.RECEIPT_EXPIRED, ZdbStatus.CAS_CONFLICT), seenStatuses)
                assertTrue(cClient.pendingConflicts().isEmpty())
                val retried = sentMutations.firstOrNull { it.path == "/orgs/acme/posts/p1" && it.mutationId != "m-expired-retry" }
                assertNotNull(retried)
                assertEquals(
                    ZdbValue.Str("MergedAfterExpired"),
                    (retried!!.payload as ZdbValue.ObjectVal).fields["title"]
                )

                // No resolver -> durable pendingConflicts() retains rejected entry across restart
                val noResolverClient = ZdbClient(transport = transport, store = cStore, online = false, onConflict = null)
                noResolverClient.at("/orgs/acme/posts/p3").set(
                    ZdbValue.ObjectVal(mapOf("title" to ZdbValue.Str("NeedsReview"))),
                    MutationOptions(mutationId = "m-no-resolver")
                )
                val repNoRes = noResolverClient.reconnect(partitions = listOf("orgs"))
                assertEquals(1, repNoRes.rejected.size)
                assertEquals(0, cStore.pendingCount())
                assertEquals(1, noResolverClient.pendingConflicts().size)
                assertEquals("m-no-resolver", noResolverClient.pendingConflicts()[0].mutation.mutationId)
                assertEquals(ZdbStatus.RECEIPT_EXPIRED, noResolverClient.pendingConflicts()[0].status)

                val reloadedConflicts = OfflineStore(conflictStoreDir)
                assertEquals(1, reloadedConflicts.pendingConflicts().size)
                assertEquals("m-no-resolver", reloadedConflicts.pendingConflicts()[0].mutation.mutationId)
            } finally {
                conflictStoreDir.deleteRecursively()
            }
        } finally {
            offlineDir.deleteRecursively()
        }
    }

    private fun note(name: String, revision: Long) = RecordEnvelope(
        "notes", "/notes/$name", revision, 1L, false, ZdbValue.ObjectVal(mapOf("rank" to ZdbValue.Int64(revision)))
    )

    private class SnapshotTransport : ZdbTransport by MockIdentityTransport() {
        lateinit var query: (QueryRequest) -> QueryResponse
        var pull: (String, Long, Long?) -> SyncPullResp = { pid, rev, ord ->
            SyncPullResp(1L, rev, 0L, 1L, emptyList(), lastOrdinal = ord, snapshotRequired = pid == "notes")
        }

        override fun executeQuery(req: QueryRequest) = query(req)
        override fun pullChanges(
            partitionId: String, afterRevision: Long, expectedEpoch: Long?, afterOrdinal: Long?
        ) = pull(partitionId, afterRevision, afterOrdinal)
    }

    @Test
    fun interruptedEpochRecoveryRemembersPathsAndWatchPartitionsAfterReopen() {
        for (forced in listOf(false, true)) {
            val dir = Files.createTempDirectory("resume-epoch").toFile()
            try {
                val store = OfflineStore(dir)
                store.putRecords(listOf(note("a", 6), note("b", 7)), 1L)
                val transport = SnapshotTransport()
                val client = ZdbClient(transport, store, online = false)
                val stop = client.at("/watch").orderBy("rank", SortDirection.ASC).watch {}
                val pulls = mutableListOf<String>()
                transport.pull = { id, rev, ord ->
                    pulls.add(id)
                    assertNull(ord)
                    if (rev == 7L) {
                        if (forced) throw ZdbException(ZdbStatus.FORCE_RESYNC, "reset")
                        SyncPullResp(2L, 9L, 0L, 1L, emptyList())
                    } else {
                        assertEquals(0L, rev)
                        if (id == "notes") throw ZdbException(ZdbStatus.CURSOR_EXPIRED, "expired")
                        SyncPullResp(2L, 0L, 0L, 1L, emptyList())
                    }
                }
                transport.query = { throw java.io.IOException("snapshot unavailable") }
                val interrupted = client.reconnect()
                assertTrue(interrupted.epochReset && interrupted.incomplete)
                assertTrue("watch" in pulls)
                stop()
                val reopened = OfflineStore(dir)
                assertNull(reopened.cachedRecord("/notes/a"))
                assertEquals(setOf("notes"), reopened.recoveryPartitions())
                val reads = mutableListOf<String>()
                transport.query = { req ->
                    assertTrue(req.exactGet)
                    reads.add(req.path)
                    val row = if (req.path == "/notes/a") note("a", 10) else note("b", 12)
                    QueryResponse(row.revision, 2L, 1L, listOf(row), null, emptyList())
                }
                val retry = ZdbClient(transport, reopened, online = false)
                assertFalse(retry.reconnect().incomplete)
                assertEquals(listOf("/notes/a", "/notes/b"), reads)
                val done = OfflineStore(dir)
                assertTrue(done.recoveryPartitions().isEmpty())
                assertEquals(10L, done.partitionCheckpoint("notes").revision)
                assertEquals(12L, done.cachedRecord("/notes/b")?.revision)
            } finally {
                dir.deleteRecursively()
            }
        }
    }

    @Test
    fun failedRefreshSurvivesReopenAndReplaysFromEarliestSnapshot() {
        val dir = java.nio.file.Files.createTempDirectory("snapshot-retry").toFile()
        try {
            val store = OfflineStore(dir)
            store.putRecords(listOf(note("a", 3), note("b", 4)), 1L)
            store.applySyncPull(SyncPullResp(1L, 4L, 0L, 1L, emptyList(), true, 7L), "notes")
            val transport = SnapshotTransport()
            transport.query = { req ->
                assertTrue(req.exactGet)
                if (req.path == "/notes/b") throw java.io.IOException("lost connection")
                QueryResponse(10L, 1L, 1L, listOf(note("a", 10)), null, emptyList())
            }
            val client = ZdbClient(transport, store, online = false)
            assertTrue(client.reconnect().incomplete)
            val retry = OfflineStore(dir)
            assertEquals(3L, retry.cachedRecord("/notes/a")?.revision)
            assertEquals(4L, retry.cachedRecord("/notes/b")?.revision)
            assertEquals(4L, retry.partitionCheckpoint("notes").revision)
            assertEquals(7L, retry.partitionCheckpoint("notes").normalizedOrdinal)

            transport.query = { req ->
                val row = if (req.path == "/notes/a") note("a", 10) else note("b", 12)
                QueryResponse(row.revision, 1L, 1L, listOf(row), null, emptyList())
            }
            val resumed = ZdbClient(transport, retry, online = false)
            assertFalse(resumed.reconnect().incomplete)
            assertEquals(10L, retry.partitionCheckpoint("notes").revision)
            assertNull(retry.partitionCheckpoint("notes").normalizedOrdinal)
            transport.pull = { pid, rev, ord ->
                assertEquals(10L, rev)
                assertNull(ord)
                val events = listOf("a", "b").mapIndexed { index, key ->
                    ChangeEvent(pid, 11L, index, 11L, "interleaved", "/notes/$key",
                        ChangeOp.UPDATE, emptyList(), ZdbValue.Absent, note(key, 11).payload)
                }
                SyncPullResp(1L, 11L, 0L, 1L, events)
            }
            resumed.reconnect()
            assertEquals(11L, retry.cachedRecord("/notes/a")?.revision)
            assertEquals(12L, retry.cachedRecord("/notes/b")?.revision)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun emptyCustomPartitionNeverBecomesACollectionPath() {
        val store = OfflineStore()
        store.boundaries.addRule("/orgs/\$orgId/messages/\$messageId", "orgId")
        val transport = SnapshotTransport()
        val client = ZdbClient(transport, store, online = false)
        store.setPartitionRevision("notes", 4L, 1L)
        val queries = mutableListOf<String>()
        transport.query = {
            queries.add(it.path)
            QueryResponse(0L, 1L, 0L, emptyList(), null, emptyList())
        }
        assertTrue(client.reconnect().incomplete)
        assertTrue(queries.isEmpty())
        assertEquals(4L, store.partitionCheckpoint("notes").revision)
    }

    @Test
    fun changeGenerationsAreOptionalAndAuthoritative() {
        val request = ZdbWireCodec.encodeSyncPullReq(1, "x", 0, generations = true)
        assertEquals(1, ZdbWireCodec.decodeFrame(request).header.flags)
        val bytes = java.util.Base64.getDecoder().decode("AQAAAAAAAAABAAAAAAAAAAAAAAAAAAAAAQAAAAAAAAABAAAAAQAAAHgBAAAAAAAAAAAAAAABAAAAAAAAAAEAAAAxBgAAAC94LzFfMAAAAAAAAAoCAAAABAAAAGRhdGEHAAAAAAUAAABvd25lcgYBAAAAcwD/////AgcAAAAAAAAA")
        val page = ZdbWireCodec.decodeSyncPullResp(bytes)
        val base = ZdbWireCodec.decodeSyncPullResp(bytes.copyOf(bytes.size - 9))
        assertEquals(7L, page.events.single().generation)
        assertNull(base.events.single().generation)
        assertEquals(page, ZdbWireCodec.decodeSyncPullResp(
            ZdbWireCodec.decodeFrame(ZdbWireCodec.encodeSyncPullResp(1, page)).payload))
        for (missing in 1..8) {
            assertThrows(ZdbException::class.java) { ZdbWireCodec.decodeSyncPullResp(bytes.copyOf(bytes.size - missing)) }
        }
        bytes[bytes.size - 8] = 0
        assertNull(ZdbWireCodec.decodeSyncPullResp(bytes).events.single().generation)
        bytes[bytes.size - 9] = 1
        assertThrows(ZdbException::class.java) { ZdbWireCodec.decodeSyncPullResp(bytes) }
        val store = OfflineStore()
        store.applyChangeEvents(base.events)
        assertEquals(0L, store.cachedRecord("/x/1_0")?.generation)
        store.applyChangeEvents(page.events)
        assertEquals(7L, store.cachedRecord("/x/1_0")?.generation)
    }

    @Test
    fun maskedEmptyPageRetainsSplitCheckpointAndReportsExpirationSeparately() {
        for (gcFloor in listOf(0L, 3L, 7L)) {
            val dir = java.nio.file.Files.createTempDirectory("empty-watch").toFile()
            try {
                val store = OfflineStore(dir)
                val transport = SnapshotTransport()
                val client = ZdbClient(transport, store, online = false)
                val stop = client.at("/notes").orderBy("rank", SortDirection.ASC).watch {}
                val tombstone = RecordEnvelope("notes", "/notes/gone", 5L, 7L, true, ZdbValue.Absent)
                store.putRecord(tombstone, 1L)
                store.putRecord(note("deleted", 3), 1L)
                store.applySyncPull(SyncPullResp(1L, 6L, 0L, 1L, emptyList(), true, 7L), "notes")
                val paths = mutableListOf<String>()
                var pulls = 0
                transport.pull = { pid, rev, ord ->
                    assertEquals("notes", pid)
                    assertEquals(6L, rev)
                    assertEquals(7L, ord)
                    pulls++
                    if (rev < gcFloor) throw ZdbException(ZdbStatus.CURSOR_EXPIRED, "expired")
                    SyncPullResp(1L, rev, 0L, 1L, emptyList(), lastOrdinal = ord, snapshotRequired = true)
                }
                transport.query = {
                    paths.add(it.path)
                    QueryResponse(0L, 1L, 0L, emptyList(), null, emptyList())
                }
                repeat(2) {
                    val report = client.reconnect()
                    assertFalse(report.incomplete || report.epochReset)
                    assertEquals(gcFloor == 7L, report.cursorExpired)
                    val reopened = OfflineStore(dir)
                    assertEquals(tombstone, reopened.cachedEnvelopeIncludingTombstone("/notes/gone"))
                    assertNull(reopened.cachedRecord("/notes/deleted"))
                    assertEquals(PartitionJournalCheckpoint(6L, 7L), reopened.partitionCheckpoint("notes"))
                }
                assertEquals(2, pulls)
                assertEquals(listOf("/notes", "/notes/deleted", "/notes"), paths)
                stop()
            } finally {
                dir.deleteRecursively()
            }
        }
    }

    @Test
    fun exactRefreshWindowsAreBoundedAndRetryOnlyTheInterruptedPath() {
        val store = OfflineStore()
        val serial = SnapshotTransport()
        val calls = mutableListOf<String>()
        var busy = 0
        var peak = 0
        var stale = false
        fun page(req: QueryRequest): QueryResponse {
            val epoch = if (stale && req.path == "/notes/12") 2L else 1L
            val revision = if (stale) 12L else 6L
            return QueryResponse(revision, epoch, 1L, listOf(note(req.path.substringAfterLast('/'), revision)), null, emptyList())
        }
        serial.query = { req -> calls.add(req.path); page(req) }
        val channel = object : ConcurrentQueryTransport, ZdbTransport by serial {
            override suspend fun query(req: QueryRequest): QueryResponse {
                assertTrue(req.exactGet)
                calls.add(req.path)
                peak = maxOf(peak, ++busy)
                try {
                    kotlinx.coroutines.yield()
                    if (!stale && req.path == "/notes/02") throw java.io.IOException("disconnected")
                    return page(req)
                } finally { busy-- }
            }
        }
        val client = ZdbClient(channel, store, online = false)
        val rows = (0..19).map { note(it.toString().padStart(2, '0'), 1L) }
        store.putRecords(rows, 1L)
        assertFalse(client.reconnect().incomplete)
        assertEquals(8, peak)
        assertEquals(21, calls.size)
        assertEquals(2, calls.count { it == "/notes/02" })
        assertEquals(6L, store.partitionCheckpoint("notes").revision)
        stale = true
        assertTrue(client.reconnect().incomplete)
        assertEquals(6L, store.partitionCheckpoint("notes").revision)
        assertTrue(rows.all { store.cachedRecord(it.path)?.revision == 6L })
        assertEquals(0, busy)
    }

    @Test
    fun completeQueryPageReplacesCoveredReadsOnly() {
        val store = OfflineStore()
        val transport = SnapshotTransport()
        val client = ZdbClient(transport, store, online = false)
        val stop = client.at("/notes").orderBy("rank", SortDirection.ASC).watch {}
        val rows = (1..100).map { note(it.toString(), 3L) }
        store.putRecords(rows + note("other", 2L), 1L)
        val calls = mutableListOf<String>()
        transport.query = { req ->
            calls.add(req.path)
            if (req.exactGet) QueryResponse(9L, 1L, 1L, listOf(note("other", 9L)), null, emptyList())
            else QueryResponse(8L, 1L, 100L, rows, null, emptyList())
        }
        assertFalse(client.reconnect().incomplete)
        assertEquals(listOf("/notes", "/notes/other"), calls)
        assertEquals(8L, store.partitionCheckpoint("notes").revision)
        assertTrue(rows.all { it == store.cachedRecord(it.path) })
        assertEquals(9L, store.cachedRecord("/notes/other")?.revision)
        stop()
    }

    @Test
    fun refreshPagesOnlyWatchedPartitionAndRequiresEveryPage() {
        for (cap in listOf(1, 2)) {
            val store = OfflineStore()
            val transport = SnapshotTransport()
            val client = ZdbClient(transport, store, online = false, maxSyncPullPages = cap)
            val old = PageCursor(1L, 7L, 1L, 3L, listOf(ZdbValue.Int64(1L)), "/notes/old")
            val stop = client.at("/notes").orderBy("rank", SortDirection.ASC)
                .select("rank").include("owner").cursor(old).watch {}
            val other = client.at("/other").orderBy("rank", SortDirection.ASC).watch {}
            store.setPartitionRevision("notes", 4L, 1L)
            store.setPartitionRevision("other", 90L, 1L)
            transport.query = { req ->
                assertEquals("/notes", req.path)
                assertEquals(1, req.orderBy.size)
                assertTrue(req.projection.isEmpty() && req.includeRefs.isEmpty())
                val first = req.pageCursor == null
                val cursor = PageCursor(1L, 23L, 1L, 15L, listOf(ZdbValue.Int64(12L)), "/notes/a")
                if (!first) assertEquals(cursor, req.pageCursor)
                QueryResponse(15L, 1L, 1L, listOf(if (first) note("a", 12) else note("b", 13)),
                    if (first) cursor else null, emptyList())
            }
            val report = client.reconnect()
            assertEquals(cap == 1, report.incomplete)
            assertEquals(if (cap == 1) 4L else 15L, store.partitionCheckpoint("notes").revision)
            assertEquals(90L, store.partitionCheckpoint("other").revision)
            assertEquals(cap == 1, store.cachedRecord("/notes/a") == null)
            assertEquals(cap == 1, store.cachedRecord("/notes/b") == null)
            stop()
            other()
        }
    }

    @Test
    fun refreshRejectsStaleForeignAndMixedEpochPages() {
        for (mode in listOf("concurrent", "foreign", "epoch", "identity", "denied")) {
            val store = OfflineStore()
            store.putRecord(note("a", 3), 1L)
            store.setPartitionRevision("notes", 4L)
            val transport = SnapshotTransport()
            val client = ZdbClient(transport, store, online = false)
            transport.pull = { _, _, _ -> throw ZdbException(ZdbStatus.CURSOR_EXPIRED, "expired") }
            transport.query = {
                if (mode == "identity") store.beginAuthTransition()
                if (mode == "concurrent") store.putRecord(note("a", 42))
                if (mode == "denied") throw ZdbException(ZdbStatus.PERMISSION_DENIED, "revoked")
                val row = if (mode == "foreign") note("a", 8).copy(partitionId = "other") else note("a", 8)
                QueryResponse(8L, if (mode == "epoch") 2L else 1L, 1L, listOf(row), null, emptyList())
            }
            if (mode == "identity" || mode == "denied") {
                val err = assertThrows(ZdbException::class.java) { client.reconnect() }
                assertEquals(ZdbStatus.PERMISSION_DENIED, err.status)
                assertNull(store.cachedRecord("/notes/a"))
            } else {
                assertTrue(client.reconnect().incomplete)
                assertEquals(if (mode == "concurrent") 42L else 3L, store.cachedRecord("/notes/a")?.revision)
                assertEquals(4L, store.partitionCheckpoint("notes").revision)
            }
        }
    }

    @Test
    fun epochChangeMidReconnectAndIncompleteFlagAndUnsignedOrdinal() {
        data class PullCall(val pid: String, val afterRev: Long, val expectedEpoch: Long?, val afterOrd: Long?)

        // 1. Epoch mismatch in SyncPullResp discards obsolete-cursor response and restarts cleanly from (0L, null)
        run {
            val store = OfflineStore()
            store.putRecord(
                RecordEnvelope("orgs", "/orgs/acme/posts/stale", 50L, 1L, false, ZdbValue.ObjectVal(mapOf("title" to ZdbValue.Str("StaleEpoch1")))),
                databaseEpoch = 1L
            )
            store.setPartitionRevision("orgs", 50L, databaseEpoch = 1L)

            val calls = ArrayList<PullCall>()
            val transport = object : ZdbTransport {
                override val defaultClientId = "epoch-kt"
                override fun nextMutationId() = "epoch-m"
                override fun authenticate(token: String) = AuthResp(true, "epoch-user", 1L)
                override fun executeQuery(req: QueryRequest) = QueryResponse(1L, 2L, 0L, emptyList(), null, emptyList())
                override fun executeExplain(req: QueryRequest) = ExplainReport(0, null, "", 0L, 0L, 0L, 0L, 0L)
                override fun executeMutate(env: MutationEnvelope) = MutationReceipt(1L, 1L, ZdbStatus.OK, env.payload)
                override fun executeTx(tx: TxRequest) = MutationReceipt(1L, 1L, ZdbStatus.OK, ZdbValue.Absent)
                override fun pullChanges(partitionId: String, afterRevision: Long) =
                    pullChanges(partitionId, afterRevision, null, null)
                override fun pullChanges(partitionId: String, afterRevision: Long, expectedEpoch: Long?, afterOrdinal: Long?): SyncPullResp {
                    calls.add(PullCall(partitionId, afterRevision, expectedEpoch, afterOrdinal))
                    return if (afterRevision == 50L) {
                        SyncPullResp(
                            databaseEpoch = 2L,
                            currentRevision = 51L,
                            gcFloorRevision = 0L,
                            securityVersion = 1L,
                            events = listOf(
                                ChangeEvent(partitionId, 51L, 0, 51L, "m-obs", "/orgs/acme/posts/obsolete", ChangeOp.INSERT, emptyList(), ZdbValue.Absent, ZdbValue.ObjectVal(mapOf("title" to ZdbValue.Str("MustDiscard"))))
                            ),
                            hasMore = false,
                            lastOrdinal = null
                        )
                    } else {
                        SyncPullResp(
                            databaseEpoch = 2L,
                            currentRevision = 3L,
                            gcFloorRevision = 0L,
                            securityVersion = 1L,
                            events = listOf(
                                ChangeEvent(partitionId, 3L, 0, 3L, "m-fresh", "/orgs/acme/posts/fresh", ChangeOp.INSERT, emptyList(), ZdbValue.Absent, ZdbValue.ObjectVal(mapOf("title" to ZdbValue.Str("FreshEpoch2"))))
                            ),
                            hasMore = false,
                            lastOrdinal = null
                        )
                    }
                }
                override fun close() {}
            }

            val client = ZdbClient(transport, store, online = false)
            val rep = client.reconnect(partitions = listOf("orgs"))
            assertTrue(rep.epochReset)
            assertFalse(rep.incomplete)
            assertEquals(1, rep.pulledEvents)
            assertEquals(2L, store.metadata().databaseEpoch)
            assertNull(store.cachedRecord("/orgs/acme/posts/stale"))
            assertNull(store.cachedRecord("/orgs/acme/posts/obsolete"))
            assertNotNull(store.cachedRecord("/orgs/acme/posts/fresh"))
            assertEquals(
                listOf(
                    PullCall("orgs", 50L, 1L, null),
                    PullCall("orgs", 0L, 2L, null)
                ),
                calls
            )
        }

        // 2. FORCE_RESYNC from server clears cache & checkpoints and restarts cleanly from (0L, null)
        run {
            val store = OfflineStore()
            store.putRecord(
                RecordEnvelope("orgs", "/orgs/acme/posts/old", 20L, 1L, false, ZdbValue.ObjectVal(mapOf("title" to ZdbValue.Str("Old")))),
                databaseEpoch = 1L
            )
            store.setPartitionRevision("orgs", 20L, databaseEpoch = 1L)

            val calls = ArrayList<PullCall>()
            val transport = object : ZdbTransport {
                override val defaultClientId = "epoch-kt"
                override fun nextMutationId() = "epoch-m"
                override fun authenticate(token: String) = AuthResp(true, "epoch-user", 1L)
                override fun executeQuery(req: QueryRequest) = QueryResponse(1L, 3L, 0L, emptyList(), null, emptyList())
                override fun executeExplain(req: QueryRequest) = ExplainReport(0, null, "", 0L, 0L, 0L, 0L, 0L)
                override fun executeMutate(env: MutationEnvelope) = MutationReceipt(1L, 1L, ZdbStatus.OK, env.payload)
                override fun executeTx(tx: TxRequest) = MutationReceipt(1L, 1L, ZdbStatus.OK, ZdbValue.Absent)
                override fun pullChanges(partitionId: String, afterRevision: Long) =
                    pullChanges(partitionId, afterRevision, null, null)
                override fun pullChanges(partitionId: String, afterRevision: Long, expectedEpoch: Long?, afterOrdinal: Long?): SyncPullResp {
                    calls.add(PullCall(partitionId, afterRevision, expectedEpoch, afterOrdinal))
                    if (expectedEpoch == 1L) {
                        throw ZdbException(ZdbStatus.FORCE_RESYNC, "database_epoch mismatch")
                    }
                    return SyncPullResp(
                        databaseEpoch = 3L,
                        currentRevision = 4L,
                        gcFloorRevision = 0L,
                        securityVersion = 1L,
                        events = listOf(
                            ChangeEvent(partitionId, 4L, 0, 4L, "m-ep3", "/orgs/acme/posts/ep3", ChangeOp.INSERT, emptyList(), ZdbValue.Absent, ZdbValue.ObjectVal(mapOf("title" to ZdbValue.Str("Epoch3"))))
                        ),
                        hasMore = false,
                        lastOrdinal = null
                    )
                }
                override fun close() {}
            }

            val client = ZdbClient(transport, store, online = false)
            val rep = client.reconnect(partitions = listOf("orgs"))
            assertTrue(rep.epochReset)
            assertFalse(rep.incomplete)
            assertEquals(1, rep.pulledEvents)
            assertEquals(3L, store.metadata().databaseEpoch)
            assertNull(store.cachedRecord("/orgs/acme/posts/old"))
            assertNotNull(store.cachedRecord("/orgs/acme/posts/ep3"))
            assertEquals(
                listOf(
                    PullCall("orgs", 20L, 1L, null),
                    PullCall("orgs", 0L, null, null)
                ),
                calls
            )
        }

        // 3. maxSyncPullPages cap hit while hasMore == true sets incomplete == true
        run {
            val store = OfflineStore()
            val calls = ArrayList<PullCall>()
            val transport = object : ZdbTransport {
                override val defaultClientId = "epoch-kt"
                override fun nextMutationId() = "epoch-m"
                override fun authenticate(token: String) = AuthResp(true, "epoch-user", 1L)
                override fun executeQuery(req: QueryRequest) = QueryResponse(1L, 1L, 0L, emptyList(), null, emptyList())
                override fun executeExplain(req: QueryRequest) = ExplainReport(0, null, "", 0L, 0L, 0L, 0L, 0L)
                override fun executeMutate(env: MutationEnvelope) = MutationReceipt(1L, 1L, ZdbStatus.OK, env.payload)
                override fun executeTx(tx: TxRequest) = MutationReceipt(1L, 1L, ZdbStatus.OK, ZdbValue.Absent)
                override fun pullChanges(partitionId: String, afterRevision: Long) =
                    pullChanges(partitionId, afterRevision, null, null)
                override fun pullChanges(partitionId: String, afterRevision: Long, expectedEpoch: Long?, afterOrdinal: Long?): SyncPullResp {
                    calls.add(PullCall(partitionId, afterRevision, expectedEpoch, afterOrdinal))
                    val nextRev = afterRevision + 1L
                    return SyncPullResp(
                        databaseEpoch = 1L,
                        currentRevision = nextRev,
                        gcFloorRevision = 0L,
                        securityVersion = 1L,
                        events = listOf(
                            ChangeEvent(partitionId, nextRev, 0, nextRev, "m-$nextRev", "/orgs/acme/posts/p$nextRev", ChangeOp.INSERT, emptyList(), ZdbValue.Absent, ZdbValue.ObjectVal(mapOf("rev" to ZdbValue.Int64(nextRev))))
                        ),
                        hasMore = true,
                        lastOrdinal = null
                    )
                }
                override fun close() {}
            }

            val client = ZdbClient(transport, store, online = false, maxSyncPullPages = 2)
            val rep = client.reconnect(partitions = listOf("orgs"))
            assertTrue(rep.incomplete)
            assertEquals(2, rep.pulledEvents)
            assertEquals(2, calls.size)
        }

        // 4. ChangeEvent.ordinalUnsigned handles values > Int.MAX_VALUE without sign extension
        val highOrdEv = ChangeEvent(
            partitionId = "orgs",
            revision = 1L,
            ordinal = 0x80000005L.toInt(),
            txId = 1L,
            mutationId = "m-hi",
            recordPath = "/orgs/acme/posts/hi",
            op = ChangeOp.INSERT,
            changedFields = emptyList(),
            beforeIndexedFields = ZdbValue.Absent,
            afterOrDelta = ZdbValue.Null
        )
        assertEquals(0x80000005L, highOrdEv.ordinalUnsigned)
    }

    @Test
    fun autoBoundaryRegistryMatchesZigInitAutoAndSupportsOptInRules() {
        val reg = BoundaryRegistry.autoRegistry()

        val rTask = reg.resolve("/tasks/t1")
        assertNotNull(rTask)
        assertEquals("tasks", rTask!!.partitionId)
        assertEquals("/tasks/t1", rTask.boundaryPath)
        assertEquals("", rTask.subpath)
        assertEquals("/auto", rTask.rulePattern)

        val rOrgTask = reg.resolve("/orgs/acme/tasks/t1")
        assertNotNull(rOrgTask)
        assertEquals("orgs", rOrgTask!!.partitionId)
        assertEquals("/orgs/acme/tasks/t1", rOrgTask.boundaryPath)
        assertEquals("", rOrgTask.subpath)
        assertEquals("/auto", rOrgTask.rulePattern)

        val rSub = reg.resolve("/orgs/acme/tasks/t1/title")
        assertNotNull(rSub)
        assertEquals("orgs", rSub!!.partitionId)
        assertEquals("/orgs/acme/tasks/t1", rSub.boundaryPath)
        assertEquals("title", rSub.subpath)
        assertEquals("/auto", rSub.rulePattern)

        // Single-segment collection path has no document boundary; resolves via resolveCollectionPartition
        assertNull(reg.resolve("/tasks"))
        assertNull(reg.resolve("/"))
        assertEquals("tasks", reg.resolveCollectionPartition("/tasks"))
        assertEquals("orgs", reg.resolveCollectionPartition("/orgs/acme/tasks"))

        // OfflineStore defaults to autoRegistry() and overlays /tasks/t1 + /tasks/t1/title cleanly
        val store = OfflineStore()
        assertTrue(store.boundaries.autoBoundary)
        assertEquals("tasks", store.resolvePartitionId("/tasks/t1"))
        assertEquals("tasks", store.resolvePartitionId("/tasks"))
        store.enqueueMutation(
            PendingMutation(
                clientId = "c1",
                mutationId = "m1",
                op = MutationOp.SET,
                path = "/tasks/t1/title",
                payload = ZdbValue.Str("Ship Auto-Boundary")
            )
        )
        val overlaid = store.readWithOverlay("/tasks/t1")
        assertTrue(overlaid.pendingWrites)
        assertEquals(ZdbValue.Str("Ship Auto-Boundary"), (overlaid.data as ZdbValue.ObjectVal).fields["title"])

        // Opt-in explicit boundary rule overrides per-org bucketing while preserving auto-boundary fallback
        reg.addRule(
            pattern = "/orgs/\$orgId/messages/\$messageId",
            partitionSource = "orgId",
            bucketVar = "messageId",
            bucketCount = 8
        )
        val rMsg = reg.resolve("/orgs/acme/messages/m1")
        assertNotNull(rMsg)
        assertEquals("acme#b${ZdbValue.bucketFnv1a("m1", 8)}", rMsg!!.partitionId)
        assertEquals("/orgs/acme/messages/m1", rMsg.boundaryPath)
        assertEquals("", rMsg.subpath)
        assertEquals("tasks", reg.resolve("/tasks/t2")?.partitionId)
    }

    @Test
    fun concurrentAuthTransitionLocksStoreAndPreventsPreviousUserOutboxReplayAsNextUser() {
        val tokenAlice = makeFakeJwt("""{"iss":"https://auth.example.com","aud":"zdb-api","tenant_id":"tenant-1","sub":"alice"}""")
        val tokenBob = makeFakeJwt("""{"iss":"https://auth.example.com","aud":"zdb-api","tenant_id":"tenant-1","sub":"bob"}""")
        val tokenCharlie = makeFakeJwt("""{"iss":"https://auth.example.com","aud":"zdb-api","tenant_id":"tenant-1","sub":"charlie"}""")

        val authEntered = CountDownLatch(1)
        val authRelease = CountDownLatch(1)
        val holdNextAuth = AtomicBoolean(false)
        val failNextAuth = AtomicBoolean(false)

        val transport = object : ZdbTransport {
            override val defaultClientId: String = "kt-auth-race"
            private val lock = Any()
            private var seq = 1L
            private var currentSubject = ""
            val sentMutations = ArrayList<Pair<String, MutationEnvelope>>()
            val sentTxs = ArrayList<Pair<String, TxRequest>>()

            override fun close() {}
            override fun nextMutationId(): String = synchronized(lock) { "auth-race-${seq++}" }

            override fun authenticate(token: String): AuthResp {
                val claims = OfflineIdentityBinding.decodeJwtClaims(token)
                val sub = claims.subject.ifEmpty { token }
                // Simulate server switching the transport session to the new principal BEFORE response returns
                synchronized(lock) { currentSubject = sub }
                if (failNextAuth.compareAndSet(true, false)) {
                    throw ZdbException(ZdbStatus.INTERNAL_ERROR, "Simulated transport drop after AUTH_REQ($sub)")
                }
                if (holdNextAuth.compareAndSet(true, false)) {
                    authEntered.countDown()
                    assertTrue(authRelease.await(5, TimeUnit.SECONDS))
                }
                return AuthResp(authenticated = true, subject = sub, securityVersion = 1L)
            }

            override fun executeQuery(req: QueryRequest): QueryResponse {
                return QueryResponse(1L, 1L, 0L, emptyList(), null, emptyList())
            }

            override fun executeExplain(req: QueryRequest): ExplainReport =
                ExplainReport(0, null, "", 0L, 0L, 0L, 0L, 0L)

            override fun executeMutate(env: MutationEnvelope): MutationReceipt {
                synchronized(lock) {
                    sentMutations.add(currentSubject to env)
                }
                return MutationReceipt(10L, 1L, ZdbStatus.OK, env.payload)
            }

            override fun executeTx(tx: TxRequest): MutationReceipt {
                synchronized(lock) {
                    sentTxs.add(currentSubject to tx)
                }
                return MutationReceipt(11L, 1L, ZdbStatus.OK, ZdbValue.Absent)
            }

            override fun pullChanges(partitionId: String, afterRevision: Long): SyncPullResp =
                SyncPullResp(1L, 1L, 0L, 1L, emptyList())
        }

        val store = OfflineStore()
        val client = ZdbClient(
            transport = transport,
            store = store,
            online = true,
            endpoint = "ws://127.0.0.1:7654/v1/ws",
            database = "prod"
        )

        // 1. Alice authenticates, caches a secret, goes offline, and queues a planted write to a Bob-writable path
        client.authenticate(tokenAlice)
        store.putRecord(
            RecordEnvelope(
                partitionId = "shared",
                path = "/shared/alice-secret",
                revision = 1L,
                generation = 1L,
                deleted = false,
                payload = ZdbValue.ObjectVal(mapOf("secret" to ZdbValue.Str("alice-only")))
            ),
            databaseEpoch = 1L
        )
        client.isOnline = false
        client.at("/shared/bob-only").set(ZdbValue.ObjectVal(mapOf("pwnedBy" to ZdbValue.Str("alice"))))
        assertEquals(1, store.pendingCount())

        // 2. Client goes online and starts authenticate(Bob); transport switches principal to Bob and pauses mid-flight
        client.isOnline = true
        holdNextAuth.set(true)
        val authErr = AtomicReference<Throwable?>(null)
        val authThread = Thread {
            try {
                client.authenticate(tokenBob)
            } catch (t: Throwable) {
                authErr.set(t)
            }
        }
        authThread.start()
        assertTrue(authEntered.await(5, TimeUnit.SECONDS))

        // 3. While authenticate(Bob) is paused mid-flight AFTER transport principal switched to Bob:
        //    store MUST be locked, and concurrent reconnect(), put/set, get, and transaction MUST fail closed!
        assertTrue(store.isIdentityLocked)
        assertTrue(store.isAuthTransitionInProgress)
        assertEquals(0, store.pendingCount())
        assertTrue(store.pendingOutbox().isEmpty())
        assertNull(store.cachedRecord("/shared/alice-secret"))

        val reconnectErr = AtomicReference<Throwable?>(null)
        val reconnectThread = Thread {
            try {
                client.reconnect()
            } catch (t: Throwable) {
                reconnectErr.set(t)
            }
        }
        val mutateErr = AtomicReference<Throwable?>(null)
        val mutateThread = Thread {
            try {
                client.at("/shared/x").set(ZdbValue.ObjectVal(mapOf("v" to ZdbValue.Int64(1L))))
            } catch (t: Throwable) {
                mutateErr.set(t)
            }
        }
        reconnectThread.start()
        mutateThread.start()
        reconnectThread.join(5000)
        mutateThread.join(5000)

        val rEx = reconnectErr.get() as? ZdbException
        assertNotNull(rEx, "Concurrent reconnect() during authenticate() must fail closed")
        assertEquals(ZdbStatus.PERMISSION_DENIED, rEx!!.status)

        val mEx = mutateErr.get() as? ZdbException
        assertNotNull(mEx, "Concurrent set() during authenticate() must fail closed")
        assertEquals(ZdbStatus.PERMISSION_DENIED, mEx!!.status)

        val getEx = assertThrows(ZdbException::class.java) {
            client.at("/shared/alice-secret").get()
        }
        assertEquals(ZdbStatus.PERMISSION_DENIED, getEx.status)

        val txEx = assertThrows(ZdbException::class.java) {
            client.at("/").transaction(
                partitionId = "shared",
                ops = listOf(TxSubOp(MutationOp.SET, "/shared/tx-x", payload = ZdbValue.ObjectVal(mapOf("v" to ZdbValue.Int64(1L)))))
            )
        }
        assertEquals(ZdbStatus.PERMISSION_DENIED, txEx.status)

        assertTrue(transport.sentMutations.isEmpty(), "ZERO mutations may be sent while authenticate(Bob) is in flight")
        assertTrue(transport.sentTxs.isEmpty(), "ZERO transactions may be sent while authenticate(Bob) is in flight")

        // 4. Resume authenticate(Bob) -> completes cleanly, quarantines Alice's outbox, wipes Alice's cache
        authRelease.countDown()
        authThread.join(5000)
        assertNull(authErr.get(), "authenticate(Bob) should complete cleanly")
        assertFalse(store.isIdentityLocked)
        assertFalse(store.isAuthTransitionInProgress)
        assertEquals("bob", store.boundIdentity()?.subject)
        assertEquals(0, store.pendingCount())
        assertEquals(1, store.quarantinedOutbox().size)
        assertEquals("/shared/bob-only", store.quarantinedOutbox()[0].entries[0].path)
        assertNull(store.cachedRecord("/shared/alice-secret"))
        assertTrue(transport.sentMutations.isEmpty(), "ZERO of Alice's queued mutations may ever be sent as Bob")

        // 5. Bob's own write now executes cleanly as Bob
        val bobReceipt = client.at("/shared/bob-own").set(ZdbValue.ObjectVal(mapOf("author" to ZdbValue.Str("bob"))))
        assertEquals(ZdbStatus.OK, bobReceipt.status)
        assertEquals(1, transport.sentMutations.size)
        assertEquals("bob", transport.sentMutations[0].first)
        assertEquals("/shared/bob-own", transport.sentMutations[0].second.path)

        // 6. Failed transport.authenticate() MUST keep store locked (fail-closed) until subsequent valid authenticate()
        client.isOnline = false
        client.at("/shared/bob-offline").set(ZdbValue.ObjectVal(mapOf("v" to ZdbValue.Str("bob-pending"))))
        assertEquals(1, store.pendingCount())
        client.isOnline = true
        failNextAuth.set(true)
        assertThrows(ZdbException::class.java) {
            client.authenticate(tokenCharlie)
        }
        assertTrue(store.isIdentityLocked, "Store must remain locked after transport.authenticate() throws")
        assertFalse(store.isAuthTransitionInProgress)
        assertEquals(ZdbStatus.PERMISSION_DENIED, assertThrows(ZdbException::class.java) { client.reconnect() }.status)
        assertEquals(
            ZdbStatus.PERMISSION_DENIED,
            assertThrows(ZdbException::class.java) {
                client.at("/shared/after-fail").set(ZdbValue.ObjectVal(mapOf("v" to ZdbValue.Int64(2L))))
            }.status
        )
        assertEquals(1, transport.sentMutations.size, "Bob's queued mutation must NOT replay after failed authenticate()")

        // 7. Subsequent valid authenticate(Charlie) succeeds, quarantines Bob's outbox, and unlocks cleanly for Charlie
        client.authenticate(tokenCharlie)
        assertFalse(store.isIdentityLocked)
        assertEquals("charlie", store.boundIdentity()?.subject)
        assertEquals(0, store.pendingCount())
        assertEquals(2, store.quarantinedOutbox().size)
        client.at("/shared/charlie-own").set(ZdbValue.ObjectVal(mapOf("author" to ZdbValue.Str("charlie"))))
        assertEquals(2, transport.sentMutations.size)
        assertEquals("charlie", transport.sentMutations[1].first)
        assertEquals("/shared/charlie-own", transport.sentMutations[1].second.path)
    }
}
