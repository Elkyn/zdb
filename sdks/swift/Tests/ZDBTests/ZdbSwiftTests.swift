import Testing
import Foundation
@testable import ZDB

@Suite("ZDB Swift SDK Tests")
struct ZdbSwiftTests {
    private func makeTempDir(_ name: String) throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("zdb_swift_test_\(name)_\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    @Test("Canonical ZdbValue.compare parity against C-ABI zdb_value_compare")
    func testValueCompareParityWithCAbi() throws {
        let two53: Int64 = 9_007_199_254_740_992
        let samples: [ZdbValue] = [
            .absent,
            .null,
            .bool(false),
            .bool(true),
            .float64(-.infinity),
            .float64(-9223372036854775808.0),
            .int64(Int64.min),
            .float64(-1.5),
            .int64(-1),
            .float64(-0.5),
            .float64(-0.0),
            .int64(0),
            .float64(0.0),
            .float64(0.5),
            .int64(5),
            .float64(5.0),
            .int64(two53),
            .float64(Double(two53)),
            .int64(two53 + 1),
            .float64(9007199254740994.0),
            .int64(Int64.max),
            .float64(9223372036854775808.0),
            .float64(.infinity),
            .float64(.nan),
            .float64(-Double.nan),
            .timestamp(Int64.min),
            .timestamp(1_700_000_000_000_000),
            .string(""),
            .string("a"),
            .string("z"),
            .bytes(Data()),
            .bytes(Data([0x00, 0xff])),
            .reference("/"),
            .reference("/orgs/acme/posts/p1"),
            .array([]),
            .array([.int64(1)]),
            .array([.int64(1), .string("x")]),
            .object([:]),
            .object(["a": .null, "gone": .absent]),
            .object(["a": .null, "z": .int64(1)]),
        ]

        for a in samples {
            for b in samples {
                let swiftCmp = ZdbValue.compare(a, b)
                let cCmp = try ZdbEmbeddedEngine.valueCompare(a, b)
                #expect(swiftCmp == cCmp, "Mismatch comparing \(a) vs \(b)")
            }
        }

        // Exact cross-type equivalences
        #expect(ZdbValue.compare(.int64(0), .float64(-0.0)) == .orderedSame)
        #expect(ZdbValue.compare(.int64(5), .float64(5.0)) == .orderedSame)
        #expect(ZdbValue.compare(.float64(.nan), .float64(-Double.nan)) == .orderedSame)
        #expect(ZdbValue.compare(.int64(two53 + 1), .float64(Double(two53))) == .orderedDescending)
        #expect(ZdbValue.compare(.object(["a": .null, "b": .absent]), .object(["a": .null])) == .orderedSame)
    }

    @Test("FNV-1a 64-bit bucket parity against C-ABI zdb_bucket_fnv1a")
    func testBucketFnv1aParity() {
        #expect(ZdbValue.fnv1a64("foobar") == 0x85944171f73967e8)
        let ids = ["", "a", "foobar", "msg-1", "msg-42", "user_1234567890", "🔥"]
        for id in ids {
            for n: UInt32 in [1, 2, 8, 16, 64] {
                #expect(
                    ZdbValue.bucket(id, n: n) == ZdbEmbeddedEngine.bucketFnv1a(id, n: n),
                    "Bucket mismatch for id=\(id) n=\(n)"
                )
            }
        }
    }

    @Test("WireCodec frame header, cursor, and page cursor roundtrips")
    func testWireCodecRoundtrips() throws {
        let payload = Data("hello-wire".utf8)
        let frame = WireCodec.encodeFrame(msgType: .queryReq, requestId: 42, payload: payload, flags: 0x03)
        let (hdr, decPayload) = try WireCodec.decodeFrame(frame)
        #expect(hdr.magic == WireConstants.magicBytes)
        #expect(hdr.version == WireConstants.protocolVersion)
        #expect(hdr.msgType == .queryReq)
        #expect(hdr.flags == 0x03)
        #expect(hdr.requestId == 42)
        #expect(decPayload == payload)

        let cursor = Cursor(
            databaseEpoch: 7,
            partitionId: "acme",
            revision: 99,
            queryHash: 0xdeadbeef,
            securityVersion: 3,
            partitionCursors: [
                PartitionRevision(partitionId: "acme#b0", revision: 11),
                PartitionRevision(partitionId: "acme#b1", revision: 12),
            ]
        )
        let decCursor = try WireCodec.decodeCursor(WireCodec.encodeCursor(cursor))
        #expect(decCursor == cursor)

        let pc = PageCursor(
            databaseEpoch: 7,
            queryHash: 123,
            securityVersion: 4,
            snapshotRevision: 50,
            lastSortTuple: [.int64(10), .string("hi")],
            lastPath: "/orgs/acme/posts/p9"
        )
        let decPc = try WireCodec.decodePageCursor(WireCodec.encodePageCursor(pc))
        #expect(decPc == pc)
    }

    @Test("Embedded CRUD, subpaths, CAS, delete generation bump, and single-partition transaction")
    func testEmbeddedCrudSubpathsAndTransactions() async throws {
        let dir = try makeTempDir("crud")
        defer { try? FileManager.default.removeItem(at: dir) }

        let engine = try ZdbEmbeddedEngine.open(dataDir: dir.path)
        defer { engine.close() }
        let db = try ZdbClient(transport: engine)

        #expect(ZdbEmbeddedEngine.abiVersion() >= 1)

        // Set record & read
        let r1 = try await db.at("/orgs/acme/posts/p1").set(.object([
            "title": .string("Hello"),
            "likes": .int64(42),
            "author": .reference("/orgs/acme/users/u1"),
            "temp": .string("drop-me"),
        ]))
        #expect(r1.status == .ok)
        #expect(r1.generation == 1)

        // Subpath increment
        _ = try await db.at("/orgs/acme/posts/p1/likes").increment(Int64(1))

        // Patch: absent deletes key, null sets explicit null
        _ = try await db.at("/orgs/acme/posts/p1").patch([
            "temp": .absent,
            "subtitle": .null,
        ])

        let env = try await db.at("/orgs/acme/posts/p1").get()
        #expect(env.source == .server)
        #expect(env.complete)
        #expect(!env.pendingWrites)
        #expect(env.data.objectValue?["likes"] == .int64(43))
        #expect(env.data.objectValue?["temp"] == nil)
        #expect(env.data.objectValue?["subtitle"] == .null)

        // CAS success and CAS conflict
        let currentEnv = try await db.at("/orgs/acme/posts/p2").set(.object(["v": .int64(1)]))
        let casOk = try await db.at("/orgs/acme/posts/p2").compareAndSet(
            expectedRevision: currentEnv.revision,
            expectedGeneration: currentEnv.generation,
            value: .object(["v": .int64(2)])
        )
        #expect(casOk.status == .ok)

        var gotCasConflict = false
        do {
            _ = try await db.at("/orgs/acme/posts/p2").compareAndSet(
                expectedRevision: currentEnv.revision,
                expectedGeneration: currentEnv.generation,
                value: .object(["v": .int64(3)])
            )
        } catch let err as ZdbError {
            gotCasConflict = (err.code == .casConflict)
        }
        #expect(gotCasConflict)

        // Single-partition transaction across two records
        let txReceipt = try await db.at("/").transaction(
            partitionId: "acme",
            ops: [
                TxSubOp(op: .set, path: "/orgs/acme/posts/p3", payload: .object(["likes": .int64(10)])),
                TxSubOp(op: .set, path: "/orgs/acme/posts/p4", payload: .object(["likes": .int64(25)])),
            ]
        )
        #expect(txReceipt.status == .ok)
        let p3 = try await db.at("/orgs/acme/posts/p3/likes").get()
        #expect(p3.data == .int64(10))
        let p4 = try await db.at("/orgs/acme/posts/p4/likes").get()
        #expect(p4.data == .int64(25))

        // Cross-partition transaction must fail with CROSS_PARTITION_TX_NOT_SUPPORTED
        var gotCrossPart = false
        do {
            _ = try await db.at("/").transaction(
                partitionId: "acme",
                ops: [
                    TxSubOp(op: .set, path: "/orgs/other/posts/p1", payload: .object(["likes": .int64(1)])),
                ]
            )
        } catch let err as ZdbError {
            gotCrossPart = (err.code == .crossPartitionTxNotSupported)
        }
        #expect(gotCrossPart)

        // Delete & generation increment on recreate
        let d1 = try await db.at("/orgs/acme/posts/p3").delete()
        #expect(d1.status == .ok)
        let missing = try await db.at("/orgs/acme/posts/p3").get()
        #expect(missing.data.isAbsent)

        let recreated = try await db.at("/orgs/acme/posts/p3").set(.object(["likes": .int64(1)]))
        #expect(recreated.generation == 2)
    }

    @Test("Multi-op transaction targeting the same record boundary")
    func testMultiOpSameRecordTransaction() async throws {
        let dir = try makeTempDir("same_rec_tx")
        defer { try? FileManager.default.removeItem(at: dir) }

        let engine = try ZdbEmbeddedEngine.open(dataDir: dir.path)
        defer { engine.close() }
        let db = try ZdbClient(transport: engine)

        let txReceipt = try await db.at("/").transaction(
            partitionId: "acme",
            ops: [
                TxSubOp(
                    op: .set,
                    path: "/orgs/acme/posts/p3",
                    payload: .object([
                        "title": .string("Draft"),
                        "likes": .int64(10),
                        "temp": .string("ephemeral"),
                    ])
                ),
                TxSubOp(
                    op: .increment,
                    path: "/orgs/acme/posts/p3/likes",
                    payload: .int64(5)
                ),
                TxSubOp(
                    op: .patch,
                    path: "/orgs/acme/posts/p3",
                    payload: .object([
                        "title": .string("Published"),
                        "temp": .absent,
                        "subtitle": .null,
                    ])
                ),
            ]
        )
        #expect(txReceipt.status == .ok)
        #expect(txReceipt.generation == 1)

        let fetched = try await db.at("/orgs/acme/posts/p3").get()
        #expect(fetched.data.objectValue?["likes"] == .int64(15))
        #expect(fetched.data.objectValue?["title"] == .string("Published"))
        #expect(fetched.data.objectValue?["temp"] == nil)
        #expect(fetched.data.objectValue?["subtitle"] == .null)
    }

    @Test("INDEX_REQUIRED error, explicit index registration, sorted query, pagination, and EXPLAIN")
    func testIndexRequiredAndSortedQueryAndExplain() async throws {
        let dir = try makeTempDir("index")
        defer { try? FileManager.default.removeItem(at: dir) }

        let engine = try ZdbEmbeddedEngine.open(dataDir: dir.path)
        defer { engine.close() }
        let db = try ZdbClient(transport: engine)

        for i in 1...5 {
            _ = try await db.at("/orgs/acme/posts/p\(i)").set(.object([
                "likes": .int64(Int64(i * 10)),
                "status": .string("published"),
            ]))
        }

        // Query without index must fail with INDEX_REQUIRED + suggestedIndex
        var gotIndexRequired = false
        var suggested: SuggestedIndex?
        do {
            _ = try await db.at("/orgs/acme/posts")
                .where("likes", ">=", .int64(20))
                .orderBy("likes", .desc)
                .limit(2)
                .list()
        } catch let err as ZdbError {
            gotIndexRequired = (err.code == .indexRequired)
            suggested = err.suggestedIndex
        }
        #expect(gotIndexRequired)
        #expect(suggested != nil)

        // Register explicit index as READY, then write indexed posts in /orgs/beta/posts
        try engine.registerIndex(IndexDef(
            id: 1,
            name: "posts_by_likes_desc",
            collectionPattern: "/orgs/$orgId/posts/$postId",
            kind: .scalar,
            state: .ready,
            fields: [IndexFieldDef(name: "likes", direction: .desc)]
        ))

        for i in 1...5 {
            _ = try await db.at("/orgs/beta/posts/p\(i)").set(.object([
                "likes": .int64(Int64(i * 10)),
                "status": .string("published"),
            ]))
        }

        let page1 = try await db.at("/orgs/beta/posts")
            .where("likes", ">=", .int64(20))
            .orderBy("likes", .desc)
            .limit(2)
            .list()
        #expect(page1.data.count == 2)
        #expect(page1.data[0].payload.objectValue?["likes"] == .int64(50))
        #expect(page1.data[1].payload.objectValue?["likes"] == .int64(40))
        let cursor1 = try #require(page1.nextPageCursor)

        let page2 = try await db.at("/orgs/beta/posts")
            .where("likes", ">=", .int64(20))
            .orderBy("likes", .desc)
            .limit(2)
            .cursor(cursor1)
            .list()
        #expect(page2.data.count == 2)
        #expect(page2.data[0].payload.objectValue?["likes"] == .int64(30))
        #expect(page2.data[1].payload.objectValue?["likes"] == .int64(20))

        let explain = try await db.at("/orgs/beta/posts")
            .where("likes", ">=", .int64(20))
            .orderBy("likes", .desc)
            .explain()
        #expect(explain.indexId == 1)
    }

    @Test("RLS policy enforcement and batch depth-1 ref include")
    func testRlsPolicyEnforcementAndBatchInclude() async throws {
        let dir = try makeTempDir("rls_include")
        defer { try? FileManager.default.removeItem(at: dir) }

        let engine = try ZdbEmbeddedEngine.open(dataDir: dir.path)
        defer { engine.close() }
        let db = try ZdbClient(transport: engine)

        _ = try await db.at("/orgs/acme/users/u1").set(.object(["name": .string("Alice")]))
        _ = try await db.at("/orgs/acme/posts/p1").set(.object([
            "authorId": .string("alice"),
            "authorRef": .reference("/orgs/acme/users/u1"),
            "missingRef": .reference("/orgs/acme/users/missing"),
        ]))
        _ = try await db.at("/orgs/acme/posts/p2").set(.object([
            "authorId": .string("bob"),
        ]))

        // Batch depth-1 include resolution
        let postWithRefs = try await db.at("/orgs/acme/posts/p1")
            .include("authorRef", "missingRef")
            .get()
        #expect(postWithRefs.includedRefs.count == 2)
        let okRef = postWithRefs.includedRefs.first { $0.path == "/orgs/acme/users/u1" }
        #expect(okRef?.status == .ok)
        #expect(okRef?.record?.payload.objectValue?["name"] == .string("Alice"))
        let missingRef = postWithRefs.includedRefs.first { $0.path == "/orgs/acme/users/missing" }
        #expect(missingRef?.status == .notFound)

        // Register RLS policy on posts
        try engine.registerPolicy(
            pattern: "/orgs/$orgId/posts/$postId",
            policy: PolicyDef(canGet: "record.authorId == auth.uid")
        )

        let aliceVal = try engine.getDirect(
            "/orgs/acme/posts/p1",
            authContext: #"{"uid":"alice","authenticated":true}"#
        )
        #expect(aliceVal.objectValue?["authorId"] == .string("alice"))

        var denied = false
        do {
            _ = try engine.getDirect(
                "/orgs/acme/posts/p2",
                authContext: #"{"uid":"alice","authenticated":true}"#
            )
        } catch let err as ZdbError {
            denied = (err.code == .permissionDenied)
        }
        #expect(denied)
    }

    @Test("Offline outbox persistence, optimistic overlay, generation conflict rejection, and database_epoch resync")
    func testOfflineOutboxOptimisticOverlayGenerationConflictAndEpochResync() async throws {
        let dbDir = try makeTempDir("offline_db")
        let offlineDir = try makeTempDir("offline_store")
        defer {
            try? FileManager.default.removeItem(at: dbDir)
            try? FileManager.default.removeItem(at: offlineDir)
        }

        let engine = try ZdbEmbeddedEngine.open(dataDir: dbDir.path)
        defer { engine.close() }
        let db = try ZdbClient(
            transport: engine,
            store: try OfflineStore(storageDir: offlineDir),
            isOnline: true
        )

        // Online seed
        let created = try await db.at("/orgs/acme/posts/p1").set(.object([
            "title": .string("Initial"),
            "likes": .int64(10),
        ]))
        #expect(created.generation == 1)

        let initialRead = try await db.at("/orgs/acme/posts/p1").get()
        #expect(initialRead.source == .server)
        #expect(!initialRead.pendingWrites)

        // Go offline & enqueue optimistic mutations
        db.setOnline(false)
        _ = try await db.at("/orgs/acme/posts/p1/likes").increment(Int64(5))
        _ = try await db.at("/orgs/acme/posts/p1").patch(
            ["title": .string("Offline Edit")],
            options: MutationOptions(recordGeneration: created.generation)
        )

        // 0 ms optimistic overlay read
        let overlayRead = try await db.at("/orgs/acme/posts/p1").get()
        #expect(overlayRead.source == .cache)
        #expect(overlayRead.pendingWrites)
        #expect(overlayRead.data.objectValue?["likes"] == .int64(15))
        #expect(overlayRead.data.objectValue?["title"] == .string("Offline Edit"))

        // Simulate restart: reload OfflineStore from disk
        let reloadedStore = try OfflineStore(storageDir: offlineDir)
        #expect(reloadedStore.pendingCount() == 2)
        let dbReloaded = try ZdbClient(transport: engine, store: reloadedStore, isOnline: false)

        // Replay both mutations cleanly while record is alive
        let reportOk = try await dbReloaded.reconnect(partitions: ["acme"])
        #expect(reportOk.flushedCount == 2)
        #expect(reportOk.rejected.isEmpty)
        #expect(reloadedStore.pendingCount() == 0)

        let syncedRead = try await dbReloaded.at("/orgs/acme/posts/p1").get()
        #expect(syncedRead.source == .server)
        #expect(syncedRead.data.objectValue?["likes"] == .int64(15))
        #expect(syncedRead.data.objectValue?["title"] == .string("Offline Edit"))

        // Verify explicit delete + offline patch with recordGeneration=1 -> zero resurrection!
        let r2 = try await dbReloaded.at("/orgs/acme/posts/p9").set(.object(["name": .string("Alice")]))
        _ = try await dbReloaded.at("/orgs/acme/posts/p9").get() // cache it
        dbReloaded.setOnline(false)
        _ = try await dbReloaded.at("/orgs/acme/posts/p9").patch(
            ["name": .string("Stale Offline")],
            options: MutationOptions(recordGeneration: r2.generation)
        )
        // Delete on server while client is offline
        _ = try await engine.executeMutate(MutationEnvelope(
            clientId: "admin",
            mutationId: "del-p9",
            op: .delete,
            path: "/orgs/acme/posts/p9"
        ))
        let reportConflict = try await dbReloaded.reconnect(partitions: ["acme"])
        #expect(reportConflict.rejected.count == 1)
        #expect(reportConflict.rejected[0].error.code == .recordDeleted)
        let afterServerRead = try await dbReloaded.at("/orgs/acme/posts/p9").get()
        #expect(afterServerRead.data.isAbsent, "Deleted record must never be resurrected")

        // Also verify delete + recreate (generation 2) + offline patch with generation 1 -> GENERATION_MISMATCH
        let r3 = try await dbReloaded.at("/orgs/acme/posts/p10").set(.object(["name": .string("Bob")]))
        dbReloaded.setOnline(false)
        _ = try await dbReloaded.at("/orgs/acme/posts/p10").patch(
            ["name": .string("Stale Gen1")],
            options: MutationOptions(recordGeneration: r3.generation)
        )
        _ = try await engine.executeMutate(MutationEnvelope(
            clientId: "admin",
            mutationId: "del-p10",
            op: .delete,
            path: "/orgs/acme/posts/p10"
        ))
        _ = try await engine.executeMutate(MutationEnvelope(
            clientId: "admin",
            mutationId: "recreate-p10",
            op: .set,
            path: "/orgs/acme/posts/p10",
            payload: .object(["name": .string("Recreated")])
        ))
        let reportGenMismatch = try await dbReloaded.reconnect(partitions: ["acme"])
        #expect(reportGenMismatch.rejected.count == 1)
        #expect(reportGenMismatch.rejected[0].error.code == .generationMismatch)
        let p10After = try await dbReloaded.at("/orgs/acme/posts/p10").get()
        #expect(p10After.data.objectValue?["name"] == .string("Recreated"))

        // Verify database_epoch change triggers clean cache reset
        try reloadedStore.putRecord(
            RecordEnvelope(
                partitionId: "acme",
                path: "/orgs/acme/posts/stale",
                revision: 999,
                generation: 1,
                deleted: false,
                payload: .object(["stale": .bool(true)])
            ),
            databaseEpoch: 1
        )
        let didReset = try reloadedStore.checkAndResetOnEpochChange(2)
        #expect(didReset)
        #expect(reloadedStore.cachedRecord(at: "/orgs/acme/posts/stale") == nil)
    }

    @Test("Subpath offline overlay without pre-cached parent, ChangeEvent.update field deletion, tombstone anti-resurrection, FIFO outbox, and offline includeRefs")
    func testOfflineBoundaryOverlayUpdateDeletionTombstonesFifoAndIncludeRefs() async throws {
        let dbDir = try makeTempDir("wave1_db")
        let offlineDir = try makeTempDir("wave1_offline")
        defer {
            try? FileManager.default.removeItem(at: dbDir)
            try? FileManager.default.removeItem(at: offlineDir)
        }

        let engine = try ZdbEmbeddedEngine.open(dataDir: dbDir.path)
        defer { engine.close() }
        let store = try OfflineStore(storageDir: offlineDir)
        let db = try ZdbClient(transport: engine, store: store, isOnline: false)

        // 1. Subpath offline overlay WITHOUT pre-cached parent record
        _ = try await db.at("/orgs/acme/posts/p_uncached/likes").set(.int64(42))
        let parentRead = try await db.at("/orgs/acme/posts/p_uncached").get()
        #expect(parentRead.source == .cache)
        #expect(parentRead.pendingWrites)
        #expect(parentRead.data.objectValue?["likes"] == .int64(42))

        let listRead = try await db.at("/orgs/acme/posts").list()
        #expect(listRead.data.count == 1)
        #expect(listRead.data[0].path == "/orgs/acme/posts/p_uncached")
        #expect(listRead.data[0].payload.objectValue?["likes"] == .int64(42))

        // 2. FIFO outbox ordering: go online with pending mutation, then submit dependent patch immediately
        db.setOnline(true)
        _ = try await db.at("/orgs/acme/posts/p_uncached").patch(["title": .string("FIFO-Ordered")])
        #expect(store.pendingCount() == 0)

        let fifoVerify = try await db.at("/orgs/acme/posts/p_uncached").get()
        #expect(fifoVerify.source == .server)
        #expect(!fifoVerify.pendingWrites)
        #expect(fifoVerify.data.objectValue?["likes"] == .int64(42))
        #expect(fifoVerify.data.objectValue?["title"] == .string("FIFO-Ordered"))

        // 3. ChangeEvent.update replaces payload (removing deleted fields)
        try store.applyChangeEvents([
            ChangeEvent(
                partitionId: "acme",
                revision: 99,
                ordinal: 0,
                txId: 10,
                mutationId: "m-del-field",
                recordPath: "/orgs/acme/posts/p_uncached",
                op: .update,
                changedFields: ["title"],
                beforeIndexedFields: .absent,
                afterOrDelta: .object(["likes": .int64(42)]) // `title` was deleted on server
            )
        ])
        let cachedAfterUpdate = store.cachedRecord(at: "/orgs/acme/posts/p_uncached")
        #expect(cachedAfterUpdate?.payload.objectValue?["title"] == nil)
        #expect(cachedAfterUpdate?.payload.objectValue?["likes"] == .int64(42))

        // 4. Tombstone anti-resurrection in local optimistic overlay (patch AND compareAndSet after delete)
        let preDeleteEnv = store.cachedRecord(at: "/orgs/acme/posts/p_uncached")
        let preDeleteRev = preDeleteEnv?.revision ?? 0
        let preDeleteGen = preDeleteEnv?.generation ?? 1
        db.setOnline(false)
        _ = try await db.at("/orgs/acme/posts/p_uncached").delete()
        _ = try await db.at("/orgs/acme/posts/p_uncached").patch(
            ["title": .string("Should Not Resurrect")],
            options: MutationOptions(recordGeneration: preDeleteGen)
        )
        _ = try await db.at("/orgs/acme/posts/p_uncached").compareAndSet(
            expectedRevision: preDeleteRev,
            expectedGeneration: preDeleteGen,
            value: .object(["title": .string("CAS Should Not Resurrect")])
        )
        let afterDeleteAndPatch = try await db.at("/orgs/acme/posts/p_uncached").get()
        #expect(afterDeleteAndPatch.data.isAbsent, "Offline patch and CAS after offline delete must not resurrect record in overlay")
        let tombstoneEnv = store.cachedEnvelopeIncludingTombstone(at: "/orgs/acme/posts/p_uncached")
        #expect(tombstoneEnv != nil)

        // Clear outbox before testing offline includeRefs cleanly
        for mut in store.pendingOutbox() {
            try store.removeOutboxMutation(clientId: mut.clientId, mutationId: mut.mutationId)
        }

        // 5. Offline includeRefs resolution in get() and list()
        db.setOnline(true)
        _ = try await db.at("/orgs/acme/users/u1").set(.object(["name": .string("Alice")]))
        _ = try await db.at("/orgs/acme/users/u1").get() // populate cache
        _ = try await db.at("/orgs/acme/posts/p_ref").set(.object([
            "authorRef": .reference("/orgs/acme/users/u1"),
            "missingRef": .reference("/orgs/acme/users/missing"),
        ]))
        _ = try await db.at("/orgs/acme/posts/p_ref").get() // populate cache

        db.setOnline(false)
        let offlineGetRefs = try await db.at("/orgs/acme/posts/p_ref")
            .include("authorRef", "missingRef")
            .get()
        #expect(offlineGetRefs.source == .cache)
        #expect(offlineGetRefs.includedRefs.count == 2)
        #expect(offlineGetRefs.includedRefs.first { $0.path == "/orgs/acme/users/u1" }?.status == .ok)
        #expect(offlineGetRefs.includedRefs.first { $0.path == "/orgs/acme/users/u1" }?.record?.payload.objectValue?["name"] == .string("Alice"))
        #expect(offlineGetRefs.includedRefs.first { $0.path == "/orgs/acme/users/missing" }?.status == .notFound)

        let offlineListRefs = try await db.at("/orgs/acme/posts")
            .include("authorRef")
            .list()
        #expect(offlineListRefs.source == .cache)
        #expect(offlineListRefs.includedRefs.first { $0.path == "/orgs/acme/users/u1" }?.status == .ok)

        // 6. Server absent read evicts/tombstones previously cached record
        db.setOnline(true)
        _ = try await engine.executeMutate(MutationEnvelope(
            clientId: "admin",
            mutationId: "del-p_ref",
            op: .delete,
            path: "/orgs/acme/posts/p_ref"
        ))
        let absentFromServer = try await db.at("/orgs/acme/posts/p_ref").get()
        #expect(absentFromServer.data.isAbsent)
        #expect(store.cachedRecord(at: "/orgs/acme/posts/p_ref") == nil)
    }
}
