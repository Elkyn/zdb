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

    @Test("Embedded auth validates identities, shares concurrent reads and locks on failed reauthentication")
    func testEmbeddedAuthenticationAndReaders() async throws {
        let dir = try makeTempDir("embedded_auth")
        defer { try? FileManager.default.removeItem(at: dir) }
        let engine = try ZdbEmbeddedEngine.open(dataDir: dir.path, options: EmbeddedOpenOptions(allowAnonymous: false))
        defer { engine.close() }
        let alice = #"{"uid":"alice","authenticated":true}"#
        let bob = #"{"uid":"bob","authenticated":true}"#
        try engine.registerIndex(IndexDef(
            id: 1, name: "notes_by_owner", collectionPattern: "/notes/$id", kind: .scalar, state: .ready,
            fields: [IndexFieldDef(name: "owner", direction: .asc)]
        ))
        try engine.registerPolicy(pattern: "/notes/$id", policy: PolicyDef(
            canGet: "record.owner == auth.uid", canList: "record.owner == auth.uid",
            canCreate: "auth != null && newRecord.owner == auth.uid"
        ))
        let auth = try await engine.authenticate(alice)
        #expect(auth.subject == "alice")
        let write = MutationEnvelope(clientId: "swift", mutationId: "create", op: .set, path: "/notes/a",
                                     payload: .object(["owner": .string("alice")]))
        _ = try engine.executeMutateSync(write)
        let list = QueryRequest(path: "/notes")
        let first = try engine.pullChangesSync(partitionId: "notes", afterRevision: UInt64.max, afterOrdinal: 7)
        #expect(first.events.count == 1)
        do {
            _ = try engine.pullChangesSync(partitionId: "notes", afterRevision: 0, expectedEpoch: first.databaseEpoch + 1)
            Issue.record("Expected epoch mismatch")
        } catch let e as ZdbError { #expect(e.code == .forceResync) }

        try await withThrowingTaskGroup(of: Void.self) { group in
            for i in 0..<24 {
                group.addTask {
                    let own = i.isMultiple(of: 2)
                    let page = try engine.executeQuerySync(list, authContext: own ? alice : bob)
                    #expect(page.items.count == (own ? 1 : 0))
                }
            }
            group.addTask { _ = try engine.authenticateSync(bob) }
            group.addTask { _ = try engine.statsJson() }
            try await group.waitForAll()
        }
        #expect(try engine.executeQuerySync(list).items.isEmpty)
        do {
            _ = try engine.authenticateSync("invalid")
            Issue.record("Invalid token accepted")
        } catch let e as ZdbError { #expect(e.code == .permissionDenied) }
        do {
            _ = try engine.executeQuerySync(list)
            Issue.record("Prior identity retained")
        } catch let e as ZdbError { #expect(e.code == .permissionDenied) }
        _ = try engine.authenticateSync(alice)
        #expect(try engine.executeQuerySync(list).items.count == 1)
        #expect(try engine.pullChangesSync(partitionId: "notes", afterRevision: 0, authContext: bob).snapshotRequired)
        engine.close()
        #expect(throws: ZdbError.self) { try engine.executeQuerySync(list) }
    }

    @Test("Embedded string arguments reject truncation and enforce the UTF-8 partition limit")
    func testNativeStringLimits() throws {
        let dir = try makeTempDir("unicode_📝")
        defer { try? FileManager.default.removeItem(at: dir) }
        #expect(throws: ZdbError.self) { try ZdbEmbeddedEngine.open(dataDir: dir.path + "\0other") }
        let engine = try ZdbEmbeddedEngine.open(dataDir: dir.path)
        defer { engine.close() }
        #expect(throws: ZdbError.self) { try engine.getDirect("/notes/a\0other") }
        #expect(throws: ZdbError.self) {
            try engine.registerPolicy(pattern: "/notes/$id\0other", policy: PolicyDef(canGet: "true"))
        }
        let full = String(repeating: "📝", count: 64)
        _ = try engine.pullChangesSync(partitionId: full, afterRevision: 0)
        for invalid in [full + "a", "notes\0other", ""] {
            #expect(throws: ZdbError.self) { try engine.pullChangesSync(partitionId: invalid, afterRevision: 0) }
        }
        engine.close()
        #expect(throws: ZdbError.self) { try engine.statsJson() }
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

        // Single-partition transaction across two records (auto-boundary maps /orgs/... -> "orgs")
        let txReceipt = try await db.at("/").transaction(
            partitionId: "orgs",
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
                partitionId: "orgs",
                ops: [
                    TxSubOp(op: .set, path: "/tasks/t1", payload: .object(["likes": .int64(1)])),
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
            partitionId: "orgs",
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

        // RLS-denied direct read returns .absent identically to missing record (zero existence oracle)
        let hidden = try engine.getDirect(
            "/orgs/acme/posts/p2",
            authContext: #"{"uid":"alice","authenticated":true}"#
        )
        #expect(hidden == .absent)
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
        let reportOk = try await dbReloaded.reconnect(partitions: ["orgs"])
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
        let reportConflict = try await dbReloaded.reconnect(partitions: ["orgs"])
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
        let reportGenMismatch = try await dbReloaded.reconnect(partitions: ["orgs"])
        #expect(reportGenMismatch.rejected.count == 1)
        #expect(reportGenMismatch.rejected[0].error.code == .generationMismatch)
        let p10After = try await dbReloaded.at("/orgs/acme/posts/p10").get()
        #expect(p10After.data.objectValue?["name"] == .string("Recreated"))

        // Verify database_epoch change triggers clean cache reset
        try reloadedStore.putRecord(
            RecordEnvelope(
                partitionId: "orgs",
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
        let dbDir = try makeTempDir("offline_overlay_db")
        let offlineDir = try makeTempDir("offline_overlay_store")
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
                partitionId: "orgs",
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

    // MARK: - Offline Identity Isolation & Hostile Wire Input Tests

    private static func makeFakeJwt(_ claims: [String: Any]) throws -> String {
        func b64url(_ data: Data) -> String {
            data.base64EncodedString()
                .replacingOccurrences(of: "+", with: "-")
                .replacingOccurrences(of: "/", with: "_")
                .replacingOccurrences(of: "=", with: "")
        }
        let header = try JSONSerialization.data(withJSONObject: ["alg": "HS256", "typ": "JWT"])
        let payload = try JSONSerialization.data(withJSONObject: claims)
        return "\(b64url(header)).\(b64url(payload)).sig"
    }

    private final class MockIdentityTransport: ZdbTransport, @unchecked Sendable {
        let defaultClientId = "swift-mock"
        private let lock = NSLock()
        private var seq: UInt64 = 1
        private var currentSubject: String = ""
        private var records: [String: RecordEnvelope] = [:]
        var sentMutations: [(subject: String, env: MutationEnvelope)] = []

        init(initialRecords: [RecordEnvelope] = []) {
            for r in initialRecords {
                self.records[r.path] = r
            }
        }

        func nextMutationId() -> String {
            lock.lock()
            defer { lock.unlock() }
            let id = "mock-\(seq)"
            seq += 1
            return id
        }

        func authenticate(_ token: String) async throws -> AuthResp {
            let claims = OfflineIdentityBinding.decodeJwtClaims(token)
            let sub = claims.subject.isEmpty ? token : claims.subject
            lock.withLock {
                currentSubject = sub
            }
            return AuthResp(authenticated: true, subject: sub, securityVersion: 1)
        }

        func executeQuery(_ req: QueryRequest) async throws -> QueryResponse {
            lock.withLock {
                if req.exactGet {
                    let items = records[req.path].map { [$0] } ?? []
                    return QueryResponse(snapshotRevision: 1, databaseEpoch: 1, count: UInt64(items.count), items: items, nextPageCursor: nil, includedRefs: [])
                }
                let items = records.values.filter { !$0.deleted && $0.path.hasPrefix(req.path + "/") }.sorted { $0.path < $1.path }
                return QueryResponse(snapshotRevision: 1, databaseEpoch: 1, count: UInt64(items.count), items: items, nextPageCursor: nil, includedRefs: [])
            }
        }

        func executeExplain(_ req: QueryRequest) async throws -> ExplainReport {
            ExplainReport(planKind: 0, indexId: nil, indexName: "", recordsScanned: 0, resultsReturned: 0, rlsFiltered: 0, elapsedUs: 0, estimatedCost: 0)
        }

        func executeMutate(_ env: MutationEnvelope) async throws -> MutationReceipt {
            lock.withLock {
                sentMutations.append((currentSubject, env))
                return MutationReceipt(revision: 2, generation: 1, status: .ok, result: .absent)
            }
        }

        func executeTx(_ tx: TxRequest) async throws -> MutationReceipt {
            MutationReceipt(revision: 2, generation: 1, status: .ok, result: .absent)
        }

        func pullChanges(partitionId: String, afterRevision: UInt64) async throws -> SyncPullResp {
            SyncPullResp(databaseEpoch: 1, currentRevision: 1, gcFloorRevision: 0, securityVersion: 1, events: [])
        }
    }

    @Test("OfflineStore isolates cached reads and outbox across authenticated identities")
    func testOfflineIdentityIsolation() async throws {
        let offlineDir = try makeTempDir("offline_identity_isolation")
        defer { try? FileManager.default.removeItem(at: offlineDir) }

        let secretRec = RecordEnvelope(
            partitionId: "acme",
            path: "/orgs/acme/posts/secret-a",
            revision: 1,
            generation: 1,
            deleted: false,
            payload: .object(["title": .string("Alice Top Secret")])
        )
        let transport = MockIdentityTransport(initialRecords: [secretRec])

        let tokenA = try Self.makeFakeJwt([
            "iss": "https://auth.example.com",
            "aud": "zdb-api",
            "tenant_id": "tenant-1",
            "sub": "alice",
        ])
        let tokenB = try Self.makeFakeJwt([
            "iss": "https://auth.example.com",
            "aud": "zdb-api",
            "tenant_id": "tenant-1",
            "sub": "bob",
        ])

        // 1. Account A authenticates, caches record, goes offline, queues mutation
        let storeA = try OfflineStore(storageDir: offlineDir)
        let clientA = try ZdbClient(
            transport: transport,
            store: storeA,
            isOnline: true,
            endpoint: "ws://127.0.0.1:7654/v1/ws",
            database: "prod"
        )
        _ = try await clientA.authenticate(tokenA)
        let readA = try await clientA.at("/orgs/acme/posts/secret-a").get()
        #expect(readA.data.objectValue?["title"] == .string("Alice Top Secret"))

        clientA.setOnline(false)
        _ = try await clientA.at("/orgs/acme/posts/alice-draft").set(.object(["title": .string("Alice Offline")]))
        #expect(storeA.pendingCount() == 1)

        // 2. Unauthenticated reopen of the same directory MUST be locked
        let storeAnon = try OfflineStore(storageDir: offlineDir)
        #expect(storeAnon.isIdentityLocked)
        #expect(storeAnon.cachedRecord(at: "/orgs/acme/posts/secret-a") == nil)
        #expect(storeAnon.readWithOverlay(at: "/orgs/acme/posts/secret-a").data.isAbsent)
        #expect(storeAnon.pendingOutbox().isEmpty)

        let clientAnon = try ZdbClient(
            transport: transport,
            store: storeAnon,
            isOnline: false,
            endpoint: "ws://127.0.0.1:7654/v1/ws",
            database: "prod"
        )
        var deniedRead = false
        do {
            _ = try await clientAnon.at("/orgs/acme/posts/secret-a").get()
        } catch let err as ZdbError {
            deniedRead = (err.code == .permissionDenied)
        }
        #expect(deniedRead)

        // Watch must NOT emit Account A's cached data while locked
        final class AtomicCounter: @unchecked Sendable {
            private let lock = NSLock()
            private var _value = 0
            var value: Int { lock.withLock { _value } }
            func increment() { lock.withLock { _value += 1 } }
        }
        let leakedCounter = AtomicCounter()
        let unwatch = try await clientAnon.at("/orgs/acme/posts/secret-a").watch { _ in
            leakedCounter.increment()
        }
        #expect(leakedCounter.value == 0)

        // Reconnect without authenticating must refuse outbox replay
        var deniedReconnect = false
        do {
            _ = try await clientAnon.reconnect()
        } catch let err as ZdbError {
            deniedReconnect = (err.code == .permissionDenied)
        }
        #expect(deniedReconnect)
        #expect(transport.sentMutations.isEmpty)
        unwatch()

        // 3. Account B opens same directory and reconnects -> quarantines A's outbox & wipes cache
        let storeB = try OfflineStore(storageDir: offlineDir)
        let clientB = try ZdbClient(
            transport: transport,
            store: storeB,
            isOnline: false,
            endpoint: "ws://127.0.0.1:7654/v1/ws",
            database: "prod"
        )
        let reportB = try await clientB.reconnect(onTokenRefresh: { tokenB })
        #expect(reportB.identityReset)
        #expect(reportB.flushedCount == 0)
        #expect(transport.sentMutations.isEmpty, "Account A's outbox must never replay under Account B")
        #expect(storeB.cachedRecord(at: "/orgs/acme/posts/secret-a") == nil)
        #expect(storeB.boundIdentity()?.subject == "bob")
        #expect(storeB.quarantinedOutbox().count == 1)
        #expect(storeB.quarantinedOutbox().first?.entries.count == 1)

        // 4. Tenant change with same subject isolates storage
        clientB.setOnline(false)
        _ = try await clientB.at("/orgs/acme/posts/bob-draft").set(.object(["title": .string("Bob Draft")]))
        #expect(storeB.pendingCount() == 1)

        let idOtherTenant = OfflineIdentityBinding(
            endpoint: "ws://127.0.0.1:7654/v1/ws",
            database: "prod",
            issuer: "https://auth.example.com",
            audience: "zdb-api",
            tenantId: "tenant-2",
            subject: "bob"
        )
        let storeOtherTenant = try OfflineStore(storageDir: offlineDir, expectedIdentity: idOtherTenant)
        #expect(!storeOtherTenant.isIdentityLocked)
        #expect(storeOtherTenant.pendingCount() == 0)
        #expect(storeOtherTenant.readWithOverlay(at: "/orgs/acme/posts/bob-draft").data.isAbsent)
    }

    @Test("WireCodec rejects count=0xffffffff, truncation, depth 65, and dense node bombs")
    func testWireCodecHostileVectors() throws {
        // 1. Array count = 0xffffffff
        let hugeArr = Data([ZdbValueTag.array.rawValue, 0xff, 0xff, 0xff, 0xff])
        #expect(throws: ZdbError.self) {
            _ = try WireCodec.decodeValue(hugeArr)
        }

        // 2. Object count = 0xffffffff
        let hugeObj = Data([ZdbValueTag.object.rawValue, 0xff, 0xff, 0xff, 0xff])
        #expect(throws: ZdbError.self) {
            _ = try WireCodec.decodeValue(hugeObj)
        }

        // 3. QueryResp itemCount = 0xffffffff
        var hugeQueryResp = Data(repeating: 0, count: 28)
        hugeQueryResp[24] = 0xff
        hugeQueryResp[25] = 0xff
        hugeQueryResp[26] = 0xff
        hugeQueryResp[27] = 0xff
        #expect(throws: ZdbError.self) {
            _ = try WireCodec.decodeQueryResp(hugeQueryResp)
        }

        // 4. Truncated frame
        let validFrame = WireCodec.encodeFrame(msgType: .queryResp, requestId: 1, payload: Data(repeating: 0, count: 10))
        #expect(throws: ZdbError.self) {
            _ = try WireCodec.decodeFrame(validFrame.prefix(20))
        }

        // 5. Depth 64 allowed, depth 65 rejected
        var okNested: ZdbValue = .null
        for _ in 0..<WireConstants.maxDepth {
            okNested = .array([okNested])
        }
        let decodedOk = try WireCodec.decodeValue(WireCodec.encodeValue(okNested))
        #expect(decodedOk == okNested)

        var depth65 = Data()
        for _ in 0..<(WireConstants.maxDepth + 1) {
            depth65.append(ZdbValueTag.array.rawValue)
            depth65.append(contentsOf: [1, 0, 0, 0])
        }
        depth65.append(ZdbValueTag.null.rawValue)
        #expect(throws: ZdbError.self) {
            _ = try WireCodec.decodeValue(depth65)
        }

        // 6. Dense null array exceeding maxDecodeNodes
        let overNodes = UInt32(WireConstants.maxDecodeNodes + 1)
        var dense = Data(capacity: 5 + Int(overNodes))
        dense.append(ZdbValueTag.array.rawValue)
        var le = overNodes.littleEndian
        withUnsafeBytes(of: &le) { dense.append(contentsOf: $0) }
        dense.append(Data(repeating: ZdbValueTag.null.rawValue, count: Int(overNodes)))
        #expect(throws: ZdbError.self) {
            _ = try WireCodec.decodeValue(dense)
        }
    }

    // MARK: - Stale Auth Generation Cache & Outbox Flush Protection

    private final class GatedIdentityTransport: ZdbTransport, @unchecked Sendable {
        let defaultClientId = "swift-gated"
        private let lock = NSLock()
        private var seq: UInt64 = 1
        private var currentSubject: String = ""
        var sentMutations: [(subject: String, env: MutationEnvelope)] = []

        private var queryEnteredCont: CheckedContinuation<Void, Never>?
        private var queryReleaseCont: CheckedContinuation<QueryResponse, Error>?
        private var holdNextQuery = false

        private var mutateEnteredCont: CheckedContinuation<Void, Never>?
        private var mutateReleaseCont: CheckedContinuation<MutationReceipt, Error>?
        private var holdNextMutate = false

        func armHoldNextQuery() {
            lock.withLock { holdNextQuery = true }
        }

        func armHoldNextMutate() {
            lock.withLock { holdNextMutate = true }
        }

        func waitUntilQueryEntered() async {
            await withCheckedContinuation { cont in
                lock.withLock {
                    if queryReleaseCont != nil {
                        cont.resume()
                    } else {
                        queryEnteredCont = cont
                    }
                }
            }
        }

        func releaseQuery(with resp: QueryResponse) {
            let cont: CheckedContinuation<QueryResponse, Error>? = lock.withLock {
                let c = queryReleaseCont
                queryReleaseCont = nil
                return c
            }
            cont?.resume(returning: resp)
        }

        func waitUntilMutateEntered() async {
            await withCheckedContinuation { cont in
                lock.withLock {
                    if mutateReleaseCont != nil {
                        cont.resume()
                    } else {
                        mutateEnteredCont = cont
                    }
                }
            }
        }

        func releaseMutate(with receipt: MutationReceipt) {
            let cont: CheckedContinuation<MutationReceipt, Error>? = lock.withLock {
                let c = mutateReleaseCont
                mutateReleaseCont = nil
                return c
            }
            cont?.resume(returning: receipt)
        }

        func nextMutationId() -> String {
            lock.withLock {
                let id = "gated-\(seq)"
                seq += 1
                return id
            }
        }

        func authenticate(_ token: String) async throws -> AuthResp {
            let claims = OfflineIdentityBinding.decodeJwtClaims(token)
            let sub = claims.subject.isEmpty ? token : claims.subject
            lock.withLock { currentSubject = sub }
            return AuthResp(authenticated: true, subject: sub, securityVersion: 1)
        }

        func executeQuery(_ req: QueryRequest) async throws -> QueryResponse {
            let shouldHold = lock.withLock { () -> Bool in
                if holdNextQuery {
                    holdNextQuery = false
                    return true
                }
                return false
            }
            if shouldHold {
                return try await withCheckedThrowingContinuation { cont in
                    let notify: CheckedContinuation<Void, Never>? = lock.withLock {
                        queryReleaseCont = cont
                        let n = queryEnteredCont
                        queryEnteredCont = nil
                        return n
                    }
                    notify?.resume()
                }
            }
            return QueryResponse(snapshotRevision: 1, databaseEpoch: 1, count: 0, items: [], nextPageCursor: nil, includedRefs: [])
        }

        func executeExplain(_ req: QueryRequest) async throws -> ExplainReport {
            ExplainReport(planKind: 0, indexId: nil, indexName: "", recordsScanned: 0, resultsReturned: 0, rlsFiltered: 0, elapsedUs: 0, estimatedCost: 0)
        }

        func executeMutate(_ env: MutationEnvelope) async throws -> MutationReceipt {
            let shouldHold = lock.withLock { () -> Bool in
                sentMutations.append((currentSubject, env))
                if holdNextMutate {
                    holdNextMutate = false
                    return true
                }
                return false
            }
            if shouldHold {
                return try await withCheckedThrowingContinuation { cont in
                    let notify: CheckedContinuation<Void, Never>? = lock.withLock {
                        mutateReleaseCont = cont
                        let n = mutateEnteredCont
                        mutateEnteredCont = nil
                        return n
                    }
                    notify?.resume()
                }
            }
            return MutationReceipt(revision: 2, generation: 1, status: .ok, result: .absent)
        }

        func executeTx(_ tx: TxRequest) async throws -> MutationReceipt {
            MutationReceipt(revision: 2, generation: 1, status: .ok, result: .absent)
        }

        func pullChanges(partitionId: String, afterRevision: UInt64) async throws -> SyncPullResp {
            SyncPullResp(databaseEpoch: 1, currentRevision: 1, gcFloorRevision: 0, securityVersion: 1, events: [])
        }
    }

    @Test("Stale generation query completion and outbox flush are rejected across account switch")
    func testStaleGenerationCacheAndOutboxFlush() async throws {
        let tokenAlice = try Self.makeFakeJwt([
            "iss": "https://auth.example.com",
            "aud": "zdb-api",
            "tenant_id": "tenant-1",
            "sub": "alice",
        ])
        let tokenBob = try Self.makeFakeJwt([
            "iss": "https://auth.example.com",
            "aud": "zdb-api",
            "tenant_id": "tenant-1",
            "sub": "bob",
        ])

        let transport = GatedIdentityTransport()
        let store = try OfflineStore()
        let client = try ZdbClient(
            transport: transport,
            store: store,
            isOnline: true,
            endpoint: "ws://127.0.0.1:7654/v1/ws",
            database: "prod"
        )

        // 1. Alice authenticates and launches a gated online query
        _ = try await client.authenticate(tokenAlice)
        let aliceGen = store.authGeneration
        transport.armHoldNextQuery()

        let aliceQueryTask = Task {
            try await client.at("/orgs/acme/posts/alice-secret").get()
        }
        await transport.waitUntilQueryEntered()

        // 2. While Alice's query is in flight, Bob authenticates on the same client/store
        _ = try await client.authenticate(tokenBob)
        #expect(store.boundIdentity()?.subject == "bob")
        #expect(store.authGeneration > aliceGen)

        // 3. Alice's delayed response arrives -> must be rejected and NEVER populate Bob's cache!
        let aliceSecret = RecordEnvelope(
            partitionId: "acme",
            path: "/orgs/acme/posts/alice-secret",
            revision: 10,
            generation: 1,
            deleted: false,
            payload: .object(["title": .string("Alice Top Secret")])
        )
        transport.releaseQuery(with: QueryResponse(
            snapshotRevision: 10,
            databaseEpoch: 1,
            count: 1,
            items: [aliceSecret],
            nextPageCursor: nil,
            includedRefs: []
        ))

        var queryRejected = false
        do {
            _ = try await aliceQueryTask.value
        } catch let err as ZdbError {
            queryRejected = (err.code == .permissionDenied)
        }
        #expect(queryRejected)
        #expect(store.cachedRecord(at: "/orgs/acme/posts/alice-secret") == nil)

        // Direct store-boundary stale generation write must also fail
        var directRejected = false
        do {
            try store.putRecord(aliceSecret, databaseEpoch: 1, expectedGeneration: aliceGen)
        } catch let err as ZdbError {
            directRejected = (err.code == .permissionDenied)
        }
        #expect(directRejected)

        client.setOnline(false)
        let bobOfflineRead = try await client.at("/orgs/acme/posts/alice-secret").get()
        #expect(bobOfflineRead.data.isAbsent)

        // 4. In-flight outbox flush stops immediately when identity switches mid-drain
        client.setOnline(true)
        _ = try await client.authenticate(tokenAlice)
        client.setOnline(false)
        _ = try await client.at("/orgs/acme/posts/alice-m1").set(.object(["title": .string("M1")]))
        _ = try await client.at("/orgs/acme/posts/alice-m2").set(.object(["title": .string("M2")]))
        #expect(store.pendingCount() == 2)

        transport.armHoldNextMutate()
        let aliceReconnectTask = Task {
            try await client.reconnect()
        }
        await transport.waitUntilMutateEntered()

        // Switch to Bob while Alice's M1 is suspended in transport.executeMutate
        _ = try await client.authenticate(tokenBob)
        #expect(store.boundIdentity()?.subject == "bob")
        #expect(store.pendingCount() == 0)

        transport.releaseMutate(with: MutationReceipt(revision: 20, generation: 1, status: .ok, result: .absent))

        var reconnectRejected = false
        do {
            _ = try await aliceReconnectTask.value
        } catch let err as ZdbError {
            reconnectRejected = (err.code == .permissionDenied)
        }
        #expect(reconnectRejected)
        #expect(transport.sentMutations.count == 1, "Second Alice mutation must never be sent after account switch")
        #expect(transport.sentMutations.filter { $0.subject == "bob" }.isEmpty, "No Alice mutation may be sent under Bob")
        #expect(store.pendingCount() == 0)
        #expect(store.cachedRecord(at: "/orgs/acme/posts/alice-m1") == nil)
    }

    // MARK: - Multi-Page Mid-Revision Reconnect, Crash-Resume & onConflict Resolver

    private final class MultiPageReconnectMockTransport: ZdbTransport, @unchecked Sendable {
        private let lock = NSLock()
        public let defaultClientId: String = "reconnect-swift"
        private var mutSeq: UInt64 = 1

        var pullCalls: [(partitionId: String, afterRevision: UInt64, afterOrdinal: UInt32?)] = []
        var sentMutations: [MutationEnvelope] = []
        var serverRecords: [String: RecordEnvelope] = [:]
        var journalEvents: [ChangeEvent] = []
        var pageSize: Int = 2
        var crashOnPullCallIndex: Int? = nil
        var conflictCodesByMutationId: [String: ZdbStatusCode] = [:]

        func nextMutationId() -> String {
            lock.withLock {
                let s = mutSeq
                mutSeq += 1
                return "\(defaultClientId)-m\(s)"
            }
        }

        func authenticate(_ token: String) async throws -> AuthResp {
            AuthResp(authenticated: true, subject: "sync-user", securityVersion: 1)
        }

        func executeQuery(_ req: QueryRequest) async throws -> QueryResponse {
            lock.withLock {
                if req.exactGet, let rec = serverRecords[req.path] {
                    return QueryResponse(snapshotRevision: rec.revision, databaseEpoch: 1, count: 1, items: [rec])
                }
                return QueryResponse(snapshotRevision: 1, databaseEpoch: 1, count: 0, items: [])
            }
        }

        func executeExplain(_ req: QueryRequest) async throws -> ExplainReport {
            ExplainReport(planKind: 0, indexId: nil, indexName: "", recordsScanned: 0, resultsReturned: 0, rlsFiltered: 0, elapsedUs: 0, estimatedCost: 0)
        }

        func executeMutate(_ env: MutationEnvelope) async throws -> MutationReceipt {
            let forcedErr: ZdbStatusCode? = lock.withLock {
                sentMutations.append(env)
                return conflictCodesByMutationId[env.mutationId]
            }
            if let code = forcedErr {
                throw ZdbError(code: code, message: "Forced conflict \(code)")
            }
            let rec = RecordEnvelope(
                partitionId: "acme",
                path: env.path,
                revision: max(env.baseRevision + 1, 20),
                generation: (env.recordGeneration ?? 1),
                deleted: false,
                payload: env.payload
            )
            lock.withLock {
                serverRecords[env.path] = rec
            }
            return MutationReceipt(revision: rec.revision, generation: rec.generation, status: .ok, result: env.payload)
        }

        func executeTx(_ tx: TxRequest) async throws -> MutationReceipt {
            MutationReceipt(revision: 1, generation: 1, status: .ok, result: .absent)
        }

        func pullChanges(partitionId: String, afterRevision: UInt64) async throws -> SyncPullResp {
            try await pullChanges(partitionId: partitionId, afterRevision: afterRevision, afterOrdinal: nil)
        }

        func pullChanges(
            partitionId: String,
            afterRevision: UInt64,
            afterOrdinal: UInt32?
        ) async throws -> SyncPullResp {
            let (callIdx, matching, pSize, shouldCrash): (Int, [ChangeEvent], Int, Bool) = lock.withLock {
                let idx = pullCalls.count
                pullCalls.append((partitionId, afterRevision, afterOrdinal))
                let filtered = journalEvents.filter { ev in
                    if ev.partitionId != partitionId { return false }
                    if let ord = afterOrdinal {
                        return ev.revision > afterRevision || (ev.revision == afterRevision && ev.ordinal > ord)
                    }
                    return ev.revision > afterRevision
                }
                return (idx, filtered, pageSize, crashOnPullCallIndex == idx)
            }
            if shouldCrash {
                throw ZdbError(code: .internalError, message: "Simulated crash on pull page \(callIdx)")
            }
            let page = Array(matching.prefix(pSize))
            let hasMore = matching.count > pSize
            guard let lastEv = page.last else {
                return SyncPullResp(
                    databaseEpoch: 1,
                    currentRevision: afterRevision,
                    gcFloorRevision: 0,
                    securityVersion: 1,
                    events: [],
                    hasMore: false,
                    lastOrdinal: nil
                )
            }
            let hasMoreInSameRev = matching.dropFirst(page.count).contains { $0.revision == lastEv.revision }
            let lastOrd: UInt32? = hasMoreInSameRev ? lastEv.ordinal : nil
            return SyncPullResp(
                databaseEpoch: 1,
                currentRevision: lastEv.revision,
                gcFloorRevision: 0,
                securityVersion: 1,
                events: page,
                hasMore: hasMore,
                lastOrdinal: lastOrd
            )
        }
    }

    @Test("Multi-page mid-revision (revision, ordinal) reconnect loop and crash-resume without losing events")
    func testMultiPageMidRevisionReconnectAndCrashResume() async throws {
        let offlineDir = try makeTempDir("midrev_crash_resume")
        defer { try? FileManager.default.removeItem(at: offlineDir) }

        let transport = MultiPageReconnectMockTransport()
        transport.pageSize = 2
        transport.journalEvents = [
            ChangeEvent(partitionId: "acme", revision: 5, ordinal: 0, txId: 5, mutationId: "tx5", recordPath: "/orgs/acme/posts/p1", op: .insert, changedFields: [], beforeIndexedFields: .absent, afterOrDelta: .object(["title": .string("Ord0")])),
            ChangeEvent(partitionId: "acme", revision: 5, ordinal: 1, txId: 5, mutationId: "tx5", recordPath: "/orgs/acme/posts/p2", op: .insert, changedFields: [], beforeIndexedFields: .absent, afterOrDelta: .object(["title": .string("Ord1")])),
            ChangeEvent(partitionId: "acme", revision: 5, ordinal: 2, txId: 5, mutationId: "tx5", recordPath: "/orgs/acme/posts/p3", op: .insert, changedFields: [], beforeIndexedFields: .absent, afterOrDelta: .object(["title": .string("Ord2")])),
            ChangeEvent(partitionId: "acme", revision: 5, ordinal: 3, txId: 5, mutationId: "tx5", recordPath: "/orgs/acme/posts/p4", op: .insert, changedFields: [], beforeIndexedFields: .absent, afterOrDelta: .object(["title": .string("Ord3")])),
            ChangeEvent(partitionId: "acme", revision: 6, ordinal: 0, txId: 6, mutationId: "tx6", recordPath: "/orgs/acme/posts/p5", op: .insert, changedFields: [], beforeIndexedFields: .absent, afterOrDelta: .object(["title": .string("Rev6")])),
        ]
        // Simulate crash on page index 1 (right after page 0 persisted mid-revision checkpoint (5, 1))
        transport.crashOnPullCallIndex = 1

        let store1 = try OfflineStore(storageDir: offlineDir)
        let client1 = try ZdbClient(transport: transport, store: store1, isOnline: false)

        var didCrash = false
        do {
            _ = try await client1.reconnect(partitions: ["acme"])
        } catch {
            didCrash = true
        }
        #expect(didCrash)
        // Durable mid-revision checkpoint (5, 1) must be persisted with page 0 events
        let midCp = store1.partitionCheckpoint(for: "acme")
        #expect(midCp == PartitionJournalCheckpoint(revision: 5, ordinal: 1))
        #expect(store1.cachedRecord(at: "/orgs/acme/posts/p1") != nil)
        #expect(store1.cachedRecord(at: "/orgs/acme/posts/p2") != nil)
        #expect(store1.cachedRecord(at: "/orgs/acme/posts/p3") == nil)

        // Reload from disk after crash and resume reconnect cleanly
        transport.crashOnPullCallIndex = nil
        let store2 = try OfflineStore(storageDir: offlineDir)
        #expect(store2.partitionCheckpoint(for: "acme") == PartitionJournalCheckpoint(revision: 5, ordinal: 1))
        let client2 = try ZdbClient(transport: transport, store: store2, isOnline: false)

        let report = try await client2.reconnect(partitions: ["acme"])
        #expect(report.pulledEvents == 3) // ord2, ord3, rev6-ord0
        #expect(store2.partitionCheckpoint(for: "acme") == PartitionJournalCheckpoint(revision: 6, ordinal: nil))

        // Verify exact cursor progression: (0, nil) -> (5, 1) [crashed] -> (5, 1) -> (5, nil)
        #expect(transport.pullCalls.count == 4)
        #expect(transport.pullCalls[0].afterRevision == 0 && transport.pullCalls[0].afterOrdinal == nil)
        #expect(transport.pullCalls[2].afterRevision == 5 && transport.pullCalls[2].afterOrdinal == 1)
        #expect(transport.pullCalls[3].afterRevision == 5 && transport.pullCalls[3].afterOrdinal == nil)

        // All 5 records must exist with zero skipped events
        for i in 1...5 {
            #expect(store2.cachedRecord(at: "/orgs/acme/posts/p\(i)") != nil, "Missing record p\(i)")
        }
    }

    @Test("RECEIPT_EXPIRED onConflict resolver retryWith fresh mutationId, discard, and durable pendingConflicts quarantine")
    func testConflictResolverAndDurablePendingConflicts() async throws {
        let offlineDir = try makeTempDir("offline_conflicts")
        defer { try? FileManager.default.removeItem(at: offlineDir) }

        let transport = MultiPageReconnectMockTransport()
        transport.serverRecords["/orgs/acme/posts/p1"] = RecordEnvelope(
            partitionId: "acme",
            path: "/orgs/acme/posts/p1",
            revision: 12,
            generation: 2,
            deleted: false,
            payload: .object(["title": .string("ServerV2"), "likes": .int64(10)])
        )
        transport.conflictCodesByMutationId["m-expired-retry"] = .receiptExpired
        transport.conflictCodesByMutationId["m-cas-discard"] = .casConflict
        transport.conflictCodesByMutationId["m-no-resolver"] = .receiptExpired

        // 1. With onConflict resolver: retry RECEIPT_EXPIRED with fresh mutationId & discard CAS_CONFLICT
        let store1 = try OfflineStore(storageDir: offlineDir)
        final class CodeRecorder: @unchecked Sendable {
            private let lock = NSLock()
            private var items: [ZdbStatusCode] = []
            func append(_ c: ZdbStatusCode) { lock.withLock { items.append(c) } }
            func snapshot() -> [ZdbStatusCode] { lock.withLock { items } }
        }
        let recorder = CodeRecorder()
        let client1 = try ZdbClient(
            transport: transport,
            store: store1,
            isOnline: false,
            onConflict: { ctx in
                recorder.append(ctx.code)
                if ctx.code == .receiptExpired {
                    return .retryWith(.object(["title": .string("MergedAfterExpired"), "likes": .int64(11)]))
                }
                return .discard
            }
        )

        _ = try await client1.at("/orgs/acme/posts/p1").set(
            .object(["title": .string("LocalOld")]),
            options: MutationOptions(mutationId: "m-expired-retry")
        )
        _ = try await client1.at("/orgs/acme/posts/p2").set(
            .object(["title": .string("WillDiscard")]),
            options: MutationOptions(mutationId: "m-cas-discard")
        )

        let rep1 = try await client1.reconnect(partitions: ["acme"])
        #expect(rep1.flushedCount == 1)
        #expect(rep1.rejected.count == 1)
        #expect(rep1.rejected[0].error.code == .casConflict)
        #expect(client1.pendingConflicts().isEmpty) // resolved + explicitly discarded -> none quarantined
        #expect(recorder.snapshot() == [.receiptExpired, .casConflict])

        // Verify retried mutation used a fresh mutationId != "m-expired-retry"
        let retryMut = transport.sentMutations.first { $0.path == "/orgs/acme/posts/p1" && $0.mutationId != "m-expired-retry" }
        #expect(retryMut != nil)
        #expect(retryMut?.payload.objectValue?["title"] == .string("MergedAfterExpired"))

        // 2. Without onConflict resolver: RECEIPT_EXPIRED must be durably retained in pendingConflicts() (NOT silently deleted!)
        let clientNoResolver = try ZdbClient(transport: transport, store: store1, isOnline: false, onConflict: nil)
        _ = try await clientNoResolver.at("/orgs/acme/posts/p3").set(
            .object(["title": .string("NeedsManualReview")]),
            options: MutationOptions(mutationId: "m-no-resolver")
        )
        let rep2 = try await clientNoResolver.reconnect(partitions: ["acme"])
        #expect(rep2.rejected.count == 1)
        #expect(store1.pendingCount() == 0)
        #expect(clientNoResolver.pendingConflicts().count == 1)
        #expect(clientNoResolver.pendingConflicts()[0].mutation.mutationId == "m-no-resolver")
        #expect(clientNoResolver.pendingConflicts()[0].statusCode == .receiptExpired)

        // Reload store from disk -> pendingConflicts must survive restart!
        let reloadedStore = try OfflineStore(storageDir: offlineDir)
        #expect(reloadedStore.pendingConflicts().count == 1)
        #expect(reloadedStore.pendingConflicts()[0].mutation.mutationId == "m-no-resolver")
    }

    private class EpochResyncMockTransport: ZdbTransport, @unchecked Sendable {
        let defaultClientId = "epoch-swift"
        private let lock = NSLock()
        struct PullCall: Equatable {
            let partitionId: String
            let afterRevision: UInt64
            let expectedEpoch: UInt64?
            let afterOrdinal: UInt32?
        }
        var pullCalls: [PullCall] = []
        var queryPaths: [String] = []
        var handler: (@Sendable (String, UInt64, UInt64?, UInt32?) throws -> SyncPullResp)?

        func nextMutationId() -> String { "epoch-m" }
        func authenticate(_ token: String) async throws -> AuthResp {
            AuthResp(authenticated: true, subject: "epoch-user", securityVersion: 1)
        }
        var queryHandler: (@Sendable (QueryRequest) throws -> QueryResponse)?
        func executeQuery(_ req: QueryRequest) async throws -> QueryResponse {
            lock.withLock { queryPaths.append(req.path) }
            if let queryHandler { return try queryHandler(req) }
            return QueryResponse(snapshotRevision: 1, databaseEpoch: 1, count: 0, items: [], nextPageCursor: nil, includedRefs: [])
        }
        func executeExplain(_ req: QueryRequest) async throws -> ExplainReport {
            ExplainReport(planKind: 0, indexId: nil, indexName: "", recordsScanned: 0, resultsReturned: 0, rlsFiltered: 0, elapsedUs: 0, estimatedCost: 0)
        }
        func executeMutate(_ env: MutationEnvelope) async throws -> MutationReceipt {
            MutationReceipt(revision: 1, generation: 1, status: .ok, result: env.payload)
        }
        func executeTx(_ tx: TxRequest) async throws -> MutationReceipt {
            MutationReceipt(revision: 1, generation: 1, status: .ok, result: .absent)
        }
        func pullChanges(partitionId: String, afterRevision: UInt64) async throws -> SyncPullResp {
            try await pullChanges(partitionId: partitionId, afterRevision: afterRevision, expectedEpoch: nil, afterOrdinal: nil)
        }
        func pullChanges(partitionId: String, afterRevision: UInt64, afterOrdinal: UInt32?) async throws -> SyncPullResp {
            try await pullChanges(partitionId: partitionId, afterRevision: afterRevision, expectedEpoch: nil, afterOrdinal: afterOrdinal)
        }
        func pullChanges(partitionId: String, afterRevision: UInt64, expectedEpoch: UInt64?, afterOrdinal: UInt32?) async throws -> SyncPullResp {
            let h: (@Sendable (String, UInt64, UInt64?, UInt32?) throws -> SyncPullResp)? = lock.withLock {
                pullCalls.append(PullCall(partitionId: partitionId, afterRevision: afterRevision, expectedEpoch: expectedEpoch, afterOrdinal: afterOrdinal))
                return handler
            }
            if let fn = h {
                return try fn(partitionId, afterRevision, expectedEpoch, afterOrdinal)
            }
            return SyncPullResp(databaseEpoch: 1, currentRevision: afterRevision, gcFloorRevision: 0, securityVersion: 1, events: [], hasMore: false, lastOrdinal: nil)
        }
    }

    private static func note(_ name: String, _ revision: UInt64) -> RecordEnvelope {
        RecordEnvelope(
            partitionId: "notes", path: "/notes/\(name)", revision: revision, generation: 1,
            deleted: false, payload: .object(["rank": .int64(Int64(revision))])
        )
    }

    private func maskedTransport() -> EpochResyncMockTransport {
        let transport = EpochResyncMockTransport()
        transport.handler = { id, revision, _, ordinal in
            SyncPullResp(databaseEpoch: 1, currentRevision: revision, gcFloorRevision: 0,
                         securityVersion: 1, events: [], lastOrdinal: ordinal, snapshotRequired: id == "notes")
        }
        return transport
    }

    @Test("Interrupted epoch recovery retains exact paths and watched partitions after reopening")
    func testInterruptedEpochRecovery() async throws {
        for forced in [false, true] {
            let dir = try makeTempDir("interrupted_epoch")
            defer { try? FileManager.default.removeItem(at: dir) }
            let store = try OfflineStore(storageDir: dir)
            try store.putRecords([Self.note("a", 6), Self.note("b", 7)], databaseEpoch: 1)
            let transport = maskedTransport()
            let client = try ZdbClient(transport: transport, store: store, isOnline: false)
            let stop = try await client.at("/watch").orderBy("rank", .asc).watch { _ in }
            transport.handler = { id, rev, _, ordinal in
                #expect(ordinal == nil)
                if rev == 7 {
                    if forced { throw ZdbError(code: .forceResync, message: "reset") }
                    return SyncPullResp(databaseEpoch: 2, currentRevision: 9, gcFloorRevision: 0, securityVersion: 1, events: [])
                }
                #expect(rev == 0)
                if id == "notes" { throw ZdbError(code: .cursorExpired, message: "expired") }
                return SyncPullResp(databaseEpoch: 2, currentRevision: 0, gcFloorRevision: 0, securityVersion: 1, events: [])
            }
            transport.queryHandler = { _ in throw URLError(.networkConnectionLost) }
            let first = try await client.reconnect()
            #expect(first.epochReset && first.incomplete)
            #expect(transport.pullCalls.contains { $0.partitionId == "watch" })
            stop()
            let reopened = try OfflineStore(storageDir: dir)
            #expect(reopened.cachedRecord(at: "/notes/a") == nil)
            #expect(reopened.recoveryPartitions() == Set(["notes"]))
            transport.queryPaths = []
            transport.queryHandler = { req in
                #expect(req.exactGet)
                let row = req.path == "/notes/a" ? Self.note("a", 10) : Self.note("b", 12)
                return QueryResponse(snapshotRevision: row.revision, databaseEpoch: 2, count: 1, items: [row])
            }
            let retry = try ZdbClient(transport: transport, store: reopened, isOnline: false)
            let result = try await retry.reconnect()
            #expect(!result.incomplete)
            #expect(transport.queryPaths == ["/notes/a", "/notes/b"])
            let done = try OfflineStore(storageDir: dir)
            #expect(done.recoveryPartitions().isEmpty)
            #expect(done.partitionCheckpoint(for: "notes").revision == 10)
            #expect(done.cachedRecord(at: "/notes/b")?.revision == 12)
        }
    }

    @Test("Failed refresh survives reopen and the next pull starts at the earliest completed read")
    func testMaskedRefreshRetry() async throws {
        let dir = try makeTempDir("snapshot_retry")
        defer { try? FileManager.default.removeItem(at: dir) }
        let store = try OfflineStore(storageDir: dir)
        try store.putRecords([Self.note("a", 3), Self.note("b", 4)], databaseEpoch: 1)
        try store.applySyncPull(SyncPullResp(
            databaseEpoch: 1, currentRevision: 4, gcFloorRevision: 0, securityVersion: 1,
            events: [], hasMore: true, lastOrdinal: 7
        ), partitionId: "notes")
        let transport = maskedTransport()
        transport.queryHandler = { q in
            #expect(q.exactGet)
            if q.path == "/notes/b" { throw URLError(.networkConnectionLost) }
            return QueryResponse(snapshotRevision: 10, databaseEpoch: 1, count: 1, items: [Self.note("a", 10)])
        }
        let client = try ZdbClient(transport: transport, store: store, isOnline: false)
        let first = try await client.reconnect()
        #expect(first.incomplete)
        let retry = try OfflineStore(storageDir: dir)
        #expect(retry.cachedRecord(at: "/notes/a")?.revision == 3)
        #expect(retry.cachedRecord(at: "/notes/b")?.revision == 4)
        #expect(retry.partitionCheckpoint(for: "notes") == PartitionJournalCheckpoint(revision: 4, ordinal: 7))

        transport.queryHandler = { q in
            let row = q.path == "/notes/a" ? Self.note("a", 10) : Self.note("b", 12)
            return QueryResponse(snapshotRevision: row.revision, databaseEpoch: 1, count: 1, items: [row])
        }
        let resumed = try ZdbClient(transport: transport, store: retry, isOnline: false)
        let refreshed = try await resumed.reconnect()
        #expect(!refreshed.incomplete)
        #expect(retry.partitionCheckpoint(for: "notes") == PartitionJournalCheckpoint(revision: 10))
        transport.handler = { pid, rev, _, ord in
            #expect(rev == 10 && ord == nil)
            let events = ["a", "b"].map { key in
                ChangeEvent(
                    partitionId: pid, revision: 11, ordinal: key == "a" ? 0 : 1, txId: 11,
                    mutationId: "interleaved", recordPath: "/notes/\(key)", op: .update,
                    changedFields: [], beforeIndexedFields: .absent, afterOrDelta: Self.note(key, 11).payload
                )
            }
            return SyncPullResp(databaseEpoch: 1, currentRevision: 11, gcFloorRevision: 0,
                                securityVersion: 1, events: events)
        }
        _ = try await resumed.reconnect()
        #expect(retry.cachedRecord(at: "/notes/a")?.revision == 11)
        #expect(retry.cachedRecord(at: "/notes/b")?.revision == 12)
    }

    @Test("A custom partition with no observed scope never becomes a collection path")
    func testEmptyCustomScope() async throws {
        let store = try OfflineStore()
        try store.boundaries.addRule(pattern: "/orgs/$orgId/messages/$messageId", partitionSource: "orgId")
        let transport = maskedTransport()
        let client = try ZdbClient(transport: transport, store: store, isOnline: false)
        try store.setPartitionRevision("notes", revision: 4, databaseEpoch: 1)
        let report = try await client.reconnect()
        #expect(report.incomplete)
        #expect(transport.queryPaths.isEmpty)
        #expect(store.partitionCheckpoint(for: "notes").revision == 4)
    }

    @Test("A journal generation may be absent or authoritative at the same revision")
    func testChangeGenerations() throws {
        let request = WireCodec.encodeSyncPullReq(requestId: 1, partitionId: "x", afterRevision: 0, generations: true)
        #expect(try WireCodec.decodeFrame(request).header.flags == 1)
        var bytes = try #require(Data(base64Encoded: "AQAAAAAAAAABAAAAAAAAAAAAAAAAAAAAAQAAAAAAAAABAAAAAQAAAHgBAAAAAAAAAAAAAAABAAAAAAAAAAEAAAAxBgAAAC94LzFfMAAAAAAAAAoCAAAABAAAAGRhdGEHAAAAAAUAAABvd25lcgYBAAAAcwD/////AgcAAAAAAAAA"))
        let page = try WireCodec.decodeSyncPullResp(bytes)
        let base = try WireCodec.decodeSyncPullResp(bytes.dropLast(9))
        #expect(page.events.first?.generation == 7)
        #expect(base.events.first?.generation == nil)
        for missing in 1...8 {
            #expect(throws: ZdbError.self) { try WireCodec.decodeSyncPullResp(bytes.dropLast(missing)) }
        }
        bytes[bytes.count - 8] = 0
        #expect(try WireCodec.decodeSyncPullResp(bytes).events.first?.generation == nil)
        bytes[bytes.count - 9] = 1
        #expect(throws: ZdbError.self) { try WireCodec.decodeSyncPullResp(bytes) }
        let store = try OfflineStore()
        try store.applyChangeEvents(base.events)
        #expect(store.cachedRecord(at: "/x/1_0")?.generation == 0)
        try store.applyChangeEvents(page.events)
        #expect(store.cachedRecord(at: "/x/1_0")?.generation == 7)
    }

    @Test("An empty watch retains the split checkpoint across expiry, deletion and reopen")
    func testMaskedEmptyPage() async throws {
        for gcFloor: UInt64 in [0, 3, 7] {
            let dir = try makeTempDir("empty_watch")
            defer { try? FileManager.default.removeItem(at: dir) }
            let store = try OfflineStore(storageDir: dir)
            let transport = maskedTransport()
            let client = try ZdbClient(transport: transport, store: store, isOnline: false)
            let stop = try await client.at("/notes").orderBy("rank", .asc).watch { _ in }
            defer { stop() }
            let tombstone = RecordEnvelope(partitionId: "notes", path: "/notes/gone", revision: 5,
                                             generation: 7, deleted: true, payload: .absent)
            try store.putRecords([tombstone], databaseEpoch: 1)
            try store.putRecords([Self.note("deleted", 3)], databaseEpoch: 1)
            try store.applySyncPull(SyncPullResp(
                databaseEpoch: 1, currentRevision: 6, gcFloorRevision: 0, securityVersion: 1,
                events: [], hasMore: true, lastOrdinal: 7
            ), partitionId: "notes")
            transport.handler = { id, revision, _, ordinal in
                #expect(id == "notes" && revision == 6 && ordinal == 7)
                if revision < gcFloor { throw ZdbError(code: .cursorExpired, message: "expired") }
                return SyncPullResp(databaseEpoch: 1, currentRevision: revision, gcFloorRevision: 0,
                                    securityVersion: 1, events: [], lastOrdinal: ordinal, snapshotRequired: true)
            }
            transport.queryHandler = { _ in
                QueryResponse(snapshotRevision: 0, databaseEpoch: 1, count: 0, items: [])
            }
            for _ in 0..<2 {
                let report = try await client.reconnect()
                #expect(!report.incomplete && !report.epochReset)
                #expect(report.cursorExpired == (gcFloor == 7))
                let reopened = try OfflineStore(storageDir: dir)
                #expect(reopened.cachedEnvelopeIncludingTombstone(at: "/notes/gone") == tombstone)
                #expect(reopened.cachedRecord(at: "/notes/deleted") == nil)
                #expect(reopened.partitionCheckpoint(for: "notes") == PartitionJournalCheckpoint(revision: 6, ordinal: 7))
            }
            #expect(transport.pullCalls.count == 2)
            #expect(transport.queryPaths == ["/notes", "/notes/deleted", "/notes"])
        }
    }

    private final class WindowTransport: EpochResyncMockTransport, ConcurrentQueryTransport, @unchecked Sendable {}

    @Test("Exact refresh windows drain before failure and retry just the interrupted path")
    func testExactReadWindows() async throws {
        let store = try OfflineStore()
        let transport = WindowTransport()
        transport.handler = maskedTransport().handler
        let client = try ZdbClient(transport: transport, store: store, isOnline: false)
        let rows = (0..<20).map { Self.note(String(format: "%02d", $0), 1) }
        try store.putRecords(rows, databaseEpoch: 1)
        final class Responses: @unchecked Sendable {
            let lock = NSLock()
            var retried = false
            func shouldFail(_ path: String) -> Bool {
                lock.withLock {
                    if path != "/notes/02" || retried { return false }
                    retried = true
                    return true
                }
            }
        }
        let responses = Responses()
        transport.queryHandler = { req in
            if responses.shouldFail(req.path) { throw URLError(.networkConnectionLost) }
            let row = Self.note(String(req.path.suffix(2)), 6)
            return QueryResponse(snapshotRevision: 6, databaseEpoch: 1, count: 1, items: [row], nextPageCursor: nil, includedRefs: [])
        }
        let first = try await client.reconnect()
        #expect(!first.incomplete)
        #expect(transport.queryPaths.count == 21)
        #expect(transport.queryPaths.filter { $0 == "/notes/02" }.count == 2)
        #expect(store.partitionCheckpoint(for: "notes").revision == 6)
        transport.queryPaths = []
        transport.queryHandler = { req in
            let row = Self.note(String(req.path.suffix(2)), 12)
            return QueryResponse(snapshotRevision: 12, databaseEpoch: req.path == "/notes/02" ? 2 : 1,
                                 count: 1, items: [row], nextPageCursor: nil, includedRefs: [])
        }
        let failed = try await client.reconnect()
        #expect(failed.incomplete)
        #expect(transport.queryPaths.count == 8)
        #expect(store.partitionCheckpoint(for: "notes").revision == 6)
        #expect(rows.allSatisfy { store.cachedRecord(at: $0.path)?.revision == 6 })
    }

    @Test("Full query rows replace only the covered document reads")
    func testCoveredRefreshReads() async throws {
        let store = try OfflineStore()
        let transport = maskedTransport()
        let client = try ZdbClient(transport: transport, store: store, isOnline: false)
        let stop = try await client.at("/notes").orderBy("rank", .asc).watch { _ in }
        defer { stop() }
        let rows = (1...100).map { Self.note(String($0), 3) }
        try store.putRecords(rows + [Self.note("other", 2)], databaseEpoch: 1)
        transport.queryHandler = { req in
            if req.exactGet {
                return QueryResponse(snapshotRevision: 9, databaseEpoch: 1, count: 1, items: [Self.note("other", 9)])
            }
            return QueryResponse(snapshotRevision: 8, databaseEpoch: 1, count: 100, items: rows)
        }
        let report = try await client.reconnect()
        #expect(!report.incomplete)
        #expect(transport.queryPaths == ["/notes", "/notes/other"])
        #expect(store.partitionCheckpoint(for: "notes").revision == 8)
        #expect(rows.allSatisfy { store.cachedRecord(at: $0.path) == $0 })
        #expect(store.cachedRecord(at: "/notes/other")?.revision == 9)
    }

    @Test("Masked recovery pages watched scopes, ignores siblings and refuses an incomplete page set")
    func testMaskedWatcherPaging() async throws {
        for cap in [1, 2] {
            let store = try OfflineStore()
            let transport = maskedTransport()
            let client = try ZdbClient(transport: transport, store: store, isOnline: false, maxSyncPullPages: cap)
            let old = PageCursor(databaseEpoch: 1, queryHash: 7, securityVersion: 1,
                                 snapshotRevision: 3, lastSortTuple: [.int64(1)], lastPath: "/notes/old")
            let stop = try await client.at("/notes").orderBy("rank", .asc)
                .select("rank").include("owner").cursor(old).watch { _ in }
            let other = try await client.at("/other").orderBy("rank", .asc).watch { _ in }
            defer { stop(); other() }
            try store.setPartitionRevision("notes", revision: 4, databaseEpoch: 1)
            try store.setPartitionRevision("other", revision: 90, databaseEpoch: 1)
            transport.queryHandler = { q in
                #expect(q.path == "/notes" && q.orderBy.count == 1)
                #expect(q.projection.isEmpty && q.includeRefs.isEmpty)
                let first = q.pageCursor == nil
                let cursor = PageCursor(databaseEpoch: 1, queryHash: 23, securityVersion: 1,
                                        snapshotRevision: 15, lastSortTuple: [.int64(12)], lastPath: "/notes/a")
                if !first { #expect(q.pageCursor == cursor) }
                return QueryResponse(snapshotRevision: 15, databaseEpoch: 1, count: 1,
                                     items: [Self.note(first ? "a" : "b", first ? 12 : 13)],
                                     nextPageCursor: first ? cursor : nil)
            }
            let report = try await client.reconnect()
            #expect(report.incomplete == (cap == 1))
            #expect(store.partitionCheckpoint(for: "notes").revision == (cap == 1 ? 4 : 15))
            #expect(store.partitionCheckpoint(for: "other").revision == 90)
            #expect((store.cachedRecord(at: "/notes/a") == nil) == (cap == 1))
            #expect((store.cachedRecord(at: "/notes/b") == nil) == (cap == 1))
        }
    }

    @Test("Stale, foreign and mixed-epoch snapshots never overwrite a newer local view")
    func testStaleRefreshPublication() async throws {
        for mode in ["concurrent", "foreign", "epoch", "identity", "denied"] {
            let store = try OfflineStore()
            try store.putRecord(Self.note("a", 3), databaseEpoch: 1)
            try store.setPartitionRevision("notes", revision: 4)
            let transport = maskedTransport()
            let client = try ZdbClient(transport: transport, store: store, isOnline: false)
            transport.handler = { _, _, _, _ in throw ZdbError(code: .cursorExpired, message: "expired") }
            transport.queryHandler = { _ in
                if mode == "identity" { _ = store.beginAuthTransition() }
                if mode == "concurrent" { try store.putRecord(Self.note("a", 42)) }
                if mode == "denied" { throw ZdbError(code: .permissionDenied, message: "revoked") }
                let row = mode == "foreign"
                    ? RecordEnvelope(partitionId: "other", path: "/notes/a", revision: 8, generation: 1,
                                     deleted: false, payload: .int64(1))
                    : Self.note("a", 8)
                return QueryResponse(snapshotRevision: 8, databaseEpoch: mode == "epoch" ? 2 : 1, count: 1, items: [row])
            }
            do {
                let report = try await client.reconnect()
                #expect(mode != "identity" && mode != "denied")
                #expect(report.incomplete)
                #expect(store.cachedRecord(at: "/notes/a")?.revision == (mode == "concurrent" ? 42 : 3))
                #expect(store.partitionCheckpoint(for: "notes").revision == 4)
            } catch let error as ZdbError {
                #expect(mode == "identity" || mode == "denied")
                #expect(error.code == .permissionDenied)
                #expect(store.cachedRecord(at: "/notes/a") == nil)
            }
        }
    }

    @Test("Epoch change mid-reconnect passes expectedEpoch, discards obsolete-cursor response, restarts from (0, nil), and reports incomplete when capped")
    func testEpochChangeMidReconnectAndIncompleteFlag() async throws {
        // 1. Server returns response with new databaseEpoch=2 for obsolete cursor (50, nil) -> MUST discard & restart from (0, nil)
        do {
            let store = try OfflineStore()
            try store.putRecord(
                RecordEnvelope(partitionId: "orgs", path: "/orgs/acme/posts/stale", revision: 50, generation: 1, deleted: false, payload: .object(["title": .string("StaleEpoch1")])),
                databaseEpoch: 1
            )
            try store.setPartitionRevision("orgs", revision: 50, databaseEpoch: 1)

            let transport = EpochResyncMockTransport()
            transport.handler = { pid, afterRev, expectedEpoch, _ in
                if afterRev == 50 {
                    // Obsolete-cursor response under new epoch 2 with poison event that MUST BE DISCARDED
                    return SyncPullResp(
                        databaseEpoch: 2,
                        currentRevision: 51,
                        gcFloorRevision: 0,
                        securityVersion: 1,
                        events: [
                            ChangeEvent(partitionId: pid, revision: 51, ordinal: 0, txId: 51, mutationId: "m-obsolete", recordPath: "/orgs/acme/posts/obsolete", op: .insert, changedFields: [], beforeIndexedFields: .absent, afterOrDelta: .object(["title": .string("MustDiscard")]))
                        ],
                        hasMore: false,
                        lastOrdinal: nil
                    )
                }
                // Clean restart from (0, nil) under expectedEpoch == 2
                return SyncPullResp(
                    databaseEpoch: 2,
                    currentRevision: 3,
                    gcFloorRevision: 0,
                    securityVersion: 1,
                    events: [
                        ChangeEvent(partitionId: pid, revision: 3, ordinal: 0, txId: 3, mutationId: "m-fresh", recordPath: "/orgs/acme/posts/fresh", op: .insert, changedFields: [], beforeIndexedFields: .absent, afterOrDelta: .object(["title": .string("FreshEpoch2")]))
                    ],
                    hasMore: false,
                    lastOrdinal: nil
                )
            }

            let client = try ZdbClient(transport: transport, store: store, isOnline: false)
            let rep = try await client.reconnect(partitions: ["orgs"])

            #expect(rep.epochReset == true)
            #expect(rep.incomplete == false)
            #expect(rep.pulledEvents == 1)
            #expect(store.metadata().databaseEpoch == 2)
            #expect(store.cachedRecord(at: "/orgs/acme/posts/stale") == nil)
            #expect(store.cachedRecord(at: "/orgs/acme/posts/obsolete") == nil)
            #expect(store.cachedRecord(at: "/orgs/acme/posts/fresh")?.payload.objectValue?["title"] == .string("FreshEpoch2"))

            #expect(transport.pullCalls.count == 2)
            #expect(transport.pullCalls[0] == .init(partitionId: "orgs", afterRevision: 50, expectedEpoch: 1, afterOrdinal: nil))
            #expect(transport.pullCalls[1] == .init(partitionId: "orgs", afterRevision: 0, expectedEpoch: 2, afterOrdinal: nil))
        }

        // 2. Server throws FORCE_RESYNC on expectedEpoch mismatch -> clears cache, updates epoch, restarts from (0, nil)
        do {
            let store = try OfflineStore()
            try store.putRecord(
                RecordEnvelope(partitionId: "orgs", path: "/orgs/acme/posts/old", revision: 20, generation: 1, deleted: false, payload: .object(["title": .string("Old")])),
                databaseEpoch: 1
            )
            try store.setPartitionRevision("orgs", revision: 20, databaseEpoch: 1)

            let transport = EpochResyncMockTransport()
            transport.handler = { pid, afterRev, expectedEpoch, _ in
                if expectedEpoch == 1 {
                    throw ZdbError(code: .forceResync, message: "database_epoch mismatch")
                }
                return SyncPullResp(
                    databaseEpoch: 3,
                    currentRevision: 4,
                    gcFloorRevision: 0,
                    securityVersion: 1,
                    events: [
                        ChangeEvent(partitionId: pid, revision: 4, ordinal: 0, txId: 4, mutationId: "m-ep3", recordPath: "/orgs/acme/posts/ep3", op: .insert, changedFields: [], beforeIndexedFields: .absent, afterOrDelta: .object(["title": .string("Epoch3")]))
                    ],
                    hasMore: false,
                    lastOrdinal: nil
                )
            }

            let client = try ZdbClient(transport: transport, store: store, isOnline: false)
            let rep = try await client.reconnect(partitions: ["orgs"])

            #expect(rep.epochReset == true)
            #expect(rep.incomplete == false)
            #expect(rep.pulledEvents == 1)
            #expect(store.metadata().databaseEpoch == 3)
            #expect(store.cachedRecord(at: "/orgs/acme/posts/old") == nil)
            #expect(store.cachedRecord(at: "/orgs/acme/posts/ep3") != nil)
            #expect(transport.pullCalls.count == 2)
            #expect(transport.pullCalls[0].expectedEpoch == 1 && transport.pullCalls[0].afterRevision == 20)
            #expect(transport.pullCalls[1].expectedEpoch == nil && transport.pullCalls[1].afterRevision == 0)
        }

        // 3. maxSyncPullPages cap hit while hasMore == true -> report.incomplete == true
        do {
            let store = try OfflineStore()
            let transport = EpochResyncMockTransport()
            transport.handler = { pid, afterRev, _, _ in
                let nextRev = afterRev + 1
                return SyncPullResp(
                    databaseEpoch: 1,
                    currentRevision: nextRev,
                    gcFloorRevision: 0,
                    securityVersion: 1,
                    events: [
                        ChangeEvent(partitionId: pid, revision: nextRev, ordinal: 0, txId: nextRev, mutationId: "m-\(nextRev)", recordPath: "/orgs/acme/posts/p\(nextRev)", op: .insert, changedFields: [], beforeIndexedFields: .absent, afterOrDelta: .object(["rev": .int64(Int64(nextRev))]))
                    ],
                    hasMore: true,
                    lastOrdinal: nil
                )
            }

            let client = try ZdbClient(transport: transport, store: store, isOnline: false, maxSyncPullPages: 2)
            let rep = try await client.reconnect(partitions: ["orgs"])
            #expect(rep.incomplete == true)
            #expect(rep.pulledEvents == 2)
            #expect(transport.pullCalls.count == 2)
        }
    }

    @Test("BoundaryRegistry.autoRegistry resolves arbitrary nested paths identically to Zig initAuto and supports opt-in rules")
    func testAutoBoundaryRegistryParityWithZigInitAuto() throws {
        let reg = BoundaryRegistry.autoRegistry()

        let rTask = try #require(reg.resolve("/tasks/t1"))
        #expect(rTask.partitionId == "tasks")
        #expect(rTask.boundaryPath == "/tasks/t1")
        #expect(rTask.subpath == "")
        #expect(rTask.rulePattern == "/auto")

        let rOrgTask = try #require(reg.resolve("/orgs/acme/tasks/t1"))
        #expect(rOrgTask.partitionId == "orgs")
        #expect(rOrgTask.boundaryPath == "/orgs/acme/tasks/t1")
        #expect(rOrgTask.subpath == "")
        #expect(rOrgTask.rulePattern == "/auto")

        let rSub = try #require(reg.resolve("/orgs/acme/tasks/t1/title"))
        #expect(rSub.partitionId == "orgs")
        #expect(rSub.boundaryPath == "/orgs/acme/tasks/t1")
        #expect(rSub.subpath == "title")
        #expect(rSub.rulePattern == "/auto")

        // Single-segment collection path has no document boundary, resolves via resolveCollectionPartition
        #expect(reg.resolve("/tasks") == nil)
        #expect(reg.resolve("/") == nil)
        #expect(reg.resolveCollectionPartition("/tasks") == "tasks")
        #expect(reg.resolveCollectionPartition("/orgs/acme/tasks") == "orgs")

        // OfflineStore defaults to autoRegistry() and overlays /tasks/t1 + /tasks/t1/title cleanly
        let store = try OfflineStore()
        #expect(store.boundaries.autoBoundary == true)
        #expect(store.resolvePartitionId(for: "/tasks/t1") == "tasks")
        #expect(store.resolvePartitionId(for: "/tasks") == "tasks")
        try store.enqueueMutation(PendingMutation(
            clientId: "c1",
            mutationId: "m1",
            op: .set,
            path: "/tasks/t1/title",
            payload: .string("Ship Auto-Boundary")
        ))
        let overlaid = store.readWithOverlay(at: "/tasks/t1")
        #expect(overlaid.pendingWrites == true)
        #expect(overlaid.data.objectValue?["title"] == .string("Ship Auto-Boundary"))

        // Opt-in explicit boundary rule overrides per-org bucketing while preserving auto-boundary fallback
        try reg.addRule(
            pattern: "/orgs/$orgId/messages/$messageId",
            partitionSource: "orgId",
            bucketVar: "messageId",
            bucketCount: 8
        )
        let rMsg = try #require(reg.resolve("/orgs/acme/messages/m1"))
        #expect(rMsg.partitionId == "acme#b\(ZdbValue.bucket("m1", n: 8))")
        #expect(rMsg.boundaryPath == "/orgs/acme/messages/m1")
        #expect(rMsg.subpath == "")
        #expect(reg.resolve("/tasks/t2")?.partitionId == "tasks")
    }

    private final class AuthTransitionGatedTransport: ZdbTransport, @unchecked Sendable {
        let defaultClientId = "swift-auth-race"
        private let lock = NSLock()
        private var seq: UInt64 = 1
        private var currentSubject: String = ""
        private var _sentMutations: [(subject: String, env: MutationEnvelope)] = []
        private var _sentTxs: [(subject: String, tx: TxRequest)] = []

        private var holdNextAuth = false
        private var failNextAuth = false
        private var authEnteredCont: CheckedContinuation<Void, Never>?
        private var authReleaseCont: CheckedContinuation<AuthResp, Error>?

        var sentMutations: [(subject: String, env: MutationEnvelope)] {
            lock.withLock { _sentMutations }
        }

        var sentTxs: [(subject: String, tx: TxRequest)] {
            lock.withLock { _sentTxs }
        }

        func armHoldNextAuth() {
            lock.withLock { holdNextAuth = true }
        }

        func armFailNextAuth() {
            lock.withLock { failNextAuth = true }
        }

        func waitUntilAuthEntered() async {
            await withCheckedContinuation { cont in
                lock.withLock {
                    if authReleaseCont != nil {
                        cont.resume()
                    } else {
                        authEnteredCont = cont
                    }
                }
            }
        }

        func releaseAuth(with resp: AuthResp) {
            let cont: CheckedContinuation<AuthResp, Error>? = lock.withLock {
                let c = authReleaseCont
                authReleaseCont = nil
                return c
            }
            cont?.resume(returning: resp)
        }

        func nextMutationId() -> String {
            lock.withLock {
                let id = "auth-race-\(seq)"
                seq += 1
                return id
            }
        }

        func authenticate(_ token: String) async throws -> AuthResp {
            let claims = OfflineIdentityBinding.decodeJwtClaims(token)
            let sub = claims.subject.isEmpty ? token : claims.subject
            let (shouldFail, shouldHold): (Bool, Bool) = lock.withLock {
                // Simulate server switching active principal to `sub` BEFORE response returns
                currentSubject = sub
                if failNextAuth {
                    failNextAuth = false
                    return (true, false)
                }
                if holdNextAuth {
                    holdNextAuth = false
                    return (false, true)
                }
                return (false, false)
            }
            if shouldFail {
                throw ZdbError(code: .internalError, message: "Simulated transport drop after AUTH_REQ(\(sub))")
            }
            if shouldHold {
                return try await withCheckedThrowingContinuation { cont in
                    let notify: CheckedContinuation<Void, Never>? = lock.withLock {
                        authReleaseCont = cont
                        let n = authEnteredCont
                        authEnteredCont = nil
                        return n
                    }
                    notify?.resume()
                }
            }
            return AuthResp(authenticated: true, subject: sub, securityVersion: 1)
        }

        func executeQuery(_ req: QueryRequest) async throws -> QueryResponse {
            QueryResponse(snapshotRevision: 1, databaseEpoch: 1, count: 0, items: [], nextPageCursor: nil, includedRefs: [])
        }

        func executeExplain(_ req: QueryRequest) async throws -> ExplainReport {
            ExplainReport(planKind: 0, indexId: nil, indexName: "", recordsScanned: 0, resultsReturned: 0, rlsFiltered: 0, elapsedUs: 0, estimatedCost: 0)
        }

        func executeMutate(_ env: MutationEnvelope) async throws -> MutationReceipt {
            lock.withLock {
                _sentMutations.append((currentSubject, env))
            }
            return MutationReceipt(revision: 10, generation: 1, status: .ok, result: env.payload)
        }

        func executeTx(_ tx: TxRequest) async throws -> MutationReceipt {
            lock.withLock {
                _sentTxs.append((currentSubject, tx))
            }
            return MutationReceipt(revision: 11, generation: 1, status: .ok, result: .absent)
        }

        func pullChanges(partitionId: String, afterRevision: UInt64) async throws -> SyncPullResp {
            SyncPullResp(databaseEpoch: 1, currentRevision: 1, gcFloorRevision: 0, securityVersion: 1, events: [])
        }
    }

    @Test("Concurrent authenticate() locks OfflineStore and blocks previous-user outbox replay as next user")
    func testConcurrentAuthTransitionBlocksPreviousUserOutboxReplay() async throws {
        let tokenAlice = try Self.makeFakeJwt([
            "iss": "https://auth.example.com",
            "aud": "zdb-api",
            "tenant_id": "tenant-1",
            "sub": "alice",
        ])
        let tokenBob = try Self.makeFakeJwt([
            "iss": "https://auth.example.com",
            "aud": "zdb-api",
            "tenant_id": "tenant-1",
            "sub": "bob",
        ])
        let tokenCharlie = try Self.makeFakeJwt([
            "iss": "https://auth.example.com",
            "aud": "zdb-api",
            "tenant_id": "tenant-1",
            "sub": "charlie",
        ])

        let transport = AuthTransitionGatedTransport()
        let store = try OfflineStore()
        let client = try ZdbClient(
            transport: transport,
            store: store,
            isOnline: true,
            endpoint: "ws://127.0.0.1:7654/v1/ws",
            database: "prod"
        )

        // 1. Alice authenticates, caches a secret, goes offline, and queues a planted write to a Bob-writable path
        _ = try await client.authenticate(tokenAlice)
        try store.putRecord(
            RecordEnvelope(
                partitionId: "shared",
                path: "/shared/alice-secret",
                revision: 1,
                generation: 1,
                deleted: false,
                payload: .object(["secret": .string("alice-only")])
            ),
            databaseEpoch: 1
        )
        client.setOnline(false)
        _ = try await client.at("/shared/bob-only").set(.object(["pwnedBy": .string("alice")]))
        #expect(store.pendingCount() == 1)

        // 2. Client goes online and starts authenticate(Bob); transport switches principal to Bob and pauses mid-flight
        client.setOnline(true)
        transport.armHoldNextAuth()
        let authTask = Task {
            try await client.authenticate(tokenBob)
        }
        await transport.waitUntilAuthEntered()

        // 3. While authenticate(Bob) is paused mid-flight AFTER transport principal switched to Bob:
        //    store MUST be locked, and concurrent reconnect(), set(), get(), and transaction() MUST fail closed!
        #expect(store.isIdentityLocked)
        #expect(store.isAuthTransitionInProgress)
        #expect(store.pendingCount() == 0)
        #expect(store.pendingOutbox().isEmpty)
        #expect(store.cachedRecord(at: "/shared/alice-secret") == nil)

        var reconnectDenied = false
        do {
            _ = try await client.reconnect()
        } catch let err as ZdbError {
            reconnectDenied = (err.code == .permissionDenied)
        }
        #expect(reconnectDenied, "Concurrent reconnect() during authenticate() must fail closed")

        var mutateDenied = false
        do {
            _ = try await client.at("/shared/x").set(.object(["v": .int64(1)]))
        } catch let err as ZdbError {
            mutateDenied = (err.code == .permissionDenied)
        }
        #expect(mutateDenied, "Concurrent set() during authenticate() must fail closed")

        var getDenied = false
        do {
            _ = try await client.at("/shared/alice-secret").get()
        } catch let err as ZdbError {
            getDenied = (err.code == .permissionDenied)
        }
        #expect(getDenied, "Concurrent get() during authenticate() must fail closed")

        var txDenied = false
        do {
            _ = try await client.at("/").transaction(
                partitionId: "shared",
                ops: [TxSubOp(op: .set, path: "/shared/tx-x", payload: .object(["v": .int64(1)]))]
            )
        } catch let err as ZdbError {
            txDenied = (err.code == .permissionDenied)
        }
        #expect(txDenied, "Concurrent transaction() during authenticate() must fail closed")

        #expect(transport.sentMutations.isEmpty, "ZERO mutations may be sent while authenticate(Bob) is in flight")
        #expect(transport.sentTxs.isEmpty, "ZERO transactions may be sent while authenticate(Bob) is in flight")

        // 4. Resume authenticate(Bob) -> completes cleanly, quarantines Alice's outbox, wipes Alice's cache
        transport.releaseAuth(with: AuthResp(authenticated: true, subject: "bob", securityVersion: 1))
        let bobAuthResp = try await authTask.value
        #expect(bobAuthResp.authenticated)
        #expect(bobAuthResp.subject == "bob")
        #expect(!store.isIdentityLocked)
        #expect(!store.isAuthTransitionInProgress)
        #expect(store.boundIdentity()?.subject == "bob")
        #expect(store.pendingCount() == 0)
        #expect(store.quarantinedOutbox().count == 1)
        #expect(store.quarantinedOutbox().first?.entries.first?.path == "/shared/bob-only")
        #expect(store.cachedRecord(at: "/shared/alice-secret") == nil)
        #expect(transport.sentMutations.isEmpty, "ZERO of Alice's queued mutations may ever be sent as Bob")

        // 5. Bob's own write now executes cleanly as Bob
        let bobReceipt = try await client.at("/shared/bob-own").set(.object(["author": .string("bob")]))
        #expect(bobReceipt.status == .ok)
        #expect(transport.sentMutations.count == 1)
        #expect(transport.sentMutations[0].subject == "bob")
        #expect(transport.sentMutations[0].env.path == "/shared/bob-own")

        // 6. Failed transport.authenticate() MUST keep store locked (fail-closed) until subsequent valid authenticate()
        client.setOnline(false)
        _ = try await client.at("/shared/bob-offline").set(.object(["v": .string("bob-pending")]))
        #expect(store.pendingCount() == 1)
        client.setOnline(true)
        transport.armFailNextAuth()
        var authFailed = false
        do {
            _ = try await client.authenticate(tokenCharlie)
        } catch {
            authFailed = true
        }
        #expect(authFailed)
        #expect(store.isIdentityLocked, "Store must remain locked after transport.authenticate() throws")
        #expect(!store.isAuthTransitionInProgress)

        var reconnectAfterFailDenied = false
        do {
            _ = try await client.reconnect()
        } catch let err as ZdbError {
            reconnectAfterFailDenied = (err.code == .permissionDenied)
        }
        #expect(reconnectAfterFailDenied)

        var mutateAfterFailDenied = false
        do {
            _ = try await client.at("/shared/after-fail").set(.object(["v": .int64(2)]))
        } catch let err as ZdbError {
            mutateAfterFailDenied = (err.code == .permissionDenied)
        }
        #expect(mutateAfterFailDenied)
        #expect(transport.sentMutations.count == 1, "Bob's queued mutation must NOT replay after failed authenticate()")

        // 7. Subsequent valid authenticate(Charlie) succeeds, quarantines Bob's outbox, and unlocks cleanly for Charlie
        _ = try await client.authenticate(tokenCharlie)
        #expect(!store.isIdentityLocked)
        #expect(store.boundIdentity()?.subject == "charlie")
        #expect(store.pendingCount() == 0)
        #expect(store.quarantinedOutbox().count == 2)
        _ = try await client.at("/shared/charlie-own").set(.object(["author": .string("charlie")]))
        #expect(transport.sentMutations.count == 2)
        #expect(transport.sentMutations[1].subject == "charlie")
        #expect(transport.sentMutations[1].env.path == "/shared/charlie-own")
    }
}
