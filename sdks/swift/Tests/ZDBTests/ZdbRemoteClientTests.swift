import Testing
import Foundation
@testable import ZDB

private final class MockWebSocketConnection: ZdbWebSocketConnection, @unchecked Sendable {
    private let lock = NSLock()
    private var incomingQueue: [Result<Data, Error>] = []
    private var receiveWaiters: [CheckedContinuation<Data, Error>] = []
    private var closed = false
    let onSend: @Sendable (Data, MockWebSocketConnection) -> Void

    init(onSend: @escaping @Sendable (Data, MockWebSocketConnection) -> Void) {
        self.onSend = onSend
    }

    func pushServerFrame(_ data: Data) {
        let waiter: CheckedContinuation<Data, Error>? = lock.withLock {
            if closed { return nil }
            if !receiveWaiters.isEmpty {
                return receiveWaiters.removeFirst()
            }
            incomingQueue.append(.success(data))
            return nil
        }
        waiter?.resume(returning: data)
    }

    func simulateDisconnect(_ error: Error = ZdbError(code: .internalError, message: "simulated disconnect")) {
        let waiters: [CheckedContinuation<Data, Error>] = lock.withLock {
            closed = true
            let w = receiveWaiters
            receiveWaiters.removeAll()
            incomingQueue.append(.failure(error))
            return w
        }
        for w in waiters {
            w.resume(throwing: error)
        }
    }

    func send(_ data: Data) async throws {
        let isClosed = lock.withLock { closed }
        if isClosed {
            throw ZdbError(code: .internalError, message: "socket closed")
        }
        onSend(data, self)
    }

    func receive() async throws -> Data {
        try await withCheckedThrowingContinuation { cont in
            let immediate: Result<Data, Error>? = lock.withLock {
                if !incomingQueue.isEmpty {
                    return incomingQueue.removeFirst()
                }
                if closed {
                    return .failure(ZdbError(code: .internalError, message: "socket closed"))
                }
                receiveWaiters.append(cont)
                return nil
            }
            if let result = immediate {
                cont.resume(with: result)
            }
        }
    }

    func close(code: URLSessionWebSocketTask.CloseCode, reason: Data?) {
        simulateDisconnect(ZdbError(code: .internalError, message: "closed"))
    }
}

private final class MockZdbServerTransport: ZdbWebSocketTransport, @unchecked Sendable {
    private let lock = NSLock()
    private var _connectCount = 0
    private var _activeConnections: [MockWebSocketConnection] = []
    private var _records: [String: RecordEnvelope] = [:]
    private var _indexes: [IndexDef] = []
    private var _revision: UInt64 = 1
    private var _nextSubId: UInt64 = 100
    private var _authTokens: [String] = []
    private var _unsubscribedIds: [UInt64] = []
    private var _lastSyncPullReq: SyncPullRequest?
    private var _lastQueryReq: QueryRequest?
    private var _failNextConnects: Int = 0

    var connectCount: Int { lock.withLock { _connectCount } }
    var authTokens: [String] { lock.withLock { _authTokens } }
    var unsubscribedIds: [UInt64] { lock.withLock { _unsubscribedIds } }
    var lastSyncPullReq: SyncPullRequest? { lock.withLock { _lastSyncPullReq } }
    var lastQueryReq: QueryRequest? { lock.withLock { _lastQueryReq } }

    func setFailNextConnects(_ n: Int) {
        lock.withLock { _failNextConnects = n }
    }

    func latestConnection() -> MockWebSocketConnection? {
        lock.withLock { _activeConnections.last }
    }

    func pushDelta(subscriptionId: UInt64, events: [ChangeEvent]) {
        guard let conn = latestConnection() else { return }
        let frame = ZdbWireCodec.encodeSubscribeDelta(
            delta: SubscribeDelta(subscriptionId: subscriptionId, databaseEpoch: 1, securityVersion: 1, deltas: events)
        )
        conn.pushServerFrame(frame)
    }

    func connect(url: URL) async throws -> ZdbWebSocketConnection {
        let shouldFail: Bool = lock.withLock {
            _connectCount += 1
            if _failNextConnects > 0 {
                _failNextConnects -= 1
                return true
            }
            return false
        }
        if shouldFail {
            throw ZdbError(code: .internalError, message: "transient dial failure")
        }

        let conn = MockWebSocketConnection { [weak self] data, connection in
            self?.handleClientFrame(data, on: connection)
        }
        lock.withLock { _activeConnections.append(conn) }
        return conn
    }

    private func handleClientFrame(_ frameData: Data, on conn: MockWebSocketConnection) {
        guard let (hdr, payload) = try? ZdbWireCodec.decodeFrame(frameData) else { return }
        let reqId = hdr.requestId

        switch hdr.msgType {
        case .authReq:
            if let token = try? ZdbWireCodec.decodeAuthReq(payload) {
                lock.withLock { _authTokens.append(token) }
                if token == "invalid" {
                    conn.pushServerFrame(ZdbWireCodec.encodeErrorResp(requestId: reqId, code: .permissionDenied, message: "bad token"))
                } else {
                    conn.pushServerFrame(ZdbWireCodec.encodeAuthResp(requestId: reqId, resp: AuthResp(authenticated: true, subject: "user-\(token)", securityVersion: 2)))
                }
            }
        case .ping:
            conn.pushServerFrame(ZdbWireCodec.encodePong(requestId: reqId, payload: payload))
        case .mutateReq:
            guard let env = try? ZdbWireCodec.decodeMutateReq(payload) else { return }
            let receipt: MutationReceipt = lock.withLock {
                _revision += 1
                let rev = _revision
                switch env.op {
                case .set:
                    _records[env.path] = RecordEnvelope(partitionId: "acme", path: env.path, revision: rev, generation: 1, deleted: false, payload: env.payload)
                case .patch:
                    var existing = _records[env.path]?.payload.objectValue ?? [:]
                    if case .object(let patchFields) = env.payload {
                        for (k, v) in patchFields {
                            if v.isAbsent { existing.removeValue(forKey: k) } else { existing[k] = v }
                        }
                    }
                    _records[env.path] = RecordEnvelope(partitionId: "acme", path: env.path, revision: rev, generation: 1, deleted: false, payload: .object(existing))
                case .delete:
                    _records.removeValue(forKey: env.path)
                default:
                    break
                }
                return MutationReceipt(revision: rev, generation: 1, status: .ok, result: env.payload)
            }
            conn.pushServerFrame(ZdbWireCodec.encodeMutationReceipt(requestId: reqId, receipt: receipt))
        case .queryReq:
            guard let q = try? ZdbWireCodec.decodeQueryReq(payload) else { return }
            let resp: QueryResponse = lock.withLock {
                _lastQueryReq = q
                if q.exactGet {
                    let items = _records[q.path].map { [$0] } ?? []
                    return QueryResponse(snapshotRevision: _revision, databaseEpoch: 1, count: UInt64(items.count), items: items)
                }
                let items = _records.values
                    .filter { $0.path.hasPrefix(q.path + "/") }
                    .sorted { $0.path < $1.path }
                let limited = q.limit.map { Array(items.prefix(Int($0))) } ?? items
                let distances: [Float] = q.vector != nil
                    ? limited.enumerated().map { Float($0.offset) * 0.125 }
                    : []
                return QueryResponse(
                    snapshotRevision: _revision,
                    databaseEpoch: 1,
                    count: UInt64(limited.count),
                    items: limited,
                    distances: distances
                )
            }
            conn.pushServerFrame(ZdbWireCodec.encodeQueryResp(requestId: reqId, resp: resp))
        case .adminIndexReq:
            guard let (action, def) = try? ZdbWireCodec.decodeAdminIndexReq(payload) else { return }
            let defs: [IndexDef] = lock.withLock {
                if action == AdminIndexAction.add.rawValue {
                    _indexes.removeAll { $0.id == def.id }
                    _indexes.append(def)
                } else if action == AdminIndexAction.drop.rawValue {
                    _indexes.removeAll { $0.id == def.id }
                }
                return _indexes
            }
            conn.pushServerFrame(ZdbWireCodec.encodeAdminIndexResp(requestId: reqId, defs: defs))
        case .syncPullReq:
            guard let req = try? ZdbWireCodec.decodeSyncPullReq(payload) else { return }
            let rev = lock.withLock { () -> UInt64 in
                _lastSyncPullReq = req
                return _revision
            }
            let ev = ChangeEvent(
                partitionId: req.partitionId,
                revision: rev,
                ordinal: (req.afterOrdinal ?? 0) + 1,
                txId: 50,
                mutationId: "sync-m1",
                recordPath: "/orgs/\(req.partitionId)/posts/p1",
                op: .update,
                changedFields: ["title"],
                beforeIndexedFields: .absent,
                afterOrDelta: .object(["title": .string("Synced")])
            )
            let resp = SyncPullResp(
                databaseEpoch: 1,
                currentRevision: rev,
                gcFloorRevision: 0,
                securityVersion: 2,
                events: [ev],
                hasMore: true,
                lastOrdinal: ev.ordinal
            )
            conn.pushServerFrame(ZdbWireCodec.encodeSyncPullResp(requestId: reqId, resp: resp))
        case .subscribeReq:
            guard let req = try? ZdbWireCodec.decodeSubscribeReq(payload) else { return }
            let (subId, rev) = lock.withLock { () -> (UInt64, UInt64) in
                let sid = _nextSubId
                _nextSubId += 1
                return (sid, _revision)
            }
            let cur = Cursor(databaseEpoch: 1, partitionId: "acme", revision: rev, queryHash: 0, securityVersion: 2)
            let initialDelta: [ChangeEvent] = req.cursor == nil ? [] : [
                ChangeEvent(
                    partitionId: "acme",
                    revision: rev + 1,
                    ordinal: 0,
                    txId: 77,
                    mutationId: "resumed-1",
                    recordPath: "\(req.path)/resumed",
                    op: .insert,
                    changedFields: ["title"],
                    beforeIndexedFields: .absent,
                    afterOrDelta: .object(["title": .string("AfterReconnect")])
                )
            ]
            let ack = SubscribeAck(subscriptionId: subId, cursor: cur, snapshot: [], deltas: initialDelta)
            conn.pushServerFrame(ZdbWireCodec.encodeSubscribeAck(requestId: reqId, ack: ack))
        case .unsubscribeReq:
            if let sid = try? ZdbWireCodec.decodeUnsubscribeReq(payload) {
                lock.withLock { _unsubscribedIds.append(sid) }
                conn.pushServerFrame(ZdbWireCodec.encodePong(requestId: reqId, payload: Data()))
            }
        default:
            conn.pushServerFrame(ZdbWireCodec.encodeErrorResp(requestId: reqId, code: .invalidArgument, message: "unsupported"))
        }
    }
}

@Suite("ZDB Swift Remote WebSocket Client Tests")
struct ZdbRemoteClientTests {
    @Test("Remote client connect, auth, CRUD, query, ensureIndex, syncPull with trailing ordinal, ping, and close")
    func testRemoteClientCoreOperations() async throws {
        let server = MockZdbServerTransport()
        let client = ZdbRemoteClient(
            transport: server,
            clientId: "swift-test",
            reconnectPolicy: ZdbReconnectPolicy(enabled: false)
        )
        defer { client.close() }

        #expect(client.connectionState == .disconnected)
        try await client.connect(url: "ws://127.0.0.1:7654/v1/ws", token: "tok-alice")
        #expect(client.connectionState == .connected)
        #expect(server.authTokens == ["tok-alice"])

        // Ping / Pong
        let pong = try await client.ping(payload: Data("ping-1".utf8))
        #expect(pong == Data("ping-1".utf8))

        // Set / Get / Update / Delete
        let rSet = try await client.set(path: "/orgs/acme/posts/p1", value: .object([
            "title": .string("Hello Remote"),
            "likes": .int64(10),
            "temp": .string("gone"),
        ]))
        #expect(rSet.status == .ok)

        let v1 = try await client.get(path: "/orgs/acme/posts/p1")
        #expect(v1.objectValue?["title"] == .string("Hello Remote"))

        _ = try await client.update(path: "/orgs/acme/posts/p1", patch: [
            "likes": .int64(25),
            "temp": .absent,
        ])
        let v2 = try await client.get(path: "/orgs/acme/posts/p1")
        #expect(v2.objectValue?["likes"] == .int64(25))
        #expect(v2.objectValue?["temp"] == nil)

        // Query
        let qResp = try await client.query(path: "/orgs/acme/posts", limit: 10)
        #expect(qResp.items.count == 1)
        #expect(qResp.items[0].path == "/orgs/acme/posts/p1")

        // EnsureIndex
        let idxDef = IndexDef(
            id: 1,
            name: "posts_likes",
            collectionPattern: "/orgs/$orgId/posts/$postId",
            fields: [IndexFieldDef(name: "likes", direction: .desc)]
        )
        let defs = try await client.ensureIndex(idxDef)
        #expect(defs.count == 1)
        #expect(defs[0].name == "posts_likes")

        // SyncPull with optional trailing afterOrdinal / hasMore / lastOrdinal
        let pull = try await client.syncPull(partitionId: "acme", afterRevision: 1, expectedEpoch: 1, afterOrdinal: 3)
        #expect(server.lastSyncPullReq?.afterOrdinal == 3)
        #expect(pull.hasMore == true)
        #expect(pull.lastOrdinal == 4)
        #expect(pull.events.count == 1)

        // Delete
        _ = try await client.delete(path: "/orgs/acme/posts/p1")
        let v3 = try await client.get(path: "/orgs/acme/posts/p1")
        #expect(v3.isAbsent)

        client.close()
        #expect(client.connectionState == .closed)
    }

    @Test("AsyncSequence watch(path:) and watchQuery(...) deliver real-time ChangeEvents and unsubscribe on cancel")
    func testAsyncSequenceWatchAndWatchQuery() async throws {
        let server = MockZdbServerTransport()
        let client = ZdbRemoteClient(
            transport: server,
            clientId: "swift-watch",
            reconnectPolicy: ZdbReconnectPolicy(enabled: false)
        )
        defer { client.close() }

        try await client.connect(url: "ws://127.0.0.1:7654/v1/ws", token: "tok-watch")

        // 1. watch(path:)
        let collectTask = Task<[ZdbChangeEvent], Error> {
            var collected: [ZdbChangeEvent] = []
            for try await ev in client.watch(path: "/orgs/acme/posts/p1", kind: .exactPath) {
                collected.append(ev)
                if collected.count == 2 { break }
            }
            return collected
        }

        // Wait briefly for SUBSCRIBE_REQ/ACK handshake (subId = 100)
        try await Task.sleep(nanoseconds: 50_000_000)

        let ev1 = ChangeEvent(
            partitionId: "acme",
            revision: 10,
            ordinal: 0,
            txId: 1,
            mutationId: "w-1",
            recordPath: "/orgs/acme/posts/p1",
            op: .insert,
            changedFields: ["title"],
            beforeIndexedFields: .absent,
            afterOrDelta: .object(["title": .string("First"), "likes": .int64(5)])
        )
        let ev2 = ChangeEvent(
            partitionId: "acme",
            revision: 11,
            ordinal: 0,
            txId: 2,
            mutationId: "w-2",
            recordPath: "/orgs/acme/posts/p1",
            op: .update,
            changedFields: ["likes"],
            beforeIndexedFields: .absent,
            afterOrDelta: .object(["title": .string("First"), "likes": .int64(50)])
        )
        server.pushDelta(subscriptionId: 100, events: [ev1, ev2])

        let received = try await collectTask.value
        #expect(received == [ev1, ev2])

        // Wait briefly for onTermination to send UNSUBSCRIBE_REQ
        try await Task.sleep(nanoseconds: 50_000_000)
        #expect(server.unsubscribedIds.contains(100))

        // 2. watchQuery(...) with client-side filter (likes >= 20)
        let qStream = client.watchQuery(
            path: "/orgs/acme/posts",
            filters: [QueryFilter(field: "likes", op: .ge, value: .int64(20))]
        )
        let qTask = Task<[ZdbChangeEvent], Error> {
            var out: [ZdbChangeEvent] = []
            for try await ev in qStream {
                out.append(ev)
                if out.count == 1 { break }
            }
            return out
        }

        try await Task.sleep(nanoseconds: 50_000_000)
        // subId = 101; push ev1 (likes=5, filtered out) then ev2 (likes=50, passes)
        server.pushDelta(subscriptionId: 101, events: [ev1, ev2])
        let qReceived = try await qTask.value
        #expect(qReceived == [ev2])
    }

    @Test("Auto-reconnect with exponential backoff transitions connectionState and restores active watch streams")
    func testAutoReconnectAndStateStream() async throws {
        let server = MockZdbServerTransport()
        let client = ZdbRemoteClient(
            transport: server,
            clientId: "swift-reconn",
            reconnectPolicy: ZdbReconnectPolicy(enabled: true, initialDelayMs: 15, maxDelayMs: 60, backoffMultiplier: 2.0, maxAttempts: 5)
        )
        defer { client.close() }

        let stateStream = client.connectionStates()
        let statesTask = Task<[ZdbConnectionState], Never> {
            var seen: [ZdbConnectionState] = []
            for await s in stateStream {
                seen.append(s)
                if seen.filter({ $0 == .connected }).count >= 2 {
                    break
                }
            }
            return seen
        }

        try await client.connect(url: "ws://127.0.0.1:7654/v1/ws", token: "tok-reconn")

        // Start a watch stream that expects to survive disconnect & receive resumed delta
        let watchStream = client.watch(path: "/orgs/acme/posts", kind: .directCollection)
        let watchTask = Task<ZdbChangeEvent?, Error> {
            for try await ev in watchStream {
                return ev
            }
            return nil
        }

        try await Task.sleep(nanoseconds: 40_000_000)

        // Fail 1 reconnect dial attempt to verify backoff retry, then succeed on attempt 2
        server.setFailNextConnects(1)
        server.latestConnection()?.simulateDisconnect()

        let states = await statesTask.value
        #expect(states.contains(.connecting))
        #expect(states.contains(.reconnecting(attempt: 1)))
        #expect(states.contains(.reconnecting(attempt: 2)))
        #expect(states.last == .connected)
        #expect(server.authTokens.count == 2)

        // Reconnect resubscribes with previous cursor -> server emits resumed event
        let resumedEvent = try await watchTask.value
        #expect(resumedEvent?.mutationId == "resumed-1")
    }

    @Test("Remote client Codable get<T>/set<T>/collection<T> and server error propagation")
    func testRemoteClientCodableAndErrors() async throws {
        struct Note: Codable, Sendable, Equatable {
            let text: String
            let priority: Int64
            let createdAt: Date
        }

        let server = MockZdbServerTransport()
        let client = ZdbRemoteClient(
            transport: server,
            clientId: "swift-remote-codable",
            reconnectPolicy: ZdbReconnectPolicy(enabled: false)
        )
        defer { client.close() }

        // Auth failure propagates exact ZdbError(.permissionDenied)
        var authDenied = false
        do {
            try await client.connect(url: "ws://127.0.0.1:7654/v1/ws", token: "invalid")
        } catch let err as ZdbError {
            authDenied = (err.code == .permissionDenied)
        }
        #expect(authDenied)

        // Valid connect + typed collection
        try await client.connect(url: "ws://127.0.0.1:7654/v1/ws", token: "valid")
        let notes = client.collection(path: "/orgs/acme/notes", as: Note.self)
        let n1 = Note(text: "Ship v0.1", priority: 1, createdAt: Date(timeIntervalSince1970: 1_700_000_000))
        _ = try await notes.set(id: "n1", value: n1)
        #expect(try await notes.get(id: "n1") == n1)
        #expect(try await notes.list() == [n1])

        // Direct client.set<T> / client.get<T>
        let n2 = Note(text: "Direct", priority: 2, createdAt: Date(timeIntervalSince1970: 1_700_000_050))
        _ = try await client.set(path: "/orgs/acme/notes/n2", value: n2)
        let fetched: Note? = try await client.get(path: "/orgs/acme/notes/n2")
        #expect(fetched == n2)
    }

    @Test("Remote client nearVector sends vector wire extension and decodes distances")
    func testRemoteClientNearVector() async throws {
        let server = MockZdbServerTransport()
        let client = ZdbRemoteClient(
            transport: server,
            clientId: "swift-remote-vec",
            reconnectPolicy: ZdbReconnectPolicy(enabled: false)
        )
        defer { client.close() }

        try await client.connect(url: "ws://127.0.0.1:7654/v1/ws", token: "valid")
        _ = try await client.set(path: "/orgs/acme/docs/d1", value: .object(["title": .string("Doc 1")]))
        _ = try await client.set(path: "/orgs/acme/docs/d2", value: .object(["title": .string("Doc 2")]))

        let resp = try await client.nearVector(
            path: "/orgs/acme/docs",
            field: "embedding",
            values: [0.5, 0.25, -0.5],
            metric: .l2,
            efSearch: 64,
            maxDistance: 1.5,
            limit: 5
        )
        #expect(resp.items.count == 2)
        #expect(resp.distances == [0.0, 0.125])
        #expect(server.lastQueryReq?.vector == VectorQuery(
            field: "embedding",
            values: [0.5, 0.25, -0.5],
            metric: .l2,
            efSearch: 64,
            maxDistance: 1.5
        ))
    }
}
