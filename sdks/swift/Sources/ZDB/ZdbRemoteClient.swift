import Foundation

// MARK: - Connection State & Reconnect Policy

public enum ZdbConnectionState: Sendable, Equatable {
    case disconnected
    case connecting
    case connected
    case reconnecting(attempt: Int)
    case closed
}

public struct ZdbReconnectPolicy: Sendable, Equatable {
    public let enabled: Bool
    public let initialDelayMs: UInt64
    public let maxDelayMs: UInt64
    public let backoffMultiplier: Double
    public let maxAttempts: Int?

    public init(
        enabled: Bool = true,
        initialDelayMs: UInt64 = 100,
        maxDelayMs: UInt64 = 30_000,
        backoffMultiplier: Double = 2.0,
        maxAttempts: Int? = nil
    ) {
        self.enabled = enabled
        self.initialDelayMs = initialDelayMs
        self.maxDelayMs = maxDelayMs
        self.backoffMultiplier = backoffMultiplier
        self.maxAttempts = maxAttempts
    }

    public func delayNanoseconds(forAttempt attempt: Int) -> UInt64 {
        let exp = max(0, attempt - 1)
        let scaled = Double(initialDelayMs) * pow(backoffMultiplier, Double(exp))
        let clampedMs = min(Double(maxDelayMs), max(0.0, scaled))
        return UInt64(clampedMs) * 1_000_000
    }
}

// MARK: - Injectable WebSocket Transport Protocol

public protocol ZdbWebSocketConnection: AnyObject, Sendable {
    func send(_ data: Data) async throws
    func receive() async throws -> Data
    func close(code: URLSessionWebSocketTask.CloseCode, reason: Data?)
}

public protocol ZdbWebSocketTransport: AnyObject, Sendable {
    func connect(url: URL) async throws -> ZdbWebSocketConnection
}

public final class URLSessionWebSocketConnection: ZdbWebSocketConnection, @unchecked Sendable {
    private let task: URLSessionWebSocketTask

    public init(task: URLSessionWebSocketTask) {
        self.task = task
    }

    public func send(_ data: Data) async throws {
        try await task.send(.data(data))
    }

    public func receive() async throws -> Data {
        let message = try await task.receive()
        switch message {
        case .data(let data):
            return data
        case .string(let text):
            return Data(text.utf8)
        @unknown default:
            throw ZdbError(code: .invalidArgument, message: "Unsupported WebSocket message frame")
        }
    }

    public func close(code: URLSessionWebSocketTask.CloseCode = .normalClosure, reason: Data? = nil) {
        task.cancel(with: code, reason: reason)
    }
}

public final class URLSessionWebSocketTransport: ZdbWebSocketTransport, @unchecked Sendable {
    private let session: URLSession

    public init(session: URLSession = .shared) {
        self.session = session
    }

    public func connect(url: URL) async throws -> ZdbWebSocketConnection {
        let task = session.webSocketTask(with: url)
        task.resume()
        return URLSessionWebSocketConnection(task: task)
    }
}

// MARK: - Remote WebSocket Client

private struct PendingRemoteRequest {
    let continuation: CheckedContinuation<(MsgType, Data), Error>
    let timeoutTask: Task<Void, Never>?
}

private final class ActiveSubscription: @unchecked Sendable {
    let localId: UUID
    let path: String
    let kind: SubscriptionKind
    let filters: [QueryFilter]
    let querySpec: SubscribeQuerySpec?
    var serverSubscriptionId: UInt64?
    var cursor: Cursor?
    let continuation: AsyncThrowingStream<ZdbChangeEvent, Error>.Continuation

    init(
        localId: UUID,
        path: String,
        kind: SubscriptionKind,
        filters: [QueryFilter],
        querySpec: SubscribeQuerySpec? = nil,
        cursor: Cursor?,
        continuation: AsyncThrowingStream<ZdbChangeEvent, Error>.Continuation
    ) {
        self.localId = localId
        self.path = path
        self.kind = kind
        self.filters = filters
        self.querySpec = querySpec
        self.cursor = cursor
        self.continuation = continuation
    }
}

/// Binary WebSocket remote client implementing ZDB v1 wire framing, auto-reconnect with
/// exponential backoff, `AsyncSequence` real-time subscriptions, and `Codable` helpers.
public final class ZdbRemoteClient: ConcurrentQueryTransport, ZdbDocumentOperations, @unchecked Sendable {
    public let defaultClientId: String
    public let reconnectPolicy: ZdbReconnectPolicy
    public let requestTimeoutMs: UInt64

    private let wsTransport: ZdbWebSocketTransport
    private let lock = NSLock()

    private var currentURL: URL?
    private var currentToken: String?
    private var connection: ZdbWebSocketConnection?
    private var receiveTask: Task<Void, Never>?
    private var reconnectTask: Task<Void, Never>?
    private var isClosed: Bool = false

    private var _state: ZdbConnectionState = .disconnected
    private var stateContinuations: [UUID: AsyncStream<ZdbConnectionState>.Continuation] = [:]

    private var reqSeq: UInt32 = 1
    private var mutSeq: UInt64 = 1
    private var pending: [UInt32: PendingRemoteRequest] = [:]
    private var subscriptionsByLocalId: [UUID: ActiveSubscription] = [:]
    private var subscriptionsByServerId: [UInt64: ActiveSubscription] = [:]

    public init(
        transport: ZdbWebSocketTransport = URLSessionWebSocketTransport(),
        clientId: String = "swift-remote-\(UUID().uuidString.prefix(8))",
        reconnectPolicy: ZdbReconnectPolicy = ZdbReconnectPolicy(),
        requestTimeoutMs: UInt64 = 15_000
    ) {
        self.wsTransport = transport
        self.defaultClientId = clientId
        self.reconnectPolicy = reconnectPolicy
        self.requestTimeoutMs = requestTimeoutMs
    }

    deinit {
        close()
    }

    // MARK: - Connection State

    public var connectionState: ZdbConnectionState {
        lock.withLock { _state }
    }

    public func connectionStates() -> AsyncStream<ZdbConnectionState> {
        let id = UUID()
        return AsyncStream { continuation in
            let current: ZdbConnectionState = self.lock.withLock {
                self.stateContinuations[id] = continuation
                return self._state
            }
            continuation.yield(current)
            continuation.onTermination = { [weak self] _ in
                self?.lock.withLock {
                    _ = self?.stateContinuations.removeValue(forKey: id)
                }
            }
        }
    }

    private func updateState(_ next: ZdbConnectionState) {
        let listeners: [AsyncStream<ZdbConnectionState>.Continuation] = lock.withLock {
            if _state == next { return [] }
            _state = next
            return Array(stateContinuations.values)
        }
        for cont in listeners {
            cont.yield(next)
        }
    }

    // MARK: - Lifecycle: Connect / Close / Reconnect

    public func connect(url: String, token: String? = nil) async throws {
        guard let parsed = URL(string: url) else {
            throw ZdbError(code: .invalidArgument, message: "Invalid WebSocket URL: \(url)")
        }
        try await connect(url: parsed, token: token)
    }

    public func connect(url: URL, token: String? = nil) async throws {
        let existingTask: Task<Void, Never>? = lock.withLock {
            isClosed = false
            currentURL = url
            if let token = token {
                currentToken = token
            }
            let rt = reconnectTask
            reconnectTask = nil
            return rt
        }
        existingTask?.cancel()

        updateState(.connecting)
        do {
            try await openSocketAndStartLoop(url: url)
            if let tok = lock.withLock({ currentToken }) {
                _ = try await authenticate(tok)
            }
            updateState(.connected)
        } catch {
            tearDownCurrentConnection(error: error)
            if lock.withLock({ !isClosed }) {
                updateState(.disconnected)
            }
            throw error
        }
    }

    public func close() {
        let (conn, rTask, rcTask, pendingList, subs, stateListeners) = lock.withLock {
            () -> (
                ZdbWebSocketConnection?,
                Task<Void, Never>?,
                Task<Void, Never>?,
                [PendingRemoteRequest],
                [ActiveSubscription],
                [AsyncStream<ZdbConnectionState>.Continuation]
            ) in
            isClosed = true
            let c = connection
            connection = nil
            let rt = receiveTask
            receiveTask = nil
            let rct = reconnectTask
            reconnectTask = nil
            let p = Array(pending.values)
            pending.removeAll()
            let s = Array(subscriptionsByLocalId.values)
            subscriptionsByLocalId.removeAll()
            subscriptionsByServerId.removeAll()
            _state = .closed
            let sl = Array(stateContinuations.values)
            stateContinuations.removeAll()
            return (c, rt, rct, p, s, sl)
        }

        rcTask?.cancel()
        rTask?.cancel()
        conn?.close(code: .normalClosure, reason: nil)

        let err = ZdbError(code: .internalError, message: "ZdbRemoteClient closed")
        for req in pendingList {
            req.timeoutTask?.cancel()
            req.continuation.resume(throwing: err)
        }
        for sub in subs {
            sub.continuation.finish()
        }
        for cont in stateListeners {
            cont.yield(.closed)
            cont.finish()
        }
    }

    private func openSocketAndStartLoop(url: URL) async throws {
        let newConn = try await wsTransport.connect(url: url)
        let old: (ZdbWebSocketConnection?, Task<Void, Never>?) = lock.withLock {
            let prev = (connection, receiveTask)
            connection = newConn
            receiveTask = Task { [weak self] in
                await self?.runReceiveLoop(for: newConn)
            }
            return prev
        }
        old.1?.cancel()
        old.0?.close(code: .normalClosure, reason: nil)
    }

    private func tearDownCurrentConnection(error: Error) {
        let (conn, rTask, pendingList): (ZdbWebSocketConnection?, Task<Void, Never>?, [PendingRemoteRequest]) = lock.withLock {
            let c = connection
            connection = nil
            let rt = receiveTask
            receiveTask = nil
            let p = Array(pending.values)
            pending.removeAll()
            return (c, rt, p)
        }
        rTask?.cancel()
        conn?.close(code: .goingAway, reason: nil)
        for req in pendingList {
            req.timeoutTask?.cancel()
            req.continuation.resume(throwing: error)
        }
    }

    private func runReceiveLoop(for conn: ZdbWebSocketConnection) async {
        while !Task.isCancelled {
            do {
                let frameBytes = try await conn.receive()
                handleIncomingFrame(frameBytes)
            } catch {
                let shouldHandleDisconnect: Bool = lock.withLock {
                    guard !isClosed, connection === conn else { return false }
                    connection = nil
                    return true
                }
                if !shouldHandleDisconnect {
                    return
                }
                failAllPending(with: ZdbError(code: .internalError, message: "WebSocket disconnected: \(error.localizedDescription)"))
                scheduleReconnectIfEnabled()
                return
            }
        }
    }

    private func failAllPending(with error: Error) {
        let pendingList: [PendingRemoteRequest] = lock.withLock {
            let list = Array(pending.values)
            pending.removeAll()
            return list
        }
        for req in pendingList {
            req.timeoutTask?.cancel()
            req.continuation.resume(throwing: error)
        }
    }

    private func scheduleReconnectIfEnabled() {
        let shouldStart: (Bool, URL?) = lock.withLock {
            if isClosed || !reconnectPolicy.enabled || reconnectTask != nil {
                return (false, nil)
            }
            return (true, currentURL)
        }
        guard shouldStart.0, let url = shouldStart.1 else {
            if lock.withLock({ !isClosed }) {
                updateState(.disconnected)
            }
            return
        }

        let task = Task<Void, Never> { [weak self] in
            await self?.runReconnectLoop(url: url)
        }
        lock.withLock {
            if !isClosed {
                reconnectTask = task
            } else {
                task.cancel()
            }
        }
    }

    private func runReconnectLoop(url: URL) async {
        var attempt = 0
        while !Task.isCancelled {
            if lock.withLock({ isClosed }) { return }
            attempt += 1
            if let maxAttempts = reconnectPolicy.maxAttempts, attempt > maxAttempts {
                lock.withLock { reconnectTask = nil }
                updateState(.disconnected)
                return
            }

            updateState(.reconnecting(attempt: attempt))
            let delayNs = reconnectPolicy.delayNanoseconds(forAttempt: attempt)
            if delayNs > 0 {
                try? await Task.sleep(nanoseconds: delayNs)
            }
            if Task.isCancelled || lock.withLock({ isClosed }) { return }

            do {
                try await openSocketAndStartLoop(url: url)
                if let tok = lock.withLock({ currentToken }) {
                    _ = try await authenticate(tok)
                }
                lock.withLock { reconnectTask = nil }
                updateState(.connected)
                await resubscribeActiveWatchers()
                return
            } catch {
                tearDownCurrentConnection(error: error)
            }
        }
    }

    private func resubscribeActiveWatchers() async {
        let active: [ActiveSubscription] = lock.withLock {
            subscriptionsByServerId.removeAll()
            return Array(subscriptionsByLocalId.values)
        }
        for sub in active {
            do {
                let ack = try await subscribe(path: sub.path, kind: sub.kind, cursor: sub.cursor, querySpec: sub.querySpec)
                let stillActive: Bool = lock.withLock {
                    guard subscriptionsByLocalId[sub.localId] != nil else { return false }
                    sub.serverSubscriptionId = ack.subscriptionId
                    sub.cursor = ack.cursor
                    subscriptionsByServerId[ack.subscriptionId] = sub
                    return true
                }
                if stillActive {
                    emitEvents(ack.deltas, to: sub)
                }
            } catch {
                // Retry fresh without cursor if cursor expired
                if let zerr = error as? ZdbError, zerr.code == .cursorExpired || zerr.code == .forceResync {
                    if let ack = try? await subscribe(path: sub.path, kind: sub.kind, cursor: nil, querySpec: sub.querySpec) {
                        let stillActive: Bool = lock.withLock {
                            guard subscriptionsByLocalId[sub.localId] != nil else { return false }
                            sub.serverSubscriptionId = ack.subscriptionId
                            sub.cursor = ack.cursor
                            subscriptionsByServerId[ack.subscriptionId] = sub
                            return true
                        }
                        if stillActive {
                            emitEvents(ack.deltas, to: sub)
                        }
                    }
                }
            }
        }
    }

    // MARK: - Frame Dispatch & Request/Response Multiplexing

    private func nextRequestId() -> UInt32 {
        lock.withLock {
            let id = reqSeq
            reqSeq &+= 1
            if reqSeq == 0 { reqSeq = 1 }
            return id
        }
    }

    public func nextMutationId() -> String {
        lock.withLock {
            let seq = mutSeq
            mutSeq += 1
            return "\(defaultClientId)-\(seq)"
        }
    }

    private func sendRequest(
        requestId: UInt32,
        frame: Data,
        expectedType: MsgType
    ) async throws -> Data {
        guard let conn = lock.withLock({ connection }) else {
            throw ZdbError(code: .internalError, message: "ZdbRemoteClient is not connected")
        }

        let (msgType, payload): (MsgType, Data) = try await withCheckedThrowingContinuation { continuation in
            let timeoutTask: Task<Void, Never>?
            if requestTimeoutMs > 0 {
                let timeoutNs = requestTimeoutMs &* 1_000_000
                timeoutTask = Task { [weak self] in
                    try? await Task.sleep(nanoseconds: timeoutNs)
                    guard !Task.isCancelled, let self = self else { return }
                    let timedOut = self.lock.withLock { self.pending.removeValue(forKey: requestId) }
                    timedOut?.continuation.resume(throwing: ZdbError(
                        code: .internalError,
                        message: "Request \(requestId) timed out after \(self.requestTimeoutMs)ms"
                    ))
                }
            } else {
                timeoutTask = nil
            }

            lock.withLock {
                pending[requestId] = PendingRemoteRequest(continuation: continuation, timeoutTask: timeoutTask)
            }

            Task { [weak self] in
                do {
                    try await conn.send(frame)
                } catch {
                    let removed = self?.lock.withLock { self?.pending.removeValue(forKey: requestId) }
                    removed?.timeoutTask?.cancel()
                    removed?.continuation.resume(throwing: error)
                }
            }
        }

        if msgType == .errorResp {
            throw try WireCodec.decodeErrorResp(payload)
        }
        guard msgType == expectedType else {
            throw ZdbError(
                code: .internalError,
                message: "Unexpected response msgType \(msgType), expected \(expectedType)"
            )
        }
        return payload
    }

    private func handleIncomingFrame(_ frameBytes: Data) {
        let header: FrameHeader
        let payload: Data
        do {
            (header, payload) = try WireCodec.decodeFrame(frameBytes)
        } catch {
            failAllPending(with: error)
            return
        }

        if header.msgType == .subscribeDelta {
            if let delta = try? WireCodec.decodeSubscribeDelta(payload) {
                let sub = lock.withLock { subscriptionsByServerId[delta.subscriptionId] }
                if let sub = sub {
                    if let last = delta.deltas.last {
                        lock.withLock {
                            if let cur = sub.cursor {
                                sub.cursor = Cursor(
                                    databaseEpoch: delta.databaseEpoch,
                                    partitionId: cur.partitionId,
                                    revision: max(cur.revision, last.revision),
                                    queryHash: cur.queryHash,
                                    securityVersion: delta.securityVersion,
                                    partitionCursors: cur.partitionCursors
                                )
                            }
                        }
                    }
                    emitEvents(delta.deltas, to: sub)
                }
            }
            return
        }

        if header.msgType == .subscribeResync {
            let pendingEntry = lock.withLock { pending.removeValue(forKey: header.requestId) }
            if let pendingEntry = pendingEntry {
                pendingEntry.timeoutTask?.cancel()
                if let resync = try? WireCodec.decodeSubscribeResync(payload) {
                    pendingEntry.continuation.resume(throwing: ZdbError(code: resync.code, message: resync.message))
                } else {
                    pendingEntry.continuation.resume(throwing: ZdbError(code: .forceResync, message: "Subscription resync required"))
                }
                return
            }
            if let resync = try? WireCodec.decodeSubscribeResync(payload) {
                let sub = lock.withLock { subscriptionsByServerId.removeValue(forKey: resync.subscriptionId) }
                if let sub = sub {
                    lock.withLock {
                        sub.serverSubscriptionId = nil
                        sub.cursor = nil
                    }
                    Task { [weak self] in
                        await self?.resubscribeSingleAfterResync(sub: sub, resync: resync)
                    }
                }
            }
            return
        }

        let entry = lock.withLock { pending.removeValue(forKey: header.requestId) }
        guard let entry = entry else { return }
        entry.timeoutTask?.cancel()
        entry.continuation.resume(returning: (header.msgType, payload))
    }

    private func resubscribeSingleAfterResync(sub: ActiveSubscription, resync: SubscribeResync) async {
        do {
            let ack = try await subscribe(path: sub.path, kind: sub.kind, cursor: nil, querySpec: sub.querySpec)
            let active: Bool = lock.withLock {
                guard subscriptionsByLocalId[sub.localId] != nil else { return false }
                sub.serverSubscriptionId = ack.subscriptionId
                sub.cursor = ack.cursor
                subscriptionsByServerId[ack.subscriptionId] = sub
                return true
            }
            if active {
                emitEvents(ack.deltas, to: sub)
            }
        } catch {
            lock.withLock {
                _ = subscriptionsByLocalId.removeValue(forKey: sub.localId)
            }
            sub.continuation.finish(throwing: ZdbError(code: resync.code, message: resync.message))
        }
    }

    private func emitEvents(_ events: [ZdbChangeEvent], to sub: ActiveSubscription) {
        for ev in events {
            if sub.filters.isEmpty || Self.matchesFilters(event: ev, filters: sub.filters) {
                sub.continuation.yield(ev)
            }
        }
    }

    private static func extractField(from val: ZdbValue, fieldPath: String) -> ZdbValue {
        var cur = val
        for seg in fieldPath.split(separator: ".") {
            guard case .object(let map) = cur, let next = map[String(seg)] else {
                return .absent
            }
            cur = next
        }
        return cur
    }

    private static func matchesFilters(event: ZdbChangeEvent, filters: [QueryFilter]) -> Bool {
        if event.op == .delete || event.op == .viewExit || event.op == .viewInvalidate { return true }
        guard case .object = event.afterOrDelta else { return false }
        for f in filters {
            let fieldVal: ZdbValue = (f.field == "__path__")
                ? .string(event.recordPath)
                : extractField(from: event.afterOrDelta, fieldPath: f.field)
            if f.op == .exists {
                guard case .bool(let expected) = f.value else { return false }
                if (!fieldVal.isAbsent) != expected { return false }
                continue
            }
            if fieldVal.isAbsent { return false }
            switch f.op {
            case .eq:
                if ZdbValue.compare(fieldVal, f.value) != .orderedSame { return false }
            case .ne:
                if ZdbValue.compare(fieldVal, f.value) == .orderedSame { return false }
            case .lt:
                if ZdbValue.compare(fieldVal, f.value) != .orderedAscending { return false }
            case .le:
                let c = ZdbValue.compare(fieldVal, f.value)
                if c != .orderedAscending && c != .orderedSame { return false }
            case .gt:
                if ZdbValue.compare(fieldVal, f.value) != .orderedDescending { return false }
            case .ge:
                let c = ZdbValue.compare(fieldVal, f.value)
                if c != .orderedDescending && c != .orderedSame { return false }
            case .in:
                guard case .array(let candidates) = f.value else { return false }
                if !candidates.contains(where: { ZdbValue.compare(fieldVal, $0) == .orderedSame }) { return false }
            case .arrayContains:
                guard case .array(let items) = fieldVal else { return false }
                if !items.contains(where: { ZdbValue.compare($0, f.value) == .orderedSame }) { return false }
            case .startsWith:
                guard case .string(let s) = fieldVal, case .string(let prefix) = f.value else { return false }
                if !s.utf8.starts(with: prefix.utf8) { return false }
            case .arrayContainsAny:
                guard case .array(let items) = fieldVal,
                      case .array(let candidates) = f.value,
                      !candidates.isEmpty else { return false }
                let matched = items.contains { elem in
                    candidates.contains { ZdbValue.compare(elem, $0) == .orderedSame }
                }
                if !matched { return false }
            case .notIn:
                guard case .array(let candidates) = f.value else { return false }
                if candidates.contains(where: { ZdbValue.compare(fieldVal, $0) == .orderedSame }) { return false }
            case .exists:
                break
            }
        }
        return true
    }

    // MARK: - RPC Methods

    public func authenticate(_ token: String) async throws -> AuthResp {
        lock.withLock { currentToken = token }
        let reqId = nextRequestId()
        let frame = WireCodec.encodeAuthReq(requestId: reqId, token: token)
        let payload = try await sendRequest(requestId: reqId, frame: frame, expectedType: .authResp)
        return try WireCodec.decodeAuthResp(payload)
    }

    public func get(path: String, includeRefs: [String] = []) async throws -> ZdbValue {
        let resp = try await query(QueryRequest(path: path, includeRefs: includeRefs, exactGet: true))
        return resp.items.first?.payload ?? .absent
    }

    public func get<T: Decodable>(path: String, as type: T.Type = T.self) async throws -> T? {
        let val = try await get(path: path)
        if val.isAbsent || val.isNull { return nil }
        return try ZdbCodable.decode(type, from: val)
    }

    @discardableResult
    public func set(
        path: String,
        value: ZdbValue,
        options: MutationOptions = MutationOptions()
    ) async throws -> MutationReceipt {
        try await executeMutate(MutationEnvelope(
            clientId: options.clientId ?? defaultClientId,
            mutationId: options.mutationId ?? nextMutationId(),
            baseRevision: options.baseRevision ?? 0,
            recordGeneration: options.recordGeneration,
            op: .set,
            path: path,
            payload: value
        ))
    }

    @discardableResult
    public func set<T: Encodable>(
        path: String,
        value: T,
        options: MutationOptions = MutationOptions()
    ) async throws -> MutationReceipt {
        try await set(path: path, value: try ZdbCodable.encode(value), options: options)
    }

    @discardableResult
    public func update(
        path: String,
        patch: [String: ZdbValue],
        options: MutationOptions = MutationOptions()
    ) async throws -> MutationReceipt {
        try await executeMutate(MutationEnvelope(
            clientId: options.clientId ?? defaultClientId,
            mutationId: options.mutationId ?? nextMutationId(),
            baseRevision: options.baseRevision ?? 0,
            recordGeneration: options.recordGeneration,
            op: .patch,
            path: path,
            payload: .object(patch)
        ))
    }

    @discardableResult
    public func delete(
        path: String,
        options: MutationOptions = MutationOptions()
    ) async throws -> MutationReceipt {
        try await executeMutate(MutationEnvelope(
            clientId: options.clientId ?? defaultClientId,
            mutationId: options.mutationId ?? nextMutationId(),
            baseRevision: options.baseRevision ?? 0,
            recordGeneration: options.recordGeneration,
            op: .delete,
            path: path,
            payload: .absent
        ))
    }

    public func query(_ req: QueryRequest) async throws -> QueryResponse {
        try await executeQuery(req)
    }

    public func query(
        path: String,
        filters: [QueryFilter] = [],
        orGroups: [[QueryFilter]] = [],
        fulltext: FulltextQuery? = nil,
        vector: VectorQuery? = nil,
        hybrid: HybridRrfSpec? = nil,
        aggregate: AggregateSpec? = nil,
        geo: GeoQuery? = nil,
        collectionGroup: CollectionGroupSpec? = nil,
        orderBy: [QueryOrderBy] = [],
        limit: UInt32? = nil,
        pageCursor: PageCursor? = nil,
        projection: [String] = [],
        includeRefs: [String] = []
    ) async throws -> QueryResponse {
        try await executeQuery(QueryRequest(
            path: collectionGroup != nil ? (collectionGroup!.scopePrefix ?? "/") : path,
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
            includeRefs: includeRefs,
            exactGet: false
        ))
    }

    public func hybridSearch(
        path: String,
        fulltext: FulltextQuery,
        vector: VectorQuery? = nil,
        hybrid: HybridRrfSpec = HybridRrfSpec(),
        filters: [QueryFilter] = [],
        limit: UInt32? = nil,
        projection: [String] = [],
        includeRefs: [String] = []
    ) async throws -> QueryResponse {
        try hybrid.validate()
        if let vq = vector { try vq.validate() }
        return try await executeQuery(QueryRequest(
            path: path,
            filters: filters,
            fulltext: fulltext,
            vector: vector,
            hybrid: hybrid,
            limit: limit,
            projection: projection,
            includeRefs: includeRefs,
            exactGet: false
        ))
    }

    public func aggregate(
        path: String,
        spec: AggregateSpec,
        filters: [QueryFilter] = [],
        orGroups: [[QueryFilter]] = []
    ) async throws -> QueryResponse {
        try spec.validate()
        return try await executeQuery(QueryRequest(
            path: path,
            filters: filters,
            orGroups: orGroups,
            aggregate: spec,
            exactGet: false
        ))
    }

    public func nearGeo(
        path: String,
        field: String,
        lat: Double,
        lng: Double,
        radiusMeters: Double,
        filters: [QueryFilter] = [],
        orderBy: [QueryOrderBy] = [],
        limit: UInt32? = nil,
        projection: [String] = []
    ) async throws -> QueryResponse {
        let gq = GeoQuery.near(field: field, lat: lat, lng: lng, radiusMeters: radiusMeters)
        try gq.validate()
        return try await executeQuery(QueryRequest(
            path: path,
            filters: filters,
            geo: gq,
            orderBy: orderBy,
            limit: limit,
            projection: projection,
            exactGet: false
        ))
    }

    public func withinBox(
        path: String,
        field: String,
        minLat: Double,
        minLng: Double,
        maxLat: Double,
        maxLng: Double,
        filters: [QueryFilter] = [],
        orderBy: [QueryOrderBy] = [],
        limit: UInt32? = nil,
        projection: [String] = []
    ) async throws -> QueryResponse {
        let gq = GeoQuery.withinBox(field: field, minLat: minLat, minLng: minLng, maxLat: maxLat, maxLng: maxLng)
        try gq.validate()
        return try await executeQuery(QueryRequest(
            path: path,
            filters: filters,
            geo: gq,
            orderBy: orderBy,
            limit: limit,
            projection: projection,
            exactGet: false
        ))
    }

    public func collectionGroup(
        _ collectionId: String,
        scopePrefix: String? = nil,
        minDepth: UInt16? = nil,
        maxDepth: UInt16? = nil,
        filters: [QueryFilter] = [],
        orderBy: [QueryOrderBy] = [],
        limit: UInt32? = nil,
        geo: GeoQuery? = nil,
        aggregate: AggregateSpec? = nil
    ) async throws -> QueryResponse {
        let cg = CollectionGroupSpec(
            collectionId: collectionId,
            scopePrefix: scopePrefix,
            minDepth: minDepth,
            maxDepth: maxDepth
        )
        try cg.validate()
        return try await executeQuery(QueryRequest(
            path: scopePrefix ?? "/",
            filters: filters,
            aggregate: aggregate,
            geo: geo,
            collectionGroup: cg,
            orderBy: orderBy,
            limit: limit,
            exactGet: false
        ))
    }

    public func nearVector(
        path: String,
        field: String,
        values: [Float],
        metric: VectorMetric = .cosine,
        efSearch: UInt16 = 0,
        maxDistance: Float? = nil,
        filters: [QueryFilter] = [],
        limit: UInt32? = nil,
        projection: [String] = [],
        includeRefs: [String] = []
    ) async throws -> QueryResponse {
        let vq = VectorQuery(
            field: field,
            values: values,
            metric: metric,
            efSearch: efSearch,
            maxDistance: maxDistance
        )
        try vq.validate()
        return try await executeQuery(QueryRequest(
            path: path,
            filters: filters,
            vector: vq,
            limit: limit,
            projection: projection,
            includeRefs: includeRefs,
            exactGet: false
        ))
    }

    public func explain(_ req: QueryRequest) async throws -> ExplainReport {
        try await executeExplain(req)
    }

    public func transaction(_ tx: TxRequest) async throws -> MutationReceipt {
        try await executeTx(tx)
    }

    @discardableResult
    public func ensureIndex(_ def: IndexDef) async throws -> [IndexDef] {
        let reqId = nextRequestId()
        let frame = try WireCodec.encodeAdminIndexReq(requestId: reqId, action: .add, def: def)
        let payload = try await sendRequest(requestId: reqId, frame: frame, expectedType: .adminIndexResp)
        return try WireCodec.decodeAdminIndexResp(payload)
    }

    public func listIndexes() async throws -> [IndexDef] {
        let reqId = nextRequestId()
        let dummy = IndexDef(id: 0, name: "", collectionPattern: "", fields: [])
        let frame = try WireCodec.encodeAdminIndexReq(requestId: reqId, action: .list, def: dummy)
        let payload = try await sendRequest(requestId: reqId, frame: frame, expectedType: .adminIndexResp)
        return try WireCodec.decodeAdminIndexResp(payload)
    }

    @discardableResult
    public func dropIndex(id: UInt32) async throws -> [IndexDef] {
        let reqId = nextRequestId()
        let dummy = IndexDef(id: id, name: "", collectionPattern: "", fields: [])
        let frame = try WireCodec.encodeAdminIndexReq(requestId: reqId, action: .drop, def: dummy)
        let payload = try await sendRequest(requestId: reqId, frame: frame, expectedType: .adminIndexResp)
        return try WireCodec.decodeAdminIndexResp(payload)
    }

    public func syncPull(
        partitionId: String,
        afterRevision: UInt64,
        expectedEpoch: UInt64? = nil,
        afterOrdinal: UInt32? = nil
    ) async throws -> SyncPullResp {
        let reqId = nextRequestId()
        let frame = WireCodec.encodeSyncPullReq(
            requestId: reqId,
            partitionId: partitionId,
            afterRevision: afterRevision,
            expectedEpoch: expectedEpoch,
            afterOrdinal: afterOrdinal,
            generations: true
        )
        let payload = try await sendRequest(requestId: reqId, frame: frame, expectedType: .syncPullResp)
        return try WireCodec.decodeSyncPullResp(payload)
    }

    public func ping(payload: Data = Data()) async throws -> Data {
        let reqId = nextRequestId()
        let frame = WireCodec.encodePing(requestId: reqId, payload: payload)
        let resp = try await sendRequest(requestId: reqId, frame: frame, expectedType: .pong)
        return WireCodec.decodePong(resp)
    }

    public func subscribe(
        path: String,
        kind: SubscriptionKind = .directCollection,
        cursor: Cursor? = nil,
        querySpec: SubscribeQuerySpec? = nil
    ) async throws -> SubscribeAck {
        let reqId = nextRequestId()
        let frame = WireCodec.encodeSubscribeReq(
            requestId: reqId,
            path: path,
            kind: kind,
            cursor: cursor,
            querySpec: querySpec
        )
        let payload = try await sendRequest(requestId: reqId, frame: frame, expectedType: .subscribeAck)
        return try WireCodec.decodeSubscribeAck(payload)
    }

    public func unsubscribe(subscriptionId: UInt64) async throws {
        let reqId = nextRequestId()
        let frame = WireCodec.encodeUnsubscribeReq(requestId: reqId, subscriptionId: subscriptionId)
        _ = try await sendRequest(requestId: reqId, frame: frame, expectedType: .pong)
    }

    // MARK: - AsyncSequence Real-Time Subscriptions

    public func watch(
        path: String,
        kind: SubscriptionKind = .exactPath,
        cursor: Cursor? = nil
    ) -> AsyncThrowingStream<ZdbChangeEvent, Error> {
        makeWatchStream(path: path, kind: kind, filters: [], querySpec: nil, cursor: cursor)
    }

    public func watchQuery(
        path: String,
        filters: [QueryFilter] = [],
        orGroups: [[QueryFilter]] = [],
        fulltext: FulltextQuery? = nil,
        orderBy: [QueryOrderBy] = [],
        limit: UInt32? = nil,
        countOnly: Bool = false,
        cursor: Cursor? = nil
    ) -> AsyncThrowingStream<ZdbChangeEvent, Error> {
        let spec = SubscribeQuerySpec(
            filters: filters,
            orGroups: orGroups,
            orderBy: orderBy,
            limit: limit,
            fulltext: fulltext,
            countOnly: countOnly
        )
        return makeWatchStream(
            path: path,
            kind: .directCollection,
            filters: filters,
            querySpec: spec.isEmpty ? nil : spec,
            cursor: cursor
        )
    }

    private func makeWatchStream(
        path: String,
        kind: SubscriptionKind,
        filters: [QueryFilter],
        querySpec: SubscribeQuerySpec?,
        cursor: Cursor?
    ) -> AsyncThrowingStream<ZdbChangeEvent, Error> {
        let localId = UUID()
        return AsyncThrowingStream { continuation in
            let sub = ActiveSubscription(
                localId: localId,
                path: path,
                kind: kind,
                filters: filters,
                querySpec: querySpec,
                cursor: cursor,
                continuation: continuation
            )

            self.lock.withLock {
                self.subscriptionsByLocalId[localId] = sub
            }

            let subscribeTask = Task { [weak self] in
                guard let self = self else { return }
                do {
                    let ack = try await self.subscribe(path: path, kind: kind, cursor: cursor, querySpec: querySpec)
                    let stillRegistered: Bool = self.lock.withLock {
                        guard self.subscriptionsByLocalId[localId] != nil else { return false }
                        sub.serverSubscriptionId = ack.subscriptionId
                        sub.cursor = ack.cursor
                        self.subscriptionsByServerId[ack.subscriptionId] = sub
                        return true
                    }
                    if stillRegistered {
                        self.emitEvents(ack.deltas, to: sub)
                    } else {
                        try? await self.unsubscribe(subscriptionId: ack.subscriptionId)
                    }
                } catch {
                    self.lock.withLock {
                        _ = self.subscriptionsByLocalId.removeValue(forKey: localId)
                    }
                    continuation.finish(throwing: error)
                }
            }

            continuation.onTermination = { [weak self] _ in
                subscribeTask.cancel()
                guard let self = self else { return }
                let serverSubId: UInt64? = self.lock.withLock {
                    guard let removed = self.subscriptionsByLocalId.removeValue(forKey: localId) else { return nil }
                    if let sid = removed.serverSubscriptionId {
                        self.subscriptionsByServerId.removeValue(forKey: sid)
                        return sid
                    }
                    return nil
                }
                if let sid = serverSubId {
                    Task { [weak self] in
                        try? await self?.unsubscribe(subscriptionId: sid)
                    }
                }
            }
        }
    }

    // MARK: - Typed Collections

    public func collection<T: Codable & Sendable>(
        path: String,
        as type: T.Type = T.self
    ) -> ZdbTypedCollection<T> {
        ZdbTypedCollection<T>(path: path, operations: self)
    }

    // MARK: - ZdbTransport Conformance

    public func executeQuery(_ req: QueryRequest) async throws -> QueryResponse {
        let reqId = nextRequestId()
        let frame = try WireCodec.encodeQueryReq(requestId: reqId, req: req)
        let payload = try await sendRequest(requestId: reqId, frame: frame, expectedType: .queryResp)
        return try WireCodec.decodeQueryResp(payload)
    }

    public func executeExplain(_ req: QueryRequest) async throws -> ExplainReport {
        let reqId = nextRequestId()
        let frame = try WireCodec.encodeExplainReq(requestId: reqId, req: req)
        let payload = try await sendRequest(requestId: reqId, frame: frame, expectedType: .explainResp)
        return try WireCodec.decodeExplainResp(payload)
    }

    public func executeMutate(_ env: MutationEnvelope) async throws -> MutationReceipt {
        let reqId = nextRequestId()
        let frame = WireCodec.encodeMutateReq(requestId: reqId, env: env)
        let payload = try await sendRequest(requestId: reqId, frame: frame, expectedType: .mutateResp)
        return try WireCodec.decodeMutationReceipt(payload)
    }

    public func executeTx(_ tx: TxRequest) async throws -> MutationReceipt {
        let reqId = nextRequestId()
        let frame = WireCodec.encodeTxReq(requestId: reqId, tx: tx)
        let payload = try await sendRequest(requestId: reqId, frame: frame, expectedType: .txResp)
        return try WireCodec.decodeMutationReceipt(payload)
    }

    public func pullChanges(partitionId: String, afterRevision: UInt64) async throws -> SyncPullResp {
        try await syncPull(partitionId: partitionId, afterRevision: afterRevision)
    }

    public func pullChanges(
        partitionId: String,
        afterRevision: UInt64,
        afterOrdinal: UInt32?
    ) async throws -> SyncPullResp {
        try await syncPull(partitionId: partitionId, afterRevision: afterRevision, afterOrdinal: afterOrdinal)
    }

    // MARK: - ZdbDocumentOperations Conformance

    public func getRawValue(path: String) async throws -> ZdbValue {
        try await get(path: path)
    }

    public func setRawValue(path: String, value: ZdbValue, options: MutationOptions) async throws -> MutationReceipt {
        try await set(path: path, value: value, options: options)
    }

    public func updateRawFields(path: String, patch: [String: ZdbValue], options: MutationOptions) async throws -> MutationReceipt {
        try await update(path: path, patch: patch, options: options)
    }

    public func deleteRawValue(path: String, options: MutationOptions) async throws -> MutationReceipt {
        try await delete(path: path, options: options)
    }

    public func listRawRecords(request: QueryRequest) async throws -> [RecordEnvelope] {
        try await executeQuery(request).items
    }
}
