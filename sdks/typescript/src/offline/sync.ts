import {
  ABSENT,
  ErrorCode,
  MutationOp,
  SubscriptionKind,
  ZdbError,
  type AuthResp,
  type ChangeEvent,
  type Cursor,
  type ExplainReport,
  type FilterOpInput,
  type MutationEnvelope,
  type MutationReceipt,
  type PageCursor,
  type QueryFilter,
  type QueryOrderBy,
  type QueryRequest,
  type QueryResponse,
  type RecordEnvelope,
  type ResultEnvelope,
  type SortDirectionInput,
  type SubscribeAck,
  type SyncPullResp,
  type TxRequest,
  type ZdbValue,
} from "../types.ts";
import { normalizeFilterOp, normalizeSortDirection } from "../wire.ts";
import { ZdbClient } from "../client.ts";
import type { AuthChangeListener, AuthChangePhase, MutationOptions, WatchCallback, WatchEvent, ZdbTransport } from "../builder.ts";
import {
  BoundaryRegistryTs,
  NormalizedRecordCache,
  type BoundaryRuleDef,
} from "./cache.ts";
import {
  MemoryPersistenceAdapter,
  type IntegrityReport,
  type StorageBackend,
} from "./idb_opfs_adapter.ts";
import {
  deriveIdentityFromAuth,
  identitiesConflict,
  identitiesEqual,
  isIdentityBound,
  normalizeIdentity,
  type IdentityMismatchEvent,
  type OfflineIdentityBinding,
  type PartialOfflineIdentity,
} from "./identity.ts";
import {
  PersistentOutbox,
  isPermanentRejectionCode,
  type OutboxDrainReport,
  type OutboxEntry,
} from "./outbox.ts";
import { ReactiveMirror, applyMutationToRecordMap } from "./overlay.ts";
import { WasmWorkerClient } from "./wasm_bridge.ts";

export interface OfflineTransport extends ZdbTransport {
  readonly url?: string;
  connect?(): Promise<void>;
  close?(): Promise<void>;
  authenticate?(token: string): Promise<AuthResp>;
  getLastAuthResp?(): AuthResp | null;
  pullChanges?(
    partitionId: string,
    afterRevision: bigint | number,
    expectedEpoch?: bigint | number,
  ): Promise<SyncPullResp> | SyncPullResp;
}

export interface OfflineRejectionEvent {
  entry: OutboxEntry;
  code: ErrorCode;
  message: string;
}

export interface OfflineSyncReport {
  refreshedJwt: boolean;
  drain: OutboxDrainReport;
  pulledPartitions: string[];
  pulledEventsCount: number;
  epochReset: boolean;
  newDatabaseEpoch: bigint;
  identityReset?: boolean;
}

export type OfflineWatchCallback<T = ZdbValue | RecordEnvelope[]> = (env: ResultEnvelope<T>) => void;

export interface OfflineWatchOptions {
  kind?: SubscriptionKind;
  emitInitialCache?: boolean;
}

export interface OfflineZdbClientOptions {
  url?: string;
  database?: string;
  identity?: PartialOfflineIdentity;
  clientId?: string;
  token?: string;
  refreshToken?: () => Promise<string> | string;
  transport?: OfflineTransport;
  storage?: StorageBackend;
  wasmBridge?: WasmWorkerClient;
  boundaryRules?: BoundaryRuleDef[];
  messageBuckets?: number;
  online?: boolean;
  requestTimeoutMs?: number;
  onOutboxReject?: (event: OfflineRejectionEvent) => void;
  onEpochReset?: (newEpoch: bigint) => void;
  onStorageEviction?: (report: IntegrityReport) => void;
  onIdentityMismatch?: (event: IdentityMismatchEvent) => void;
}

interface ActiveWatchHandle {
  id: number;
  request: QueryRequest;
  exactGet: boolean;
  kind: SubscriptionKind;
  callback: OfflineWatchCallback<ZdbValue | RecordEnvelope[]>;
  unsubscribeLocal: () => void;
  unsubscribeRemote?: () => Promise<void>;
  cursor?: Cursor;
}

interface CapturedOfflineSession {
  authGeneration: number;
  outboxGeneration: number;
  identity: OfflineIdentityBinding | null;
}

export class OfflineZdbClient implements ZdbTransport {
  readonly defaultClientId: string;
  private readonly storage: StorageBackend;
  private readonly boundaries: BoundaryRegistryTs;
  private readonly cache: NormalizedRecordCache;
  private readonly outbox: PersistentOutbox;
  private readonly mirror: ReactiveMirror;
  private readonly wasmBridge?: WasmWorkerClient;
  private readonly ownsTransport: boolean;
  private transport: OfflineTransport | null;
  private refreshTokenFn?: () => Promise<string> | string;
  private currentToken?: string;
  private online: boolean;
  private initialized = false;
  private nextMutSeq = 1;
  private nextWatchId = 1;

  private readonly activeWatches = new Map<number, ActiveWatchHandle>();
  private readonly onOutboxReject?: (event: OfflineRejectionEvent) => void;
  private readonly onEpochReset?: (newEpoch: bigint) => void;
  private readonly onStorageEviction?: (report: IntegrityReport) => void;
  private readonly onIdentityMismatch?: (event: IdentityMismatchEvent) => void;
  private readonly baseIdentity: PartialOfflineIdentity;
  private identityLocked = false;
  private hadPersistedDataOnInit = false;
  private lastAuthenticatedIdentity: OfflineIdentityBinding | null = null;

  constructor(opts: OfflineZdbClientOptions = {}) {
    this.defaultClientId = opts.clientId ?? `ts-off-${Math.random().toString(36).slice(2, 10)}`;
    this.storage = opts.storage ?? new MemoryPersistenceAdapter();
    this.boundaries = BoundaryRegistryTs.createDefault(opts.messageBuckets ?? 8);
    if (opts.boundaryRules) {
      for (const r of opts.boundaryRules) {
        this.boundaries.addRule(r);
      }
    }
    this.cache = new NormalizedRecordCache(this.storage, this.boundaries);
    this.outbox = new PersistentOutbox(this.storage);
    this.mirror = new ReactiveMirror(this.cache, this.boundaries);
    this.wasmBridge = opts.wasmBridge;
    this.refreshTokenFn = opts.refreshToken;
    this.currentToken = opts.token;
    this.onOutboxReject = opts.onOutboxReject;
    this.onEpochReset = opts.onEpochReset;
    this.onStorageEviction = opts.onStorageEviction;
    this.onIdentityMismatch = opts.onIdentityMismatch;
    this.baseIdentity = {
      endpoint: opts.identity?.endpoint ?? opts.url ?? opts.transport?.url ?? "",
      database: opts.identity?.database ?? opts.database ?? "",
      issuer: opts.identity?.issuer ?? "",
      audience: opts.identity?.audience ?? "",
      tenantId: opts.identity?.tenantId ?? "",
      subject: opts.identity?.subject ?? "",
    };

    if (opts.transport) {
      this.transport = opts.transport;
      this.ownsTransport = false;
      this.online = opts.online ?? true;
    } else if (opts.url) {
      this.transport = new ZdbClient({
        url: opts.url,
        clientId: this.defaultClientId,
        token: opts.token,
        requestTimeoutMs: opts.requestTimeoutMs,
      });
      this.ownsTransport = true;
      this.online = opts.online ?? true;
    } else {
      this.transport = null;
      this.ownsTransport = false;
      this.online = false;
    }
  }

  isIdentityLocked(): boolean {
    return this.identityLocked;
  }

  getBoundIdentity(): OfflineIdentityBinding | null {
    return this.cache.getIdentityBinding();
  }

  private readonly authListeners = new Set<AuthChangeListener>();

  getAuthGeneration(): number {
    return this.cache.getAuthGeneration();
  }

  onAuthChange(listener: AuthChangeListener): () => void {
    this.authListeners.add(listener);
    return () => {
      this.authListeners.delete(listener);
    };
  }

  private emitAuthChange(gen: number, phase: AuthChangePhase): void {
    for (const listener of [...this.authListeners]) {
      try {
        listener(gen, phase);
      } catch {
        // Ignore listener errors during auth transitions
      }
    }
  }

  private getEffectiveIdentity(): OfflineIdentityBinding | null {
    const bound = this.cache.getIdentityBinding();
    if (isIdentityBound(bound)) return bound;
    return isIdentityBound(this.lastAuthenticatedIdentity) ? this.lastAuthenticatedIdentity : null;
  }

  private advanceAuthGeneration(): number {
    this.outbox.advanceGeneration();
    const nextGen = this.cache.advanceAuthGeneration();
    this.emitAuthChange(nextGen, "pending");
    return nextGen;
  }

  private captureSession(): CapturedOfflineSession {
    return {
      authGeneration: this.cache.getAuthGeneration(),
      outboxGeneration: this.outbox.getGeneration(),
      identity: this.getEffectiveIdentity(),
    };
  }

  private isSessionCurrent(session: CapturedOfflineSession): boolean {
    if (this.identityLocked) return false;
    if (this.cache.getAuthGeneration() !== session.authGeneration) return false;
    if (this.outbox.getGeneration() !== session.outboxGeneration) return false;
    return identitiesEqual(this.getEffectiveIdentity(), session.identity);
  }

  private assertSessionCurrent(session: CapturedOfflineSession, operation: string): void {
    if (!this.isSessionCurrent(session)) {
      throw new ZdbError(
        ErrorCode.PERMISSION_DENIED,
        `Offline session identity changed during ${operation}; discarding stale completion`,
      );
    }
  }

  private detachRemoteWatches(): void {
    for (const handle of this.activeWatches.values()) {
      handle.cursor = undefined;
      if (handle.unsubscribeRemote) {
        const unsub = handle.unsubscribeRemote;
        handle.unsubscribeRemote = undefined;
        void unsub().catch(() => {});
      }
    }
  }

  private assertIdentityUnlocked(operation: string): void {
    if (this.identityLocked) {
      throw new ZdbError(
        ErrorCode.PERMISSION_DENIED,
        `Offline store identity is locked (persisted identity does not match or has not been authenticated); refusing ${operation}`,
      );
    }
  }

  private async isolateForIdentityMismatch(
    previousIdentity: OfflineIdentityBinding | null,
    newIdentity: OfflineIdentityBinding | null,
    expectedTransitionGen?: number,
  ): Promise<void> {
    if (expectedTransitionGen !== undefined && this.cache.getAuthGeneration() !== expectedTransitionGen) {
      throw new ZdbError(
        ErrorCode.PERMISSION_DENIED,
        "Concurrent identity transition superseded isolateForIdentityMismatch",
      );
    }
    const commitGen = expectedTransitionGen ?? this.advanceAuthGeneration();
    // Lock, clear in-memory mirror, and detach prior remote subscriptions synchronously BEFORE awaiting storage
    this.identityLocked = true;
    this.mirror.clear();
    this.detachRemoteWatches();

    const quarantined = await this.outbox.quarantineAll(previousIdentity, newIdentity);
    if (this.cache.getAuthGeneration() !== commitGen) {
      throw new ZdbError(
        ErrorCode.PERMISSION_DENIED,
        "Concurrent identity transition superseded isolateForIdentityMismatch",
      );
    }
    await this.cache.resetForIdentityChange(newIdentity, commitGen);
    if (this.cache.getAuthGeneration() !== commitGen) {
      throw new ZdbError(
        ErrorCode.PERMISSION_DENIED,
        "Concurrent identity transition superseded isolateForIdentityMismatch",
      );
    }
    this.mirror.clear();
    this.identityLocked = false;
    this.hadPersistedDataOnInit = false;
    this.onIdentityMismatch?.({
      previousIdentity,
      newIdentity,
      quarantinedEntriesCount: quarantined.length,
    });
  }

  async reconcileAuthenticatedIdentity(
    authResp: AuthResp,
    tokenUsed?: string,
    expectedTransitionGen?: number,
  ): Promise<{ identityReset: boolean; identity: OfflineIdentityBinding }> {
    await this.ensureInit();
    if (expectedTransitionGen !== undefined && this.cache.getAuthGeneration() !== expectedTransitionGen) {
      throw new ZdbError(
        ErrorCode.PERMISSION_DENIED,
        "Concurrent identity transition superseded reconcileAuthenticatedIdentity",
      );
    }
    const commitGen = this.advanceAuthGeneration();
    const persisted = this.cache.getIdentityBinding();
    if (!authResp.authenticated) {
      if (isIdentityBound(persisted)) {
        this.identityLocked = true;
        this.mirror.clear();
        this.detachRemoteWatches();
      }
      throw new ZdbError(ErrorCode.PERMISSION_DENIED, "Authentication failed; refusing access to offline store");
    }

    const derived = deriveIdentityFromAuth(this.baseIdentity, tokenUsed ?? this.currentToken, authResp);
    this.lastAuthenticatedIdentity = derived;

    if (!isIdentityBound(persisted)) {
      if (this.hadPersistedDataOnInit) {
        // Prior persisted data/outbox came from an unauthenticated session -> isolate before binding!
        await this.isolateForIdentityMismatch(null, isIdentityBound(derived) ? derived : null, commitGen);
        return { identityReset: true, identity: derived };
      }
      if (isIdentityBound(derived)) {
        await this.cache.setIdentityBinding(derived, commitGen);
      }
      if (this.cache.getAuthGeneration() !== commitGen) {
        throw new ZdbError(
          ErrorCode.PERMISSION_DENIED,
          "Concurrent identity transition superseded reconcileAuthenticatedIdentity",
        );
      }
      this.identityLocked = false;
      this.mirror.reconcile(this.outbox.getPending());
      return { identityReset: false, identity: derived };
    }

    if (identitiesEqual(persisted, derived)) {
      this.identityLocked = false;
      this.mirror.reconcile(this.outbox.getPending());
      return { identityReset: false, identity: derived };
    }

    if (!this.hadPersistedDataOnInit && !identitiesConflict(persisted!, derived)) {
      // Fresh session initialized with endpoint/database only before first AuthResp -> bind full identity
      await this.cache.setIdentityBinding(derived, commitGen);
      if (this.cache.getAuthGeneration() !== commitGen) {
        throw new ZdbError(
          ErrorCode.PERMISSION_DENIED,
          "Concurrent identity transition superseded reconcileAuthenticatedIdentity",
        );
      }
      this.identityLocked = false;
      this.mirror.reconcile(this.outbox.getPending());
      return { identityReset: false, identity: derived };
    }

    await this.isolateForIdentityMismatch(persisted, isIdentityBound(derived) ? derived : null, commitGen);
    return { identityReset: true, identity: derived };
  }

  async authenticate(token: string): Promise<AuthResp> {
    await this.ensureInit();
    // Advance authGeneration BEFORE awaiting transport.authenticate() so any in-flight
    // previous-account queries, watch callbacks, or outbox drains are invalidated immediately.
    const startGen = this.advanceAuthGeneration();
    this.currentToken = token;
    if (!this.transport?.authenticate) {
      throw new ZdbError(ErrorCode.INTERNAL_ERROR, "Transport does not support authenticate()");
    }
    const resp = await this.transport.authenticate(token);
    if (this.cache.getAuthGeneration() !== startGen) {
      throw new ZdbError(
        ErrorCode.PERMISSION_DENIED,
        "Concurrent identity transition superseded authenticate()",
      );
    }
    await this.reconcileAuthenticatedIdentity(resp, token, startGen);
    this.emitAuthChange(this.cache.getAuthGeneration(), "ready");
    return resp;
  }

  async init(): Promise<IntegrityReport> {
    if (this.initialized) {
      return { intact: true, resetPerformed: false };
    }
    const { evicted, report } = await this.cache.load();
    await this.outbox.load();
    this.hadPersistedDataOnInit =
      this.cache.getAllRecords().length > 0 ||
      this.cache.listCoveredQueries().length > 0 ||
      this.outbox.hasPending();

    const persisted = this.cache.getIdentityBinding();
    const configured = deriveIdentityFromAuth(this.baseIdentity, this.currentToken, null);
    const hasConfigured = isIdentityBound(configured);
    const hasPersisted = isIdentityBound(persisted);

    if (!hasPersisted) {
      if (hasConfigured) {
        await this.cache.setIdentityBinding(configured);
      }
      this.identityLocked = false;
      this.mirror.reconcile(this.outbox.getPending());
    } else if (hasConfigured && identitiesEqual(persisted, configured)) {
      this.identityLocked = false;
      this.mirror.reconcile(this.outbox.getPending());
    } else if (hasConfigured && identitiesConflict(persisted!, configured)) {
      await this.isolateForIdentityMismatch(persisted, configured);
    } else {
      // Persisted store is identity-bound, but caller is unauthenticated or has not yet
      // verified matching claims/AuthResp. Refuse cached reads, watch initial emissions,
      // and outbox replay until authenticated identity matches (or mismatches & isolates).
      this.identityLocked = true;
      this.mirror.clear();
    }

    this.initialized = true;
    if (evicted) {
      this.onStorageEviction?.(report);
    }
    return report;
  }

  private async ensureInit(): Promise<void> {
    if (!this.initialized) {
      await this.init();
    }
  }

  async connect(): Promise<void> {
    await this.ensureInit();
    this.online = true;
    if (this.transport?.connect) {
      await this.transport.connect();
    }
    const lastAuth = this.transport?.getLastAuthResp?.();
    if (lastAuth) {
      await this.reconcileAuthenticatedIdentity(lastAuth, this.currentToken);
    } else if (this.currentToken && this.transport?.authenticate) {
      const startGen = this.advanceAuthGeneration();
      const resp = await this.transport.authenticate(this.currentToken);
      if (this.cache.getAuthGeneration() !== startGen) {
        throw new ZdbError(
          ErrorCode.PERMISSION_DENIED,
          "Concurrent identity transition superseded connect()",
        );
      }
      await this.reconcileAuthenticatedIdentity(resp, this.currentToken, startGen);
    }
  }

  async close(): Promise<void> {
    this.advanceAuthGeneration();
    for (const handle of this.activeWatches.values()) {
      handle.unsubscribeLocal();
      if (handle.unsubscribeRemote) {
        try {
          await handle.unsubscribeRemote();
        } catch {
          // ignore close errors
        }
      }
    }
    this.activeWatches.clear();
    if (this.ownsTransport && this.transport?.close) {
      await this.transport.close();
    }
    await this.storage.close();
  }

  isOnline(): boolean {
    return this.online && this.transport !== null;
  }

  async simulateOffline(): Promise<void> {
    await this.ensureInit();
    this.online = false;
    for (const handle of this.activeWatches.values()) {
      if (handle.unsubscribeRemote) {
        const unsub = handle.unsubscribeRemote;
        handle.unsubscribeRemote = undefined;
        try {
          await unsub();
        } catch {
          // ignore disconnect errors during simulated offline
        }
      }
    }
    if (this.ownsTransport && this.transport?.close) {
      await this.transport.close();
    }
  }

  nextMutationId(): string {
    const uid =
      typeof globalThis.crypto?.randomUUID === "function"
        ? globalThis.crypto.randomUUID()
        : `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}-${Math.random().toString(36).slice(2, 10)}`;
    return `${this.defaultClientId}-m${this.nextMutSeq++}-${uid}`;
  }

  getCache(): NormalizedRecordCache {
    return this.cache;
  }

  getOutbox(): PersistentOutbox {
    return this.outbox;
  }

  getMirror(): ReactiveMirror {
    return this.mirror;
  }

  at(path: string): OfflineZdbBuilder {
    return new OfflineZdbBuilder(this, path);
  }

  /**
   * 0ms synchronous RAM read from reactive mirror (0 FFI/WASM calls).
   */
  readSync(req: QueryRequest): ResultEnvelope<ZdbValue | RecordEnvelope[]> {
    this.assertIdentityUnlocked("cached read");
    if (req.exactGet) {
      return this.mirror.getSync(req);
    }
    return this.mirror.listSync(req);
  }

  async executeQuery(req: QueryRequest): Promise<QueryResponse> {
    await this.ensureInit();
    this.assertIdentityUnlocked("query");
    const session = this.captureSession();
    if (this.isOnline() && this.transport) {
      const resp = await this.transport.executeQuery(req);
      this.assertSessionCurrent(session, "query");
      const epochReset = await this.cache.applyQueryResponse(req, resp, session.authGeneration);
      this.assertSessionCurrent(session, "query");
      this.mirror.reconcile(this.outbox.getPending());
      if (epochReset) {
        this.onEpochReset?.(resp.databaseEpoch);
      }
      return resp;
    }

    // Offline cache/overlay fallback
    if (req.exactGet) {
      const env = this.mirror.getSync(req);
      const resolved = this.boundaries.resolve(req.path);
      const rec = resolved ? this.mirror.getRecordSync(resolved.boundaryPath) : undefined;
      const items: RecordEnvelope[] =
        env.data !== ABSENT && rec && !rec.deleted
          ? [
              {
                ...rec,
                payload: env.data,
              },
            ]
          : [];
      return {
        snapshotRevision: env.revision,
        databaseEpoch: env.databaseEpoch ?? 0n,
        count: BigInt(items.length),
        items,
        nextPageCursor: null,
        includedRefs: env.includedRefs ?? [],
      };
    }

    const listEnv = this.mirror.listSync(req);
    return {
      snapshotRevision: listEnv.revision,
      databaseEpoch: listEnv.databaseEpoch ?? 0n,
      count: BigInt(listEnv.data.length),
      items: listEnv.data,
      nextPageCursor: null,
      includedRefs: listEnv.includedRefs ?? [],
    };
  }

  async executeQueryEnvelope(req: QueryRequest): Promise<ResultEnvelope<ZdbValue | RecordEnvelope[]>> {
    await this.ensureInit();
    this.assertIdentityUnlocked("query");
    const session = this.captureSession();
    if (this.isOnline() && this.transport) {
      try {
        const resp = await this.transport.executeQuery(req);
        this.assertSessionCurrent(session, "query");
        const epochReset = await this.cache.applyQueryResponse(req, resp, session.authGeneration);
        this.assertSessionCurrent(session, "query");
        this.mirror.reconcile(this.outbox.getPending());
        if (epochReset) {
          this.onEpochReset?.(resp.databaseEpoch);
        }
        const pending = this.mirror.hasPendingWriteAt(req.path, Boolean(req.exactGet));
        if (!pending) {
          if (req.exactGet) {
            const val: ZdbValue = resp.items.length > 0 ? resp.items[0].payload : ABSENT;
            return {
              data: val,
              source: "server",
              complete: true,
              pendingWrites: false,
              revision: resp.snapshotRevision,
              databaseEpoch: resp.databaseEpoch,
              includedRefs: resp.includedRefs,
            };
          }
          return {
            data: resp.items,
            source: "server",
            complete: resp.nextPageCursor === null,
            pendingWrites: false,
            revision: resp.snapshotRevision,
            databaseEpoch: resp.databaseEpoch,
            nextPageCursor: resp.nextPageCursor ?? undefined,
            includedRefs: resp.includedRefs,
          };
        }
        // Pending local outbox writes affect this path -> return overlay merged with server state
        return this.mirror.evaluateSubscription(req, Boolean(req.exactGet));
      } catch (err) {
        this.assertSessionCurrent(session, "query");
        if (err instanceof ZdbError && isPermanentRejectionCode(err.code)) {
          throw err;
        }
        // Transient/disconnect fallback to local mirror
        return this.mirror.evaluateSubscription(req, Boolean(req.exactGet));
      }
    }

    return this.mirror.evaluateSubscription(req, Boolean(req.exactGet));
  }

  async executeCountEnvelope(req: QueryRequest): Promise<ResultEnvelope<bigint>> {
    await this.ensureInit();
    this.assertIdentityUnlocked("count");
    const session = this.captureSession();
    if (this.isOnline() && this.transport) {
      const resp = await this.transport.executeQuery({ ...req, countOnly: true });
      this.assertSessionCurrent(session, "count");
      await this.cache.applyQueryResponse({ ...req, countOnly: true }, resp, session.authGeneration);
      this.assertSessionCurrent(session, "count");
      this.mirror.reconcile(this.outbox.getPending());
      if (!this.mirror.hasPendingWriteAt(req.path)) {
        return {
          data: resp.count,
          source: "server",
          complete: true,
          pendingWrites: false,
          revision: resp.snapshotRevision,
          databaseEpoch: resp.databaseEpoch,
        };
      }
    }
    return this.mirror.countSync(req);
  }

  async executeExplain(req: QueryRequest): Promise<ExplainReport> {
    if (!this.transport) {
      throw new ZdbError(ErrorCode.INTERNAL_ERROR, "explain() requires an online transport");
    }
    return this.transport.executeExplain(req);
  }

  async executeMutate(env: MutationEnvelope): Promise<MutationReceipt> {
    await this.ensureInit();
    this.assertIdentityUnlocked("mutation");
    const session = this.captureSession();
    const resolved = this.boundaries.resolve(env.path);
    const baseRev =
      env.baseRevision ?? (resolved ? this.cache.getPartitionRevision(resolved.partitionId) : 0n);

    if (this.isOnline() && this.transport && !this.outbox.hasPending()) {
      try {
        const receipt = await this.transport.executeMutate({
          ...env,
          baseRevision: baseRev,
        });
        this.assertSessionCurrent(session, "mutation");
        // Apply confirmed mutation into normalized cache only if newer than cached revision
        const existing = resolved ? this.cache.getRecord(resolved.boundaryPath) : undefined;
        if (!existing || receipt.revision > existing.revision) {
          const tmpMap = this.cache.getRecordsMap();
          const applyCode = applyMutationToRecordMap(tmpMap, this.boundaries, {
            op: env.op,
            path: env.path,
            recordGeneration: env.recordGeneration ?? null,
            payload: env.payload ?? ABSENT,
            casExpectedRevision: env.casExpectedRevision,
            casExpectedGeneration: env.casExpectedGeneration,
          });
          if (applyCode === ErrorCode.OK && resolved) {
            const updated = tmpMap.get(resolved.boundaryPath);
            if (updated) {
              updated.revision = receipt.revision;
              updated.generation = receipt.generation;
              await this.cache.putRecord(updated, session.authGeneration);
            }
          }
        }
        this.assertSessionCurrent(session, "mutation");
        this.mirror.reconcile(this.outbox.getPending());
        this.mirror.notifyAll({
          source: "server",
          revision: receipt.revision,
          paths: [resolved?.boundaryPath ?? env.path],
        });
        return receipt;
      } catch (err) {
        this.assertSessionCurrent(session, "mutation");
        if (err instanceof ZdbError && isPermanentRejectionCode(err.code)) {
          throw err;
        }
        // Network disconnect -> fall through to offline outbox queue
      }
    }

    this.assertSessionCurrent(session, "mutation");
    // Offline or queued behind existing pending outbox -> enqueue + 0ms RAM optimistic overlay
    const entry = await this.outbox.enqueue(
      {
        clientId: env.clientId,
        mutationId: env.mutationId,
        baseRevision: baseRev,
        recordGeneration: env.recordGeneration ?? null,
        op: env.op,
        path: env.path,
        payload: env.payload ?? ABSENT,
        casExpectedRevision: env.casExpectedRevision,
        casExpectedGeneration: env.casExpectedGeneration,
      },
      session.outboxGeneration,
    );
    this.assertSessionCurrent(session, "mutation");

    const overlayResult = this.mirror.reconcile(this.outbox.getPending());
    const lastStatus = overlayResult.statuses[overlayResult.statuses.length - 1] ?? ErrorCode.OK;
    if (lastStatus !== ErrorCode.OK) {
      // Remove invalid local mutation from outbox and re-reconcile
      await this.outbox.reject(
        entry.mutationId,
        lastStatus,
        `Local optimistic constraint failed: ${lastStatus}`,
        session.outboxGeneration,
      );
      this.assertSessionCurrent(session, "mutation");
      this.mirror.reconcile(this.outbox.getPending());
      throw new ZdbError(lastStatus, `Optimistic mutation rejected locally (${lastStatus})`);
    }

    const optRec = resolved ? this.mirror.getRecordSync(resolved.boundaryPath) : undefined;
    this.mirror.notifyAll({
      source: "cache",
      paths: [resolved?.boundaryPath ?? env.path],
    });

    return {
      revision: optRec?.revision ?? 0n,
      generation: optRec?.generation ?? 1n,
      status: ErrorCode.OK,
      result: ABSENT,
    };
  }

  async executeTx(tx: TxRequest): Promise<MutationReceipt> {
    await this.ensureInit();
    this.assertIdentityUnlocked("transaction");
    if (!this.isOnline() || !this.transport) {
      throw new ZdbError(
        ErrorCode.INTERNAL_ERROR,
        "Transactions require an online connection (single-partition OCC)",
      );
    }
    const session = this.captureSession();
    const receipt = await this.transport.executeTx(tx);
    this.assertSessionCurrent(session, "transaction");
    await this.reconnect();
    return receipt;
  }

  /**
   * Resumable reconnection sequence (SPEC §4.1):
   * 1. Refresh JWT
   * 2. Flush pending outbox mutations idempotently
   * 3. Reconcile ACKs and permanent rejections
   * 4. Pull deltas via SyncPullReq from Cursor (epoch change / CURSOR_EXPIRED -> clean snapshot reset)
   * 5. Re-apply remaining pending outbox mutations via ReactiveMirror / WASM bridge
   * 6. Notify all reactive .watch() subscribers with honest ResultEnvelopes
   */
  async reconnect(): Promise<OfflineSyncReport> {
    await this.ensureInit();
    if (!this.transport) {
      throw new ZdbError(ErrorCode.INTERNAL_ERROR, "No transport configured for reconnect()");
    }

    this.online = true;
    if (this.transport.connect) {
      await this.transport.connect();
    }

    // Step 1: Refresh JWT & verify / reconcile store identity BEFORE any outbox replay!
    let refreshedJwt = false;
    let identityReset = false;
    if (this.refreshTokenFn) {
      const nextToken = await this.refreshTokenFn();
      this.currentToken = nextToken;
      if (this.transport.authenticate) {
        const startGen = this.advanceAuthGeneration();
        const authResp = await this.transport.authenticate(nextToken);
        if (this.cache.getAuthGeneration() !== startGen) {
          throw new ZdbError(
            ErrorCode.PERMISSION_DENIED,
            "Concurrent identity transition superseded reconnect()",
          );
        }
        refreshedJwt = true;
        const rec = await this.reconcileAuthenticatedIdentity(authResp, nextToken, startGen);
        identityReset = rec.identityReset;
      }
    } else if (this.currentToken && this.transport.authenticate) {
      const startGen = this.advanceAuthGeneration();
      const authResp = await this.transport.authenticate(this.currentToken);
      if (this.cache.getAuthGeneration() !== startGen) {
        throw new ZdbError(
          ErrorCode.PERMISSION_DENIED,
          "Concurrent identity transition superseded reconnect()",
        );
      }
      const rec = await this.reconcileAuthenticatedIdentity(authResp, this.currentToken, startGen);
      identityReset = rec.identityReset;
    } else if (this.transport.getLastAuthResp?.()) {
      const rec = await this.reconcileAuthenticatedIdentity(
        this.transport.getLastAuthResp()!,
        this.currentToken,
      );
      identityReset = rec.identityReset;
    }

    // Refuse outbox replay / sync if persisted store is still identity-locked!
    this.assertIdentityUnlocked("reconnect/outbox replay");
    const session = this.captureSession();

    // Capture pre-flush partition cursors and covered queries before Step 2/4
    const previouslyCoveredQueries = this.cache.listCoveredQueries();
    const partitionsToSync = new Set<string>();
    for (const [pid] of this.cache.listPartitionRevisions()) {
      partitionsToSync.add(pid);
    }
    for (const entry of this.outbox.getPending()) {
      const res = this.boundaries.resolve(entry.path);
      if (res) partitionsToSync.add(res.partitionId);
    }
    for (const handle of this.activeWatches.values()) {
      const res = this.boundaries.resolve(handle.request.path);
      if (res) partitionsToSync.add(res.partitionId);
    }

    const preFlushRevs = new Map<string, bigint>();
    for (const pid of partitionsToSync) {
      preFlushRevs.set(pid, this.cache.getPartitionRevision(pid));
    }

    // Step 2 & 3: Flush pending outbox idempotently & reconcile ACKs / permanent rejections
    const ackedGenerations = new Map<string, bigint>();
    const ackedPaths = new Set<string>();
    const transport = this.transport;
    const hasPullChanges = typeof transport.pullChanges === "function";
    const drain = await this.outbox.drain({
      expectedGeneration: session.outboxGeneration,
      isStale: () => !this.isSessionCurrent(session),
      sendMutation: async (env) => {
        this.assertSessionCurrent(session, "outbox drain");
        return transport.executeMutate(env);
      },
      onAck: async (entry, receipt) => {
        this.assertSessionCurrent(session, "outbox ack");
        const res = this.boundaries.resolve(entry.path);
        if (!res) return;
        partitionsToSync.add(res.partitionId);
        ackedGenerations.set(res.boundaryPath, receipt.generation);
        ackedPaths.add(res.boundaryPath);

        // If transport supports pullChanges, Step 4 will fetch canonical server state from
        // preFlushRevs (preventing lost-ACK INCREMENT double-application!).
        // Only mutate confirmedCache here when transport has no pullChanges AND revision is newer.
        if (!hasPullChanges) {
          const existing = this.cache.getRecord(res.boundaryPath);
          if (!existing || receipt.revision > existing.revision) {
            const tmpMap = this.cache.getRecordsMap();
            const code = applyMutationToRecordMap(tmpMap, this.boundaries, entry);
            if (code === ErrorCode.OK) {
              const rec = tmpMap.get(res.boundaryPath);
              if (rec) {
                rec.revision = receipt.revision;
                rec.generation = receipt.generation;
                await this.cache.putRecord(rec, session.authGeneration);
              }
            }
          }
        }
      },
      onReject: async (entry, code, message) => {
        if (!this.isSessionCurrent(session)) return;
        this.onOutboxReject?.({ entry, code, message });
      },
    });
    this.assertSessionCurrent(session, "reconnect");

    // Step 4: Pull deltas via SyncPullReq from Cursor
    let epochReset = false;
    let detectedNewEpoch = this.cache.getDatabaseEpoch();
    let pulledEventsCount = 0;
    const pulledPartitions = new Set<string>();

    if (transport.pullChanges) {
      const pullFn = transport.pullChanges.bind(transport);
      for (const pid of partitionsToSync) {
        this.assertSessionCurrent(session, "reconnect pull");
        const afterRev = preFlushRevs.get(pid) ?? 0n;
        const expectedEpoch =
          this.cache.getDatabaseEpoch() > 0n ? this.cache.getDatabaseEpoch() : undefined;

        try {
          const pullResp = await pullFn(pid, afterRev, expectedEpoch);
          this.assertSessionCurrent(session, "reconnect pull");
          pulledPartitions.add(pid);

          const prevEpoch = this.cache.getDatabaseEpoch();
          if (prevEpoch !== 0n && pullResp.databaseEpoch !== prevEpoch) {
            epochReset = true;
            detectedNewEpoch = pullResp.databaseEpoch;
            await this.cache.resetForEpochChange(detectedNewEpoch, session.authGeneration);
            this.assertSessionCurrent(session, "reconnect pull");
            this.onEpochReset?.(detectedNewEpoch);
            break;
          }

          for (const ev of pullResp.events) {
            this.assertSessionCurrent(session, "reconnect pull");
            await this.acknowledgeCommittedMutationEvent(ev, session);
            await this.cache.applyChangeEvent(ev, pullResp.securityVersion, session.authGeneration);
            pulledEventsCount += 1;
          }
          const didReset = await this.cache.updatePartitionCursor(
            pid,
            pullResp.currentRevision,
            pullResp.databaseEpoch,
            pullResp.securityVersion,
            session.authGeneration,
          );
          this.assertSessionCurrent(session, "reconnect pull");
          if (didReset) {
            epochReset = true;
            detectedNewEpoch = pullResp.databaseEpoch;
            this.onEpochReset?.(detectedNewEpoch);
            break;
          }
        } catch (err) {
          this.assertSessionCurrent(session, "reconnect pull");
          if (
            err instanceof ZdbError &&
            (err.code === ErrorCode.FORCE_RESYNC || err.code === ErrorCode.CURSOR_EXPIRED)
          ) {
            epochReset = true;
            detectedNewEpoch = 0n;
            await this.cache.resetForEpochChange(0n, session.authGeneration);
            this.assertSessionCurrent(session, "reconnect pull");
            this.onEpochReset?.(0n);
            break;
          }
          throw err;
        }
      }

      // On epoch reset / cursor expiry, pull ALL partitions from afterRevision = 0n
      if (epochReset) {
        pulledPartitions.clear();
        pulledEventsCount = 0;
        for (const pid of partitionsToSync) {
          this.assertSessionCurrent(session, "reconnect epoch resync");
          const expectedEpoch = detectedNewEpoch > 0n ? detectedNewEpoch : undefined;
          const pullResp = await pullFn(pid, 0n, expectedEpoch);
          this.assertSessionCurrent(session, "reconnect epoch resync");
          pulledPartitions.add(pid);
          if (detectedNewEpoch === 0n && pullResp.databaseEpoch !== 0n) {
            detectedNewEpoch = pullResp.databaseEpoch;
          }
          for (const ev of pullResp.events) {
            this.assertSessionCurrent(session, "reconnect epoch resync");
            await this.acknowledgeCommittedMutationEvent(ev, session);
            await this.cache.applyChangeEvent(ev, pullResp.securityVersion, session.authGeneration);
            pulledEventsCount += 1;
          }
          await this.cache.updatePartitionCursor(
            pid,
            pullResp.currentRevision,
            pullResp.databaseEpoch,
            pullResp.securityVersion,
            session.authGeneration,
          );
          this.assertSessionCurrent(session, "reconnect epoch resync");
        }
      }
    }

    // If database_epoch changed or cursor expired, refresh covered queries, watched queries,
    // and any Step 2 flushed records not already recovered via ChangeEvents
    if (epochReset) {
      await this.resyncAfterEpochReset(previouslyCoveredQueries, ackedPaths, session);
    } else {
      // Re-attach any WebSocket subscriptions that were paused while offline
      await this.reattachRemoteSubscriptions(session);
    }
    this.assertSessionCurrent(session, "reconnect");

    // Restore exact generation from any ACKed mutation on the same path
    for (const [bpath, gen] of ackedGenerations.entries()) {
      this.assertSessionCurrent(session, "reconnect");
      const rec = this.cache.getRecord(bpath);
      if (rec && rec.generation !== gen) {
        rec.generation = gen;
        await this.cache.putRecord(rec, session.authGeneration);
      }
    }
    this.assertSessionCurrent(session, "reconnect");

    // Step 5: Re-apply remaining pending outbox mutations
    const remainingPending = this.outbox.getPending();
    if (this.wasmBridge && remainingPending.length > 0) {
      const wasmReconciled = await this.wasmBridge.reconcileOverlay(
        this.cache.getAllRecords(),
        remainingPending.map((e) => ({
          clientId: e.clientId,
          mutationId: e.mutationId,
          baseRevision: e.baseRevision,
          recordGeneration: e.recordGeneration,
          op: e.op,
          path: e.path,
          payload: e.payload,
          casExpectedRevision: e.casExpectedRevision,
          casExpectedGeneration: e.casExpectedGeneration,
        })),
        this.boundaries.listDefs(),
      );
      this.assertSessionCurrent(session, "reconnect");
      this.mirror.applyReconciledState(
        wasmReconciled.records,
        remainingPending,
        wasmReconciled.opStatuses,
      );
    } else {
      this.mirror.reconcile(remainingPending);
    }

    this.assertSessionCurrent(session, "reconnect");
    // Step 6: Notify all reactive .watch() subscribers
    this.mirror.notifyAll({ source: "server" });

    return {
      refreshedJwt,
      drain,
      pulledPartitions: Array.from(pulledPartitions),
      pulledEventsCount,
      epochReset,
      newDatabaseEpoch: this.cache.getDatabaseEpoch(),
      identityReset,
    };
  }

  private async acknowledgeCommittedMutationEvent(
    ev: ChangeEvent,
    session?: CapturedOfflineSession,
  ): Promise<void> {
    if (!ev.mutationId) return;
    if (session && !this.isSessionCurrent(session)) return;
    const entry = this.outbox.getEntry(ev.mutationId);
    if (!entry) return;
    const res = this.boundaries.resolve(entry.path);
    if (res && res.boundaryPath === ev.recordPath) {
      await this.outbox.acknowledge(ev.mutationId, session?.outboxGeneration);
    }
  }

  private async resyncAfterEpochReset(
    previouslyCoveredQueries: ReturnType<NormalizedRecordCache["listCoveredQueries"]>,
    ackedPaths: Set<string>,
    session: CapturedOfflineSession,
  ): Promise<void> {
    if (!this.isOnline() || !this.transport || !this.isSessionCurrent(session)) return;
    const fetchedQueries = new Set<string>();

    for (const handle of this.activeWatches.values()) {
      if (!this.isSessionCurrent(session)) return;
      const key = `${handle.exactGet ? "get" : "list"}:${handle.request.path}`;
      if (fetchedQueries.has(key)) continue;
      fetchedQueries.add(key);
      try {
        const resp = await this.transport.executeQuery(handle.request);
        if (!this.isSessionCurrent(session)) return;
        await this.cache.applyQueryResponse(handle.request, resp, session.authGeneration);
      } catch {
        // best effort per watched query
      }
    }

    for (const cov of previouslyCoveredQueries) {
      if (!this.isSessionCurrent(session)) return;
      const key = `${cov.exactGet ? "get" : "list"}:${cov.path}`;
      if (fetchedQueries.has(key)) continue;
      fetchedQueries.add(key);
      try {
        const req: QueryRequest = {
          path: cov.path,
          exactGet: cov.exactGet,
          shallow: !cov.exactGet,
        };
        const resp = await this.transport.executeQuery(req);
        if (!this.isSessionCurrent(session)) return;
        await this.cache.applyQueryResponse(req, resp, session.authGeneration);
      } catch {
        // best effort per previously covered query
      }
    }

    for (const bpath of ackedPaths) {
      if (!this.isSessionCurrent(session)) return;
      const existing = this.cache.getRecord(bpath);
      if (!existing) {
        try {
          const req: QueryRequest = { path: bpath, exactGet: true };
          const resp = await this.transport.executeQuery(req);
          if (!this.isSessionCurrent(session)) return;
          await this.cache.applyQueryResponse(req, resp, session.authGeneration);
        } catch {
          // best effort
        }
      }
    }

    if (!this.isSessionCurrent(session)) return;
    await this.reattachRemoteSubscriptions(session);
  }

  private async resyncWatchedQueries(session: CapturedOfflineSession): Promise<void> {
    await this.resyncAfterEpochReset([], new Set(), session);
  }

  private async reattachRemoteSubscriptions(session: CapturedOfflineSession): Promise<void> {
    if (!this.isOnline() || !this.transport?.subscribe || !this.isSessionCurrent(session)) return;
    for (const handle of this.activeWatches.values()) {
      if (!this.isSessionCurrent(session)) return;
      if (handle.unsubscribeRemote) continue;
      try {
        const { ack, unsubscribe } = await this.transport.subscribe(
          handle.request.path,
          handle.kind,
          (ev) => this.handleRemoteWatchEvent(handle, ev, session),
          handle.cursor,
        );
        if (!this.isSessionCurrent(session) || !this.activeWatches.has(handle.id)) {
          void unsubscribe().catch(() => {});
          return;
        }
        handle.cursor = ack.cursor;
        handle.unsubscribeRemote = unsubscribe;
        if (ack.snapshot.length > 0) {
          await this.cache.putRecords(ack.snapshot, session.authGeneration);
        }
        for (const d of ack.deltas) {
          if (!this.isSessionCurrent(session)) return;
          await this.acknowledgeCommittedMutationEvent(d, session);
          await this.cache.applyChangeEvent(d, undefined, session.authGeneration);
        }
      } catch {
        // Keep local watch alive even if remote subscribe fails
      }
    }
  }

  private handleRemoteWatchEvent(
    handle: ActiveWatchHandle,
    ev: WatchEvent,
    session: CapturedOfflineSession,
  ): void {
    void (async () => {
      try {
        if (!this.isSessionCurrent(session) || !this.activeWatches.has(handle.id)) {
          return;
        }
        if (ev.type === "snapshot") {
          if (ev.cursor) handle.cursor = ev.cursor;
          if (ev.snapshot && ev.snapshot.length > 0) {
            await this.cache.putRecords(ev.snapshot, session.authGeneration);
          }
          if (ev.deltas) {
            for (const d of ev.deltas) {
              if (!this.isSessionCurrent(session)) return;
              await this.acknowledgeCommittedMutationEvent(d, session);
              await this.cache.applyChangeEvent(d, undefined, session.authGeneration);
            }
          }
        } else if (ev.type === "delta" && ev.deltas) {
          for (const d of ev.deltas) {
            if (!this.isSessionCurrent(session)) return;
            await this.acknowledgeCommittedMutationEvent(d, session);
            await this.cache.applyChangeEvent(d, undefined, session.authGeneration);
          }
        } else if (ev.type === "resync") {
          await this.cache.resetForEpochChange(0n, session.authGeneration);
          if (!this.isSessionCurrent(session)) return;
          this.onEpochReset?.(0n);
          await this.resyncWatchedQueries(session);
        }
        if (!this.isSessionCurrent(session)) return;
        this.mirror.reconcile(this.outbox.getPending());
        this.mirror.notifyAll({
          source: "server",
          paths: [handle.request.path],
        });
      } catch {
        // Discard stale-generation or transient watch callback errors without polluting active session
      }
    })();
  }

  async watchRequest(
    request: QueryRequest,
    exactGet: boolean,
    callback: OfflineWatchCallback<ZdbValue | RecordEnvelope[]>,
    opts: OfflineWatchOptions = {},
  ): Promise<() => Promise<void>> {
    await this.ensureInit();
    const watchId = this.nextWatchId++;
    const kind =
      opts.kind ?? (exactGet ? SubscriptionKind.EXACT_PATH : SubscriptionKind.DIRECT_COLLECTION);

    const emitInitial = !this.identityLocked && (opts.emitInitialCache ?? true);
    const unsubscribeLocal = this.mirror.subscribe(
      request,
      exactGet,
      callback,
      emitInitial,
    );

    const handle: ActiveWatchHandle = {
      id: watchId,
      request,
      exactGet,
      kind,
      callback,
      unsubscribeLocal,
    };
    this.activeWatches.set(watchId, handle);

    if (!this.identityLocked && this.isOnline() && this.transport) {
      const session = this.captureSession();
      // Fetch initial server snapshot so cache and subscriber converge immediately
      try {
        const resp = await this.transport.executeQuery(request);
        if (this.isSessionCurrent(session) && this.activeWatches.has(watchId)) {
          await this.cache.applyQueryResponse(request, resp, session.authGeneration);
          if (this.isSessionCurrent(session) && this.activeWatches.has(watchId)) {
            this.mirror.reconcile(this.outbox.getPending());
            callback(
              this.mirror.evaluateSubscription(
                request,
                exactGet,
                "server",
                resp.snapshotRevision,
              ),
            );
          }
        }
      } catch {
        // Offline or transient/stale error: do not pollute cache or invoke callback with stale data
      }

      if (this.isSessionCurrent(session) && this.activeWatches.has(watchId) && this.transport.subscribe) {
        try {
          const { ack, unsubscribe } = await this.transport.subscribe(
            request.path,
            kind,
            (ev) => this.handleRemoteWatchEvent(handle, ev, session),
          );
          if (!this.isSessionCurrent(session) || !this.activeWatches.has(watchId)) {
            void unsubscribe().catch(() => {});
          } else {
            handle.cursor = ack.cursor;
            handle.unsubscribeRemote = unsubscribe;
          }
        } catch {
          // Ignore subscribe failure; polling/reconnect still works
        }
      }
    }

    return async () => {
      this.activeWatches.delete(watchId);
      handle.unsubscribeLocal();
      if (handle.unsubscribeRemote) {
        const unsub = handle.unsubscribeRemote;
        handle.unsubscribeRemote = undefined;
        await unsub();
      }
    };
  }
}

export class OfflineZdbBuilder {
  private readonly client: OfflineZdbClient;
  private readonly path: string;
  private readonly filters: QueryFilter[] = [];
  private readonly orderByList: QueryOrderBy[] = [];
  private limitVal: number | undefined;
  private shallowVal = false;
  private depthVal: number | undefined;
  private projectionList: string[] = [];
  private countOnlyVal = false;
  private includeRefsList: string[] = [];
  private pageCursorVal: PageCursor | undefined;
  private hasQueryModifiers = false;

  constructor(client: OfflineZdbClient, path: string) {
    this.client = client;
    this.path = path;
  }

  where(field: string, op: FilterOpInput, value: ZdbValue): this {
    this.hasQueryModifiers = true;
    this.filters.push({
      field,
      op: normalizeFilterOp(op),
      value,
    });
    return this;
  }

  orderBy(field: string, direction: SortDirectionInput = "asc"): this {
    this.hasQueryModifiers = true;
    this.orderByList.push({
      field,
      direction: normalizeSortDirection(direction),
    });
    return this;
  }

  limit(n: number): this {
    this.hasQueryModifiers = true;
    this.limitVal = n;
    return this;
  }

  shallow(enabled = true): this {
    this.hasQueryModifiers = true;
    this.shallowVal = enabled;
    return this;
  }

  depth(n: number): this {
    this.hasQueryModifiers = true;
    this.depthVal = n;
    return this;
  }

  select(...fields: string[]): this {
    this.hasQueryModifiers = true;
    this.projectionList.push(...fields);
    return this;
  }

  countOnly(enabled = true): this {
    this.hasQueryModifiers = true;
    this.countOnlyVal = enabled;
    return this;
  }

  include(...refFields: string[]): this {
    this.includeRefsList.push(...refFields);
    return this;
  }

  cursor(pc: PageCursor): this {
    this.hasQueryModifiers = true;
    this.pageCursorVal = pc;
    return this;
  }

  private buildRequest(exactGet: boolean): QueryRequest {
    return {
      path: this.path,
      shallow: this.shallowVal,
      depth: this.depthVal,
      filters: this.filters,
      orderBy: this.orderByList,
      limit: this.limitVal,
      pageCursor: this.pageCursorVal,
      projection: this.projectionList,
      countOnly: this.countOnlyVal,
      includeRefs: this.includeRefsList,
      exactGet,
    };
  }

  /**
   * 0ms synchronous RAM read from reactive mirror (0 FFI/WASM calls).
   */
  getSync(reqPathOverride?: never): ResultEnvelope<ZdbValue | RecordEnvelope[]> {
    void reqPathOverride;
    return this.client.readSync(this.buildRequest(!this.hasQueryModifiers));
  }

  listSync(): ResultEnvelope<RecordEnvelope[]> {
    return this.client.readSync(this.buildRequest(false)) as ResultEnvelope<RecordEnvelope[]>;
  }

  async get(): Promise<ResultEnvelope<ZdbValue | RecordEnvelope[]>> {
    return this.client.executeQueryEnvelope(this.buildRequest(!this.hasQueryModifiers));
  }

  async list(): Promise<ResultEnvelope<RecordEnvelope[]>> {
    return this.client.executeQueryEnvelope(this.buildRequest(false)) as Promise<
      ResultEnvelope<RecordEnvelope[]>
    >;
  }

  async count(): Promise<ResultEnvelope<bigint>> {
    this.countOnlyVal = true;
    this.hasQueryModifiers = true;
    return this.client.executeCountEnvelope(this.buildRequest(false));
  }

  async explain(): Promise<ExplainReport> {
    return this.client.executeExplain(this.buildRequest(false));
  }

  async watch(
    cb: OfflineWatchCallback<ZdbValue | RecordEnvelope[]>,
    opts: OfflineWatchOptions = {},
  ): Promise<() => Promise<void>> {
    const exactGet = opts.kind === SubscriptionKind.DIRECT_COLLECTION ? false : !this.hasQueryModifiers;
    return this.client.watchRequest(this.buildRequest(exactGet), exactGet, cb, opts);
  }

  async watchCollection(
    cb: OfflineWatchCallback<ZdbValue | RecordEnvelope[]>,
    opts: Omit<OfflineWatchOptions, "kind"> = {},
  ): Promise<() => Promise<void>> {
    return this.watch(cb, { ...opts, kind: SubscriptionKind.DIRECT_COLLECTION });
  }

  async set(value: ZdbValue, opts: MutationOptions = {}): Promise<MutationReceipt> {
    return this.client.executeMutate({
      clientId: opts.clientId ?? this.client.defaultClientId,
      mutationId: opts.mutationId ?? this.client.nextMutationId(),
      baseRevision: toBigIntOpt(opts.baseRevision),
      recordGeneration: toNullableBigInt(opts.recordGeneration),
      op: MutationOp.SET,
      path: this.path,
      payload: value,
    });
  }

  async patch(fields: Record<string, ZdbValue>, opts: MutationOptions = {}): Promise<MutationReceipt> {
    return this.client.executeMutate({
      clientId: opts.clientId ?? this.client.defaultClientId,
      mutationId: opts.mutationId ?? this.client.nextMutationId(),
      baseRevision: toBigIntOpt(opts.baseRevision),
      recordGeneration: toNullableBigInt(opts.recordGeneration),
      op: MutationOp.PATCH,
      path: this.path,
      payload: fields,
    });
  }

  async increment(delta: bigint | number, opts: MutationOptions = {}): Promise<MutationReceipt> {
    return this.client.executeMutate({
      clientId: opts.clientId ?? this.client.defaultClientId,
      mutationId: opts.mutationId ?? this.client.nextMutationId(),
      baseRevision: toBigIntOpt(opts.baseRevision),
      recordGeneration: toNullableBigInt(opts.recordGeneration),
      op: MutationOp.INCREMENT,
      path: this.path,
      payload: delta,
    });
  }

  async compareAndSet(
    expectedRevision: bigint | number,
    expectedGeneration: bigint | number,
    value: ZdbValue,
    opts: MutationOptions = {},
  ): Promise<MutationReceipt> {
    return this.client.executeMutate({
      clientId: opts.clientId ?? this.client.defaultClientId,
      mutationId: opts.mutationId ?? this.client.nextMutationId(),
      baseRevision: toBigIntOpt(opts.baseRevision),
      op: MutationOp.COMPARE_AND_SET,
      path: this.path,
      payload: value,
      casExpectedRevision: BigInt(expectedRevision),
      casExpectedGeneration: BigInt(expectedGeneration),
    });
  }

  async delete(opts: MutationOptions = {}): Promise<MutationReceipt> {
    return this.client.executeMutate({
      clientId: opts.clientId ?? this.client.defaultClientId,
      mutationId: opts.mutationId ?? this.client.nextMutationId(),
      baseRevision: toBigIntOpt(opts.baseRevision),
      recordGeneration: toNullableBigInt(opts.recordGeneration),
      op: MutationOp.DELETE,
      path: this.path,
      payload: ABSENT,
    });
  }

  async transaction(
    partitionId: string,
    txDef: Omit<TxRequest, "clientId" | "mutationId" | "partitionId"> & {
      clientId?: string;
      mutationId?: string;
    },
  ): Promise<MutationReceipt> {
    return this.client.executeTx({
      clientId: txDef.clientId ?? this.client.defaultClientId,
      mutationId: txDef.mutationId ?? this.client.nextMutationId(),
      baseRevision: txDef.baseRevision,
      partitionId,
      readSet: txDef.readSet,
      rangeReads: txDef.rangeReads,
      ops: txDef.ops,
    });
  }
}

function toBigIntOpt(v: bigint | number | undefined): bigint | undefined {
  if (v === undefined) return undefined;
  return typeof v === "bigint" ? v : BigInt(v);
}

function toNullableBigInt(v: bigint | number | null | undefined): bigint | null | undefined {
  if (v === undefined || v === null) return v;
  return typeof v === "bigint" ? v : BigInt(v);
}
