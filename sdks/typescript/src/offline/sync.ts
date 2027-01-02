import {
  ABSENT,
  ChangeOp,
  ErrorCode,
  MutationOp,
  SubscriptionKind,
  ZdbError,
  type AuthResp,
  type ChangeEvent,
  type ConnectionState,
  type ConnectionStateListener,
  type Cursor,
  type ExplainReport,
  type FilterOpInput,
  type FulltextQuery,
  type MutationEnvelope,
  type MutationReceipt,
  type PageCursor,
  type QueryFilter,
  type QueryOrderBy,
  type QueryRequest,
  type QueryResponse,
  type ReconnectOptions,
  type RecordEnvelope,
  type ResultEnvelope,
  type SortDirectionInput,
  type SubscribeAck,
  type SubscribeQuerySpec,
  type SyncPullResp,
  type TxRequest,
  type ZdbValue,
} from "../types.ts";
import { hasSubscribeQuerySpec, normalizeFilterOp, normalizeSortDirection } from "../wire.ts";
import { ZdbClient, computeReconnectDelayMs } from "../client.ts";
import {
  normalizeOrBranches,
  type AuthChangeListener,
  type AuthChangePhase,
  type MutationOptions,
  type OrBranchInput,
  type WatchCallback,
  type WatchEvent,
  type ZdbTransport,
} from "../builder.ts";
import {
  BoundaryRegistryTs,
  NormalizedRecordCache,
  canonicalQueryKey,
  readPersistedIdentity,
  type BoundaryRuleDef,
  type PartitionJournalCheckpoint,
  type QueryCoverageEntry,
  type RefreshedScope,
} from "./cache.ts";
import {
  MemoryPersistenceAdapter,
  createDefaultWebStorageAdapter,
  decodeJsonBytes,
  encodeJsonBytes,
  type IntegrityReport,
  type StorageBackend,
} from "./idb_opfs_adapter.ts";
import {
  canonicalIdentityKey,
  deriveIdentityFromAuth,
  identitiesConflict,
  identitiesEqual,
  identityNamespaceSuffix,
  isIdentityBound,
  normalizeIdentity,
  type IdentityMismatchEvent,
  type OfflineIdentityBinding,
  type PartialOfflineIdentity,
} from "./identity.ts";
import {
  PersistentOutbox,
  isConflictErrorCode,
  isPermanentRejectionCode,
  type OutboxConflictOutcome,
  type OutboxDrainReport,
  type OutboxEntry,
} from "./outbox.ts";
import { ReactiveMirror, applyMutationToRecordMap } from "./overlay.ts";
import { WasmWorkerClient } from "./wasm_bridge.ts";

function assertOnlinePageCursorAllowed(req: QueryRequest): void {
  if (req.pageCursor !== undefined && req.pageCursor.queryHash === 0n) {
    throw new ZdbError(
      ErrorCode.INVALID_ARGUMENT,
      "offline-generated pageCursor cannot be resumed on server; restart pagination",
    );
  }
}

export interface OfflineTransport extends ZdbTransport {
  readonly url?: string;
  connect?(): Promise<void>;
  close?(): Promise<void> | void;
  authenticate?(token: string): Promise<AuthResp>;
  getLastAuthResp?(): AuthResp | null;
  pullChanges?(
    partitionId: string,
    afterRevision: bigint | number,
    expectedEpoch?: bigint | number,
    afterOrdinal?: number,
  ): Promise<SyncPullResp> | SyncPullResp;
}

export interface OfflineRejectionEvent {
  entry: OutboxEntry;
  code: ErrorCode;
  message: string;
}

export interface OfflineResyncEvent {
  reason: "cursor_expired" | "epoch_changed" | "force_resync" | "subscription_resync" | "snapshot_required";
  partitionId?: string;
  newDatabaseEpoch: bigint;
  resyncedRecordsCount: number;
  incomplete?: boolean;
  failedPaths?: string[];
}

export interface ConflictResolution {
  action: "retry" | "discard";
  payload?: ZdbValue;
  op?: MutationOp;
  recordGeneration?: bigint | null;
  casExpectedRevision?: bigint;
  casExpectedGeneration?: bigint;
}

export interface ConflictContext {
  mutation: OutboxEntry;
  code: ErrorCode;
  message: string;
  localValue: ZdbValue;
  serverValue: ZdbValue;
  serverRecord?: RecordEnvelope;
  retryWith: (
    nextPayload: ZdbValue,
    opts?: {
      op?: MutationOp;
      recordGeneration?: bigint | null;
      casExpectedRevision?: bigint;
      casExpectedGeneration?: bigint;
    },
  ) => ConflictResolution;
  discard: () => ConflictResolution;
}

export type ConflictResolver = (
  ctx: ConflictContext,
) => Promise<ConflictResolution | void> | ConflictResolution | void;

export interface OfflineSyncReport {
  refreshedJwt: boolean;
  drain: OutboxDrainReport;
  pulledPartitions: string[];
  pulledEventsCount: number;
  epochReset: boolean;
  resynced?: boolean;
  incomplete?: boolean;
  failedPaths?: string[];
  newDatabaseEpoch: bigint;
  identityReset?: boolean;
}

export type ReconnectResult = OfflineSyncReport;

const PENDING_RESYNC_PATHS_KEY = "pending_resync_paths_v1";
const MAX_PENDING_RESYNC_PATHS = 4096;

function isPermanentResyncEvictionCode(code: ErrorCode): boolean {
  return (
    code === ErrorCode.PERMISSION_DENIED ||
    code === ErrorCode.RECORD_DELETED ||
    code === ErrorCode.NOT_FOUND
  );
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
  storageDbName?: string;
  warnOnMemoryFallback?: boolean;
  wasmBridge?: WasmWorkerClient;
  boundaries?: BoundaryRuleDef[];
  boundaryRules?: BoundaryRuleDef[];
  online?: boolean;
  requestTimeoutMs?: number;
  autoReconnect?: boolean | ReconnectOptions;
  maxSyncPullPages?: number;
  onConflict?: ConflictResolver;
  onResync?: (event: OfflineResyncEvent) => void;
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
  exitedPaths: Map<string, bigint>;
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
  private readonly pendingResyncPaths = new Set<string>();
  private readonly maxPendingResyncPaths = MAX_PENDING_RESYNC_PATHS;
  private readonly onConflict?: ConflictResolver;
  private readonly onResync?: (event: OfflineResyncEvent) => void;
  private readonly onOutboxReject?: (event: OfflineRejectionEvent) => void;
  private readonly onEpochReset?: (newEpoch: bigint) => void;
  private readonly onStorageEviction?: (report: IntegrityReport) => void;
  private readonly onIdentityMismatch?: (event: IdentityMismatchEvent) => void;
  private readonly maxSyncPullPages: number;
  private readonly reconnectOpts: ReconnectOptions;
  private readonly baseIdentity: PartialOfflineIdentity;
  private identityLocked = false;
  private authTransitionInProgress = false;
  private authGateTail: Promise<void> = Promise.resolve();
  private hadPersistedDataOnInit = false;
  private lastAuthenticatedIdentity: OfflineIdentityBinding | null = null;
  private _connectionState: ConnectionState = "disconnected";
  private readonly connectionListeners = new Set<ConnectionStateListener>();
  private unsubscribeTransportConnState?: () => void;
  private intentionallyOffline = false;
  private reconnectAttempt = 0;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;

  constructor(opts: OfflineZdbClientOptions = {}) {
    this.defaultClientId = opts.clientId ?? `ts-off-${Math.random().toString(36).slice(2, 10)}`;
    this.baseIdentity = {
      endpoint: opts.identity?.endpoint ?? opts.url ?? opts.transport?.url ?? "",
      database: opts.identity?.database ?? opts.database ?? "",
      issuer: opts.identity?.issuer ?? "",
      audience: opts.identity?.audience ?? "",
      tenantId: opts.identity?.tenantId ?? "",
      subject: opts.identity?.subject ?? "",
    };
    if (opts.storage) {
      this.storage = opts.storage;
    } else {
      const hasIdb = Boolean((globalThis as { indexedDB?: unknown }).indexedDB);
      if (hasIdb) {
        const baseDbName = opts.storageDbName ?? "zdb_offline_v1";
        const initialIdentity = deriveIdentityFromAuth(this.baseIdentity, opts.token, null);
        const dbName =
          !opts.storageDbName &&
          isIdentityBound(initialIdentity) &&
          (opts.identity !== undefined || initialIdentity.subject !== "")
            ? `${baseDbName}__id_${identityNamespaceSuffix(initialIdentity)}`
            : baseDbName;
        this.storage = createDefaultWebStorageAdapter(dbName);
      } else {
        this.storage = new MemoryPersistenceAdapter();
        if (opts.warnOnMemoryFallback !== false) {
          console.warn(
            "[zdb] OfflineZdbClient: IndexedDB unavailable; falling back to volatile in-memory MemoryStorage. Pass `storage` explicitly for durable persistence.",
          );
        }
      }
    }
    this.boundaries = BoundaryRegistryTs.createAuto();
    const customRules = [...(opts.boundaries ?? []), ...(opts.boundaryRules ?? [])];
    for (const r of customRules) {
      this.boundaries.addRule(r);
    }
    this.cache = new NormalizedRecordCache(this.storage, this.boundaries);
    this.outbox = new PersistentOutbox(this.storage);
    this.mirror = new ReactiveMirror(this.cache, this.boundaries);
    this.cache.setOnOwnershipLost(() => this.handleExternalOwnershipLoss());
    this.outbox.setOnOwnershipLost(() => this.handleExternalOwnershipLoss());
    this.wasmBridge = opts.wasmBridge;
    this.refreshTokenFn = opts.refreshToken;
    this.currentToken = opts.token;
    this.onConflict = opts.onConflict;
    this.onResync = opts.onResync;
    this.onOutboxReject = opts.onOutboxReject;
    this.onEpochReset = opts.onEpochReset;
    this.onStorageEviction = opts.onStorageEviction;
    this.onIdentityMismatch = opts.onIdentityMismatch;
    this.maxSyncPullPages = Math.max(1, opts.maxSyncPullPages ?? 1000);
    if (typeof opts.autoReconnect === "boolean") {
      this.reconnectOpts = { enabled: opts.autoReconnect };
    } else if (opts.autoReconnect) {
      this.reconnectOpts = { enabled: opts.autoReconnect.enabled ?? true, ...opts.autoReconnect };
    } else {
      this.reconnectOpts = { enabled: Boolean(opts.url) };
    }

    if (opts.transport) {
      this.transport = opts.transport;
      this.ownsTransport = false;
      this.online = opts.online ?? true;
      this._connectionState = this.online ? "connected" : "disconnected";
    } else if (opts.url) {
      this.transport = new ZdbClient({
        url: opts.url,
        clientId: this.defaultClientId,
        token: opts.token,
        requestTimeoutMs: opts.requestTimeoutMs,
        autoReconnect: false,
      });
      this.ownsTransport = true;
      this.online = opts.online ?? true;
      this._connectionState = "disconnected";
    } else {
      this.transport = null;
      this.ownsTransport = false;
      this.online = false;
      this._connectionState = "disconnected";
    }

    if (this.transport?.onConnectionStateChange) {
      this.unsubscribeTransportConnState = this.transport.onConnectionStateChange((state) => {
        if (state === "disconnected" && !this.intentionallyOffline && this.online) {
          this.online = false;
          if (this.reconnectOpts.enabled) {
            this.scheduleAutoReconnect();
          } else {
            this.setConnectionState("disconnected");
          }
        }
      });
    }
  }

  get connectionState(): ConnectionState {
    return this._connectionState;
  }

  getConnectionState(): ConnectionState {
    return this._connectionState;
  }

  onConnectionStateChange(listener: ConnectionStateListener): () => void {
    this.connectionListeners.add(listener);
    return () => {
      this.connectionListeners.delete(listener);
    };
  }

  private setConnectionState(next: ConnectionState): void {
    if (this._connectionState === next) return;
    this._connectionState = next;
    for (const listener of [...this.connectionListeners]) {
      try {
        listener(next);
      } catch {
        // ignore listener errors
      }
    }
  }

  stopAutoReconnect(): void {
    if (this.reconnectTimer !== null) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
  }

  scheduleAutoReconnect(): void {
    if (!this.reconnectOpts.enabled || this.intentionallyOffline || !this.transport) {
      this.setConnectionState("disconnected");
      return;
    }
    const maxAttempts = this.reconnectOpts.maxAttempts ?? Infinity;
    if (this.reconnectAttempt >= maxAttempts) {
      this.setConnectionState("disconnected");
      return;
    }
    this.stopAutoReconnect();
    this.setConnectionState("reconnecting");
    const delayMs = computeReconnectDelayMs(this.reconnectAttempt, this.reconnectOpts);
    this.reconnectAttempt += 1;
    const timer = setTimeout(() => {
      this.reconnectTimer = null;
      if (this.intentionallyOffline) return;
      void this.reconnect().catch(() => {
        if (!this.intentionallyOffline) {
          this.scheduleAutoReconnect();
        }
      });
    }, delayMs);
    (timer as { unref?: () => void }).unref?.();
    this.reconnectTimer = timer;
  }

  isIdentityLocked(): boolean {
    return this.identityLocked || this.authTransitionInProgress;
  }

  isAuthTransitionInProgress(): boolean {
    return this.authTransitionInProgress;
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

  private async withAuthGate<T>(fn: () => Promise<T>): Promise<T> {
    const prev = this.authGateTail;
    let release!: () => void;
    this.authGateTail = new Promise<void>((resolve) => {
      release = resolve;
    });
    await prev;
    try {
      return await fn();
    } finally {
      release();
    }
  }

  private beginAuthTransition(): number {
    this.authTransitionInProgress = true;
    return this.advanceAuthGeneration();
  }

  private failAuthTransition(expectedTransitionGen: number): void {
    if (this.cache.getAuthGeneration() === expectedTransitionGen) {
      this.authTransitionInProgress = false;
      this.identityLocked = true;
      this.mirror.clear();
      this.detachRemoteWatches();
    }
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
    if (this.identityLocked || this.authTransitionInProgress) return false;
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

  private handleExternalOwnershipLoss(): void {
    this.identityLocked = true;
    this.pendingResyncPaths.clear();
    this.cache.invalidateInMemoryOnly();
    this.outbox.invalidateInMemoryOnly();
    this.mirror.clear();
    this.detachRemoteWatches();
    this.emitAuthChange(this.cache.getAuthGeneration(), "pending");
  }

  private assertIdentityUnlocked(operation: string): void {
    if (this.authTransitionInProgress) {
      throw new ZdbError(
        ErrorCode.PERMISSION_DENIED,
        `Offline store authentication transition is in progress; refusing ${operation}`,
      );
    }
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
    const normalizedNew =
      newIdentity && isIdentityBound(newIdentity) ? normalizeIdentity(newIdentity) : null;
    const newOwnerKey = canonicalIdentityKey(normalizedNew);
    // Lock, clear in-memory mirror, and detach prior remote subscriptions synchronously BEFORE awaiting storage
    this.identityLocked = true;
    this.pendingResyncPaths.clear();
    this.mirror.clear();
    this.detachRemoteWatches();

    // Immediately fence out any other live client instances sharing this persistence store
    await this.cache.writeIdentityFence(normalizedNew, commitGen);
    if (this.cache.getAuthGeneration() !== commitGen) {
      throw new ZdbError(
        ErrorCode.PERMISSION_DENIED,
        "Concurrent identity transition superseded isolateForIdentityMismatch",
      );
    }

    const quarantined = await this.outbox.quarantineAll(previousIdentity, normalizedNew);
    this.outbox.setOwnerIdentityKey(newOwnerKey);
    if (this.cache.getAuthGeneration() !== commitGen) {
      throw new ZdbError(
        ErrorCode.PERMISSION_DENIED,
        "Concurrent identity transition superseded isolateForIdentityMismatch",
      );
    }
    await this.cache.resetForIdentityChange(normalizedNew, commitGen);
    await this.storage.delete("meta", PENDING_RESYNC_PATHS_KEY).catch(() => {});
    if (this.cache.getAuthGeneration() !== commitGen) {
      throw new ZdbError(
        ErrorCode.PERMISSION_DENIED,
        "Concurrent identity transition superseded isolateForIdentityMismatch",
      );
    }
    this.mirror.clear();
    this.identityLocked = false;
    this.authTransitionInProgress = false;
    this.hadPersistedDataOnInit = false;
    this.onIdentityMismatch?.({
      previousIdentity,
      newIdentity: normalizedNew,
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
    try {
      const localPersisted = this.cache.getIdentityBinding();
      const storagePersisted = await readPersistedIdentity(this.storage);
      if (this.cache.getAuthGeneration() !== commitGen) {
        throw new ZdbError(
          ErrorCode.PERMISSION_DENIED,
          "Concurrent identity transition superseded reconcileAuthenticatedIdentity",
        );
      }
      if (!authResp.authenticated) {
        this.authTransitionInProgress = false;
        this.identityLocked = true;
        this.mirror.clear();
        this.detachRemoteWatches();
        throw new ZdbError(ErrorCode.PERMISSION_DENIED, "Authentication failed; refusing access to offline store");
      }

      const derived = deriveIdentityFromAuth(this.baseIdentity, tokenUsed ?? this.currentToken, authResp);
      this.lastAuthenticatedIdentity = derived;

      // If another live client instance rebound the shared persistence store externally, always isolate!
      if (!identitiesEqual(localPersisted, storagePersisted)) {
        await this.isolateForIdentityMismatch(
          storagePersisted,
          isIdentityBound(derived) ? derived : null,
          commitGen,
        );
        return { identityReset: true, identity: derived };
      }

      const persisted = localPersisted;
      if (!isIdentityBound(persisted)) {
        if (this.hadPersistedDataOnInit) {
          // Prior persisted data/outbox came from an unauthenticated session -> isolate before binding!
          await this.isolateForIdentityMismatch(null, isIdentityBound(derived) ? derived : null, commitGen);
          return { identityReset: true, identity: derived };
        }
        if (isIdentityBound(derived)) {
          await this.cache.setIdentityBinding(derived, commitGen);
          const nextKey = this.cache.getIdentityKey();
          await this.cache.adoptIdentityKey(commitGen);
          await this.outbox.adoptOwnerIdentityKey(nextKey);
        }
        if (this.cache.getAuthGeneration() !== commitGen) {
          throw new ZdbError(
            ErrorCode.PERMISSION_DENIED,
            "Concurrent identity transition superseded reconcileAuthenticatedIdentity",
          );
        }
        this.identityLocked = false;
        this.authTransitionInProgress = false;
        this.mirror.reconcile(this.outbox.getPending());
        return { identityReset: false, identity: derived };
      }

      if (identitiesEqual(persisted, derived)) {
        this.outbox.setOwnerIdentityKey(this.cache.getIdentityKey());
        this.identityLocked = false;
        this.authTransitionInProgress = false;
        this.mirror.reconcile(this.outbox.getPending());
        return { identityReset: false, identity: derived };
      }

      if (!this.hadPersistedDataOnInit && !identitiesConflict(persisted!, derived)) {
        // Fresh session initialized with endpoint/database only before first AuthResp -> bind full identity
        await this.cache.setIdentityBinding(derived, commitGen);
        const nextKey = this.cache.getIdentityKey();
        await this.cache.adoptIdentityKey(commitGen);
        await this.outbox.adoptOwnerIdentityKey(nextKey);
        if (this.cache.getAuthGeneration() !== commitGen) {
          throw new ZdbError(
            ErrorCode.PERMISSION_DENIED,
            "Concurrent identity transition superseded reconcileAuthenticatedIdentity",
          );
        }
        this.identityLocked = false;
        this.authTransitionInProgress = false;
        this.mirror.reconcile(this.outbox.getPending());
        return { identityReset: false, identity: derived };
      }

      await this.isolateForIdentityMismatch(persisted, isIdentityBound(derived) ? derived : null, commitGen);
      return { identityReset: true, identity: derived };
    } catch (err) {
      if (this.cache.getAuthGeneration() === commitGen) {
        this.authTransitionInProgress = false;
        this.identityLocked = true;
      }
      throw err;
    }
  }

  private async performTransportAuthenticate(
    token: string,
    callerLabel: string,
  ): Promise<{ resp: AuthResp; identityReset: boolean }> {
    return this.withAuthGate(async () => {
      if (!this.transport?.authenticate) {
        throw new ZdbError(ErrorCode.INTERNAL_ERROR, "Transport does not support authenticate()");
      }
      // Atomically lock store & advance authGeneration BEFORE awaiting transport.authenticate()
      // so concurrent reconnect()/outbox drains/mutations/reads immediately fail closed.
      const startGen = this.beginAuthTransition();
      this.currentToken = token;
      let resp: AuthResp;
      try {
        resp = await this.transport.authenticate(token);
      } catch (err) {
        this.failAuthTransition(startGen);
        throw err;
      }
      if (this.cache.getAuthGeneration() !== startGen) {
        throw new ZdbError(
          ErrorCode.PERMISSION_DENIED,
          `Concurrent identity transition superseded ${callerLabel}`,
        );
      }
      const rec = await this.reconcileAuthenticatedIdentity(resp, token, startGen);
      return { resp, identityReset: rec.identityReset };
    });
  }

  async authenticate(token: string): Promise<AuthResp> {
    await this.ensureInit();
    const { resp } = await this.performTransportAuthenticate(token, "authenticate()");
    this.emitAuthChange(this.cache.getAuthGeneration(), "ready");
    return resp;
  }

  async init(): Promise<IntegrityReport> {
    if (this.initialized) {
      return { intact: true, resetPerformed: false };
    }
    const { evicted, report } = await this.cache.load();
    await this.outbox.load(this.cache.getIdentityKey());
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
        if (this.hadPersistedDataOnInit) {
          // Prior persisted data/outbox came from an unauthenticated session -> isolate before binding!
          await this.isolateForIdentityMismatch(null, configured);
        } else {
          await this.cache.setIdentityBinding(configured);
          this.outbox.setOwnerIdentityKey(this.cache.getIdentityKey());
          this.identityLocked = false;
          if (!evicted) {
            await this.loadPendingResyncPaths();
          }
          this.mirror.reconcile(this.outbox.getPending());
        }
      } else {
        this.outbox.setOwnerIdentityKey("");
        this.identityLocked = false;
        if (!evicted) {
          await this.loadPendingResyncPaths();
        }
        this.mirror.reconcile(this.outbox.getPending());
      }
    } else if (hasConfigured && identitiesEqual(persisted, configured)) {
      this.outbox.setOwnerIdentityKey(this.cache.getIdentityKey());
      this.identityLocked = false;
      if (!evicted) {
        await this.loadPendingResyncPaths();
      }
      this.mirror.reconcile(this.outbox.getPending());
    } else if (hasConfigured && identitiesConflict(persisted!, configured)) {
      await this.isolateForIdentityMismatch(persisted, configured);
    } else {
      // Persisted store is identity-bound, but caller is unauthenticated or has not yet
      // verified matching claims/AuthResp. Refuse cached reads, watch initial emissions,
      // and outbox replay until authenticated identity matches (or mismatches & isolates).
      this.identityLocked = true;
      if (!evicted) {
        await this.loadPendingResyncPaths();
      }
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
    this.intentionallyOffline = false;
    this.stopAutoReconnect();
    this.setConnectionState("connecting");
    try {
      this.online = true;
      if (this.transport?.connect) {
        await this.transport.connect();
      }
      const lastAuth = this.transport?.getLastAuthResp?.();
      if (lastAuth) {
        await this.reconcileAuthenticatedIdentity(lastAuth, this.currentToken);
      } else if (this.currentToken && this.transport?.authenticate) {
        await this.performTransportAuthenticate(this.currentToken, "connect()");
      }
      this.reconnectAttempt = 0;
      this.setConnectionState("connected");
    } catch (err) {
      this.online = false;
      this.setConnectionState("disconnected");
      throw err;
    }
  }

  async close(): Promise<void> {
    this.intentionallyOffline = true;
    this.stopAutoReconnect();
    const unsubConn = this.unsubscribeTransportConnState;
    this.unsubscribeTransportConnState = undefined;
    if (unsubConn) unsubConn();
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
    this.online = false;
    this.setConnectionState("disconnected");
    await this.storage.close();
  }

  isOnline(): boolean {
    return this.online && this.transport !== null;
  }

  async simulateOffline(): Promise<void> {
    await this.ensureInit();
    this.intentionallyOffline = true;
    this.stopAutoReconnect();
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
    this.setConnectionState("disconnected");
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

  getPendingResyncPaths(): string[] {
    return Array.from(this.pendingResyncPaths);
  }

  private addPendingResyncPath(path: string): boolean {
    if (!path) return true;
    if (this.pendingResyncPaths.has(path)) return true;
    if (this.pendingResyncPaths.size >= this.maxPendingResyncPaths) {
      return false;
    }
    this.pendingResyncPaths.add(path);
    return true;
  }

  private async seedPendingResyncPaths(
    paths: Iterable<string>,
    expectedAuthGen?: number,
  ): Promise<{ persisted: boolean; truncated: boolean }> {
    let truncated = false;
    for (const p of paths) {
      if (!this.addPendingResyncPath(p)) {
        truncated = true;
      }
    }
    if (this.pendingResyncPaths.size === 0) {
      return { persisted: true, truncated };
    }
    const persisted = await this.persistPendingResyncPaths(expectedAuthGen);
    return { persisted, truncated };
  }

  private async evictPathFromLocalCache(
    targetPath: string,
    session: CapturedOfflineSession,
  ): Promise<void> {
    if (!this.isSessionCurrent(session)) return;
    await this.cache.assertStorageOwnership(session.authGeneration);
    const resolved = this.boundaries.resolve(targetPath);
    const boundaryPath = resolved?.boundaryPath ?? targetPath;
    const existing = this.cache.getRecord(boundaryPath);
    if (existing && !existing.deleted) {
      await this.cache.putRecord(
        {
          ...existing,
          deleted: true,
          payload: {},
        },
        session.authGeneration,
      );
    }
    await this.cache.assertStorageOwnership(session.authGeneration);
    await this.storage.delete("records", boundaryPath).catch(() => {});
  }

  private async loadPendingResyncPaths(): Promise<void> {
    this.pendingResyncPaths.clear();
    try {
      const raw = await this.storage.get("meta", PENDING_RESYNC_PATHS_KEY);
      if (!raw) return;
      const decoded = decodeJsonBytes<unknown>(raw);
      const activeKey = this.cache.getIdentityKey();
      let items: unknown[] | null = null;
      if (Array.isArray(decoded)) {
        if (activeKey === "") {
          items = decoded;
        } else {
          await this.storage.delete("meta", PENDING_RESYNC_PATHS_KEY).catch(() => {});
          return;
        }
      } else if (decoded && typeof decoded === "object") {
        const obj = decoded as { ownerIdentityKey?: unknown; paths?: unknown };
        const ownerKey = typeof obj.ownerIdentityKey === "string" ? obj.ownerIdentityKey : undefined;
        const ownerOk =
          activeKey !== "" ? ownerKey === activeKey : ownerKey === undefined || ownerKey === "";
        if (!ownerOk) {
          await this.storage.delete("meta", PENDING_RESYNC_PATHS_KEY).catch(() => {});
          return;
        }
        if (Array.isArray(obj.paths)) {
          items = obj.paths;
        }
      }
      if (items) {
        for (const item of items) {
          if (typeof item === "string" && item.length > 0) {
            if (!this.addPendingResyncPath(item)) {
              break;
            }
          }
        }
      }
    } catch {
      // Ignore corrupt pending-resync metadata
    }
  }

  private async persistPendingResyncPaths(expectedAuthGen?: number): Promise<boolean> {
    if (expectedAuthGen !== undefined && this.cache.getAuthGeneration() !== expectedAuthGen) {
      return false;
    }
    try {
      await this.cache.assertStorageOwnership(expectedAuthGen);
      if (this.pendingResyncPaths.size === 0) {
        await this.storage.delete("meta", PENDING_RESYNC_PATHS_KEY);
      } else {
        await this.storage.set(
          "meta",
          PENDING_RESYNC_PATHS_KEY,
          encodeJsonBytes({
            ownerIdentityKey: this.cache.getIdentityKey(),
            paths: Array.from(this.pendingResyncPaths),
          }),
        );
      }
      return true;
    } catch {
      return false;
    }
  }

  at<T = ZdbValue>(path: string): OfflineZdbBuilder<T> {
    return new OfflineZdbBuilder<T>(this, path);
  }

  collection<T = Record<string, ZdbValue>>(path: string): OfflineZdbCollectionRef<T> {
    return new OfflineZdbCollectionRef<T>(this, path);
  }

  doc<T = Record<string, ZdbValue>>(path: string): OfflineZdbDocRef<T> {
    return new OfflineZdbDocRef<T>(this, path);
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
      assertOnlinePageCursorAllowed(req);
      const resp = await this.transport.executeQuery(req);
      this.assertSessionCurrent(session, "query");
      const epochReset = await this.cache.applyQueryResponse(req, resp, session.authGeneration);
      this.assertSessionCurrent(session, "query");
      if (req.exactGet && this.pendingResyncPaths.delete(req.path)) {
        await this.persistPendingResyncPaths(session.authGeneration);
      }
      this.mirror.reconcile(this.outbox.getPending());
      if (epochReset) {
        this.onEpochReset?.(resp.databaseEpoch);
      }
      return resp;
    }

    await this.cache.assertStorageOwnership(session.authGeneration);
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

    if (req.countOnly) {
      const countEnv = this.mirror.countSync(req);
      return {
        snapshotRevision: countEnv.revision,
        databaseEpoch: countEnv.databaseEpoch ?? 0n,
        count: countEnv.data,
        items: [],
        nextPageCursor: null,
        includedRefs: [],
      };
    }

    const listEnv = this.mirror.listSync(req);
    return {
      snapshotRevision: listEnv.revision,
      databaseEpoch: listEnv.databaseEpoch ?? 0n,
      count: BigInt(listEnv.data.length),
      items: listEnv.data,
      nextPageCursor: listEnv.nextPageCursor ?? null,
      includedRefs: listEnv.includedRefs ?? [],
      ...(listEnv.geoDistancesM !== undefined ? { geoDistancesM: listEnv.geoDistancesM } : {}),
    };
  }

  async executeQueryEnvelope(req: QueryRequest): Promise<ResultEnvelope<ZdbValue | RecordEnvelope[]>> {
    await this.ensureInit();
    this.assertIdentityUnlocked("query");
    const session = this.captureSession();
    if (this.isOnline() && this.transport) {
      assertOnlinePageCursorAllowed(req);
      try {
        const resp = await this.transport.executeQuery(req);
        this.assertSessionCurrent(session, "query");
        const epochReset = await this.cache.applyQueryResponse(req, resp, session.authGeneration);
        this.assertSessionCurrent(session, "query");
        if (req.exactGet && this.pendingResyncPaths.delete(req.path)) {
          await this.persistPendingResyncPaths(session.authGeneration);
        }
        this.mirror.reconcile(this.outbox.getPending());
        if (epochReset) {
          this.onEpochReset?.(resp.databaseEpoch);
        }
        const scopePath = req.collectionGroup?.scopePrefix ?? (req.collectionGroup ? "/" : req.path);
        const pending = this.mirror.hasPendingWriteAt(scopePath, Boolean(req.exactGet));
        const isServerOnlyMode = Boolean(req.hybrid || req.vector || req.aggregate || req.fulltext);
        if (!pending || isServerOnlyMode) {
          if (req.exactGet) {
            const val: ZdbValue = resp.items.length > 0 ? resp.items[0].payload : ABSENT;
            return {
              data: val,
              source: "server",
              complete: !pending,
              pendingWrites: pending,
              revision: resp.snapshotRevision,
              databaseEpoch: resp.databaseEpoch,
              includedRefs: resp.includedRefs,
            };
          }
          return {
            data: resp.items,
            source: "server",
            complete: !pending && resp.nextPageCursor === null,
            pendingWrites: pending,
            revision: resp.snapshotRevision,
            databaseEpoch: resp.databaseEpoch,
            nextPageCursor: resp.nextPageCursor ?? undefined,
            includedRefs: resp.includedRefs,
            ...(resp.distances !== undefined ? { distances: resp.distances } : {}),
            ...(resp.scores !== undefined ? { scores: resp.scores } : {}),
            ...(resp.bm25Scores !== undefined ? { bm25Scores: resp.bm25Scores } : {}),
            ...(resp.groups !== undefined ? { groups: resp.groups } : {}),
            ...(resp.geoDistancesM !== undefined ? { geoDistancesM: resp.geoDistancesM } : {}),
          };
        }
        // Pending local outbox writes affect this path -> return overlay merged with server state
        return this.mirror.evaluateSubscription(req, Boolean(req.exactGet));
      } catch (err) {
        this.assertSessionCurrent(session, "query");
        if (err instanceof ZdbError && isPermanentRejectionCode(err.code)) {
          throw err;
        }
        await this.cache.assertStorageOwnership(session.authGeneration);
        // Transient/disconnect fallback to local mirror
        return this.mirror.evaluateSubscription(req, Boolean(req.exactGet));
      }
    }

    await this.cache.assertStorageOwnership(session.authGeneration);
    return this.mirror.evaluateSubscription(req, Boolean(req.exactGet));
  }

  async executeCountEnvelope(req: QueryRequest): Promise<ResultEnvelope<bigint>> {
    await this.ensureInit();
    this.assertIdentityUnlocked("count");
    const session = this.captureSession();
    if (this.isOnline() && this.transport) {
      assertOnlinePageCursorAllowed(req);
      const resp = await this.transport.executeQuery({ ...req, countOnly: true });
      this.assertSessionCurrent(session, "count");
      const epochReset = await this.cache.applyQueryResponse({ ...req, countOnly: true }, resp, session.authGeneration);
      this.assertSessionCurrent(session, "count");
      this.mirror.reconcile(this.outbox.getPending());
      if (epochReset) {
        this.onEpochReset?.(resp.databaseEpoch);
      }
      const scopePath = req.collectionGroup?.scopePrefix ?? (req.collectionGroup ? "/" : req.path);
      const pending = this.mirror.hasPendingWriteAt(scopePath);
      const isServerOnlyMode = Boolean(req.hybrid || req.vector || req.aggregate || req.fulltext);
      if (!pending || isServerOnlyMode) {
        return {
          data: resp.count,
          source: "server",
          complete: !pending,
          pendingWrites: pending,
          revision: resp.snapshotRevision,
          databaseEpoch: resp.databaseEpoch,
        };
      }
      // Pending local outbox writes affect this scope: only overlay if the local cache holds a
      // complete, non-stale baseline for this query AND `baseCount === resp.count`.
      const overlaidCount = this.mirror.countOverlayIfComplete(resp.count, req, resp.snapshotRevision);
      if (overlaidCount !== null) {
        const synced = this.mirror.countSync(req);
        return {
          ...synced,
          data: overlaidCount,
          source: "cache",
          complete: true,
          pendingWrites: true,
          revision: resp.snapshotRevision > synced.revision ? resp.snapshotRevision : synced.revision,
          databaseEpoch: resp.databaseEpoch,
        };
      }
      return {
        data: resp.count,
        source: "server",
        complete: false,
        pendingWrites: true,
        revision: resp.snapshotRevision,
        databaseEpoch: resp.databaseEpoch,
      };
    }
    await this.cache.assertStorageOwnership(session.authGeneration);
    return this.mirror.countSync(req);
  }

  async executeExplain(req: QueryRequest): Promise<ExplainReport> {
    await this.ensureInit();
    this.assertIdentityUnlocked("explain");
    if (!this.transport) {
      throw new ZdbError(ErrorCode.INTERNAL_ERROR, "explain() requires an online transport");
    }
    assertOnlinePageCursorAllowed(req);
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
    await this.cache.assertStorageOwnership(session.authGeneration);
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
    if (this.authTransitionInProgress) {
      throw new ZdbError(
        ErrorCode.PERMISSION_DENIED,
        "Offline store authentication transition is in progress; cannot reconnect while authenticate() is in flight",
      );
    }
    if (!this.transport) {
      throw new ZdbError(ErrorCode.INTERNAL_ERROR, "No transport configured for reconnect()");
    }

    this.intentionallyOffline = false;
    this.stopAutoReconnect();
    if (this._connectionState !== "connected") {
      this.setConnectionState("reconnecting");
    }

    try {
      this.online = true;
      if (this.transport.connect) {
        await this.transport.connect();
      }
      const report = await this.reconnectConnectedBody();
      this.reconnectAttempt = 0;
      this.setConnectionState("connected");
      return report;
    } catch (err) {
      this.online = false;
      if (!this.intentionallyOffline && this.reconnectOpts.enabled) {
        this.setConnectionState("reconnecting");
      } else {
        this.setConnectionState("disconnected");
      }
      throw err;
    }
  }

  private async reconnectConnectedBody(): Promise<OfflineSyncReport> {
    if (this.authTransitionInProgress) {
      throw new ZdbError(
        ErrorCode.PERMISSION_DENIED,
        "Offline store authentication transition is in progress; cannot reconnect while authenticate() is in flight",
      );
    }
    if (!this.transport) {
      throw new ZdbError(ErrorCode.INTERNAL_ERROR, "No transport configured for reconnect()");
    }

    // Step 1: Refresh JWT & verify / reconcile store identity BEFORE any outbox replay!
    let refreshedJwt = false;
    let identityReset = false;
    if (this.refreshTokenFn) {
      const nextToken = await this.refreshTokenFn();
      if (this.authTransitionInProgress) {
        throw new ZdbError(
          ErrorCode.PERMISSION_DENIED,
          "Offline store authentication transition is in progress; cannot reconnect while authenticate() is in flight",
        );
      }
      if (this.transport.authenticate) {
        const rec = await this.performTransportAuthenticate(nextToken, "reconnect()");
        refreshedJwt = true;
        identityReset = rec.identityReset;
      } else {
        this.currentToken = nextToken;
      }
    } else if (this.currentToken && this.transport.authenticate) {
      const rec = await this.performTransportAuthenticate(this.currentToken, "reconnect()");
      identityReset = rec.identityReset;
    } else if (this.transport.getLastAuthResp?.()) {
      const rec = await this.reconcileAuthenticatedIdentity(
        this.transport.getLastAuthResp()!,
        this.currentToken,
      );
      identityReset = rec.identityReset;
    }

    // Refuse outbox replay / sync if persisted store is still identity-locked or owned by another instance!
    this.assertIdentityUnlocked("reconnect/outbox replay");
    const session = this.captureSession();
    await this.cache.assertStorageOwnership(session.authGeneration);

    // Capture pre-flush partition cursors, covered queries, and cached paths before Step 2/4
    const previouslyCoveredQueries = this.cache.listCoveredQueries();
    const previouslyCachedPaths = this.cache
      .getAllRecords()
      .filter((r) => !r.deleted)
      .map((r) => r.path);
    const partitionsToSync = new Set<string>();
    for (const [pid] of this.cache.listPartitionRevisions()) {
      partitionsToSync.add(pid);
    }
    for (const [pid] of this.cache.listPartitionCheckpoints()) {
      partitionsToSync.add(pid);
    }
    for (const entry of this.outbox.getPending()) {
      const res = this.boundaries.resolve(entry.path);
      if (res) partitionsToSync.add(res.partitionId);
    }
    for (const handle of this.activeWatches.values()) {
      const pid = handle.exactGet
        ? this.boundaries.resolve(handle.request.path)?.partitionId
        : this.boundaries.resolveCollectionPartition(handle.request.path);
      if (pid) partitionsToSync.add(pid);
    }

    const preFlushCheckpoints = new Map<string, PartitionJournalCheckpoint>();
    for (const pid of partitionsToSync) {
      preFlushCheckpoints.set(pid, this.cache.getPartitionCheckpoint(pid));
    }

    // Step 2 & 3: Flush pending outbox idempotently & reconcile ACKs / conflicts / permanent rejections
    const ackedGenerations = new Map<string, bigint>();
    const ackedPaths = new Set<string>();
    const transport = this.transport;
    const hasPullChanges = typeof transport.pullChanges === "function";
    const drain = await this.outbox.drain({
      expectedGeneration: session.outboxGeneration,
      expectedOwnerIdentityKey: this.cache.getIdentityKey(),
      isStale: () => !this.isSessionCurrent(session),
      sendMutation: async (env) => {
        this.assertSessionCurrent(session, "outbox drain");
        await this.cache.assertStorageOwnership(session.authGeneration);
        return transport.executeMutate(env);
      },
      onConflict: this.onConflict
        ? async (entry, code, message) => this.resolveOutboxConflict(entry, code, message, transport, session)
        : undefined,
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

    // Step 4: Pull deltas via SyncPullReq with (revision, ordinal) cursor + hasMore pagination loop
    let epochReset = false;
    let resyncReason: OfflineResyncEvent["reason"] | null = null;
    let resyncPartitionId: string | undefined;
    let detectedNewEpoch = this.cache.getDatabaseEpoch();
    let pulledEventsCount = 0;
    let failedResyncPaths: string[] = [];
    let resyncIncomplete = false;
    let refreshedPartition = false;
    const pulledPartitions = new Set<string>();

    if (transport.pullChanges) {
      const pullFn = transport.pullChanges.bind(transport);
      for (const pid of partitionsToSync) {
        this.assertSessionCurrent(session, "reconnect pull");
        const startCp = preFlushCheckpoints.get(pid) ?? { revision: 0n, ordinal: null };
        const expectedEpoch =
          this.cache.getDatabaseEpoch() > 0n ? this.cache.getDatabaseEpoch() : undefined;

        try {
          const loopRes = await this.pullPartitionLoop(pid, startCp, expectedEpoch, session, pullFn);
          pulledEventsCount += loopRes.eventsCount;
          if (loopRes.outcome === "complete") {
            pulledPartitions.add(pid);
          } else if (loopRes.outcome === "incomplete") {
            resyncIncomplete = true;
          } else if (loopRes.outcome === "snapshot_required") {
            const result = await this.refreshMaskedPartition(pid, loopRes.newEpoch, session);
            this.assertSessionCurrent(session, "reconnect partition refresh");
            refreshedPartition = true;
            if (result.incomplete) {
              resyncIncomplete = true;
              failedResyncPaths.push(...result.failedPaths);
            } else {
              pulledPartitions.add(pid);
            }
            this.onResync?.({
              reason: "snapshot_required", partitionId: pid, newDatabaseEpoch: loopRes.newEpoch, ...result,
            });
          } else {
            epochReset = true;
            resyncReason = "epoch_changed";
            resyncPartitionId = pid;
            detectedNewEpoch = loopRes.newEpoch;
            // Durably persist retry intent BEFORE resetting local cache so a crash mid-resync never loses paths
            const seeded = await this.seedPendingResyncPaths(
              [...previouslyCachedPaths, ...ackedPaths],
              session.authGeneration,
            );
            if (!seeded.persisted || seeded.truncated) resyncIncomplete = true;
            this.assertSessionCurrent(session, "reconnect pull");
            await this.cache.resetForEpochChange(detectedNewEpoch, session.authGeneration);
            this.assertSessionCurrent(session, "reconnect pull");
            this.onEpochReset?.(detectedNewEpoch);
            break;
          }
        } catch (err) {
          this.assertSessionCurrent(session, "reconnect pull");
          if (err instanceof ZdbError && err.code === ErrorCode.CURSOR_EXPIRED) {
            epochReset = true;
            resyncReason = "cursor_expired";
            resyncPartitionId = pid;
            detectedNewEpoch = 0n;
            const seeded = await this.seedPendingResyncPaths(
              [...previouslyCachedPaths, ...ackedPaths],
              session.authGeneration,
            );
            if (!seeded.persisted || seeded.truncated) resyncIncomplete = true;
            this.assertSessionCurrent(session, "reconnect pull");
            await this.cache.resetForEpochChange(0n, session.authGeneration);
            this.assertSessionCurrent(session, "reconnect pull");
            this.onEpochReset?.(0n);
            break;
          }
          if (err instanceof ZdbError && err.code === ErrorCode.FORCE_RESYNC) {
            epochReset = true;
            resyncReason = "force_resync";
            resyncPartitionId = pid;
            detectedNewEpoch = 0n;
            const seeded = await this.seedPendingResyncPaths(
              [...previouslyCachedPaths, ...ackedPaths],
              session.authGeneration,
            );
            if (!seeded.persisted || seeded.truncated) resyncIncomplete = true;
            this.assertSessionCurrent(session, "reconnect pull");
            await this.cache.resetForEpochChange(0n, session.authGeneration);
            this.assertSessionCurrent(session, "reconnect pull");
            this.onEpochReset?.(0n);
            break;
          }
          throw err;
        }
      }

      // On CURSOR_EXPIRED / FORCE_RESYNC / epoch mismatch:
      // Perform a paginated snapshot resync using query (with pageCursor) to rebuild local state
      // and establish fresh (snapshotRevision, databaseEpoch) cursors, emit resync event,
      // and THEN resume incremental syncPull from each partition's fresh snapshotRevision
      // (never looping forever on syncPull(0n)!).
      if (epochReset) {
        pulledPartitions.clear();
        pulledEventsCount = 0;

        const resyncRes = await this.paginatedSnapshotResync(
          previouslyCoveredQueries,
          previouslyCachedPaths,
          ackedPaths,
          session,
        );
        this.assertSessionCurrent(session, "reconnect snapshot resync");
        failedResyncPaths = resyncRes.failedDescendantPaths;
        if (resyncRes.incomplete) resyncIncomplete = true;

        const freshEpoch = this.cache.getDatabaseEpoch();
        if (freshEpoch > 0n) {
          detectedNewEpoch = freshEpoch;
        }

        this.onResync?.({
          reason: resyncReason ?? "force_resync",
          partitionId: resyncPartitionId,
          newDatabaseEpoch: detectedNewEpoch,
          resyncedRecordsCount: resyncRes.resyncedRecordsCount,
          incomplete: resyncIncomplete || failedResyncPaths.length > 0,
          failedPaths: failedResyncPaths,
        });

        for (const pid of partitionsToSync) {
          this.assertSessionCurrent(session, "reconnect post-resync pull");
          const snapCp = this.cache.getPartitionCheckpoint(pid);
          // For CURSOR_EXPIRED, only resume incremental pull from a snapshot-established revision > 0n
          // (or skip partitions with no snapshot revision so we never re-trigger CURSOR_EXPIRED on 0n).
          if (resyncReason === "cursor_expired" && snapCp.revision === 0n) {
            pulledPartitions.add(pid);
            continue;
          }
          const expectedEpoch = detectedNewEpoch > 0n ? detectedNewEpoch : undefined;
          try {
            const loopRes = await this.pullPartitionLoop(pid, snapCp, expectedEpoch, session, pullFn, true);
            if (loopRes.outcome === "complete") {
              pulledPartitions.add(pid);
            } else {
              resyncIncomplete = true;
            }
            pulledEventsCount += loopRes.eventsCount;
            if (detectedNewEpoch === 0n && this.cache.getDatabaseEpoch() > 0n) {
              detectedNewEpoch = this.cache.getDatabaseEpoch();
            }
          } catch (err) {
            this.assertSessionCurrent(session, "reconnect post-resync pull");
            if (err instanceof ZdbError && err.code === ErrorCode.CURSOR_EXPIRED) {
              // Snapshot already rebuilt local state; avoid infinite CURSOR_EXPIRED loop
              pulledPartitions.add(pid);
              continue;
            }
            throw err;
          }
        }

        await this.reattachRemoteSubscriptions(session);
      } else {
        // Retry any previously failed descendant resync paths retained from an earlier incomplete resync
        if (this.pendingResyncPaths.size > 0) {
          const retryRes = await this.retryPendingResyncPaths(session);
          this.assertSessionCurrent(session, "reconnect pending resync retry");
          failedResyncPaths.push(...retryRes.failedDescendantPaths);
          if (retryRes.incomplete) resyncIncomplete = true;
        }
        // Re-attach any WebSocket subscriptions that were paused while offline
        await this.reattachRemoteSubscriptions(session);
      }
    } else {
      if (this.pendingResyncPaths.size > 0) {
        const retryRes = await this.retryPendingResyncPaths(session);
        this.assertSessionCurrent(session, "reconnect pending resync retry");
        failedResyncPaths = retryRes.failedDescendantPaths;
        if (retryRes.incomplete) resyncIncomplete = true;
      }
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
      resynced: epochReset || refreshedPartition,
      incomplete: resyncIncomplete || failedResyncPaths.length > 0,
      failedPaths: failedResyncPaths,
      newDatabaseEpoch: this.cache.getDatabaseEpoch(),
      identityReset,
    };
  }

  private async pullPartitionLoop(
    partitionId: string,
    startCheckpoint: PartitionJournalCheckpoint,
    expectedEpoch: bigint | undefined,
    session: CapturedOfflineSession,
    pullFn: NonNullable<OfflineTransport["pullChanges"]>,
    afterSnapshot = false,
  ): Promise<{
    eventsCount: number;
    outcome: "complete" | "incomplete" | "epoch_changed" | "snapshot_required";
    newEpoch: bigint;
  }> {
    let curRev = startCheckpoint.revision;
    let curOrdinal: number | undefined = startCheckpoint.ordinal ?? undefined;
    let eventsCount = 0;
    let pages = 0;
    let complete = false;

    while (pages < this.maxSyncPullPages) {
      pages += 1;
      this.assertSessionCurrent(session, "reconnect pull");
      const pullResp = await pullFn(partitionId, curRev, expectedEpoch, curOrdinal);
      this.assertSessionCurrent(session, "reconnect pull");

      const prevEpoch = this.cache.getDatabaseEpoch();
      if (prevEpoch !== 0n && pullResp.databaseEpoch !== prevEpoch) {
        return {
          eventsCount,
          outcome: "epoch_changed",
          newEpoch: pullResp.databaseEpoch,
        };
      }

      if (pullResp.snapshotRequired) {
        // A follow-up pull after a full reset can be masked again. The
        // snapshot has already established the current authorized view.
        return {
          eventsCount,
          outcome: afterSnapshot ? "complete" : "snapshot_required",
          newEpoch: pullResp.databaseEpoch,
        };
      }

      for (const ev of pullResp.events) {
        this.assertSessionCurrent(session, "reconnect pull");
        await this.acknowledgeCommittedMutationEvent(ev, session);
      }

      const pageRes = await this.cache.applySyncPullPage(
        partitionId,
        pullResp,
        session.authGeneration,
      );
      this.assertSessionCurrent(session, "reconnect pull");
      if (pageRes.epochReset) {
        return {
          eventsCount,
          outcome: "epoch_changed",
          newEpoch: pullResp.databaseEpoch,
        };
      }
      eventsCount += pullResp.events.length;

      if (!pullResp.hasMore) {
        complete = true;
        break;
      }

      const nextRev = pageRes.nextCheckpoint.revision;
      const nextOrd = pageRes.nextCheckpoint.ordinal ?? undefined;

      // Safety progress guard against buggy servers returning hasMore=true without advancing cursor
      if (nextRev < curRev ||
          (nextRev === curRev && (nextOrd ?? 0xffffffff) <= (curOrdinal ?? 0xffffffff))) {
        break;
      }
      curRev = nextRev;
      curOrdinal = nextOrd;
    }

    return {
      eventsCount,
      outcome: complete ? "complete" : "incomplete",
      newEpoch: this.cache.getDatabaseEpoch(),
    };
  }

  private async resolveOutboxConflict(
    entry: OutboxEntry,
    initialCode: ErrorCode,
    initialMessage: string,
    transport: OfflineTransport,
    session: CapturedOfflineSession,
  ): Promise<OutboxConflictOutcome> {
    if (!this.onConflict) return { action: "reject" };

    const resolved = this.boundaries.resolve(entry.path);
    const boundaryPath = resolved?.boundaryPath ?? entry.path;
    const maxConflictRetries = 3;
    let curEntry = entry;
    let curCode = initialCode;
    let curMessage = initialMessage;

    for (let attempt = 0; attempt < maxConflictRetries; attempt++) {
      this.assertSessionCurrent(session, "conflict resolution");

      let serverRecord: RecordEnvelope | undefined;
      let serverValue: ZdbValue = ABSENT;
      try {
        const resp = await transport.executeQuery({ path: boundaryPath, exactGet: true });
        this.assertSessionCurrent(session, "conflict resolution");
        await this.cache.applyQueryResponse({ path: boundaryPath, exactGet: true }, resp, session.authGeneration);
        if (resp.items.length > 0 && !resp.items[0].deleted) {
          serverRecord = resp.items[0];
          serverValue = serverRecord.payload;
        }
      } catch {
        const cached = this.cache.getRecord(boundaryPath);
        if (cached && !cached.deleted) {
          serverRecord = cached;
          serverValue = cached.payload;
        }
      }

      const localRec = this.mirror.getRecordSync(boundaryPath);
      const localValue: ZdbValue =
        localRec && !localRec.deleted ? localRec.payload : curEntry.payload;

      let chosen: ConflictResolution | undefined;
      const retryWith: ConflictContext["retryWith"] = (nextPayload, opts) => {
        const res: ConflictResolution = {
          action: "retry",
          payload: nextPayload,
          op: opts?.op,
          recordGeneration: opts?.recordGeneration,
          casExpectedRevision: opts?.casExpectedRevision,
          casExpectedGeneration: opts?.casExpectedGeneration,
        };
        chosen = res;
        return res;
      };
      const discard: ConflictContext["discard"] = () => {
        const res: ConflictResolution = { action: "discard" };
        chosen = res;
        return res;
      };

      const returned = await this.onConflict({
        mutation: curEntry,
        code: curCode,
        message: curMessage,
        localValue,
        serverValue,
        serverRecord,
        retryWith,
        discard,
      });
      this.assertSessionCurrent(session, "conflict resolution");

      const decision = returned ?? chosen;
      if (!decision) {
        return { action: "reject" };
      }
      if (decision.action === "discard") {
        return { action: "discarded" };
      }

      const nextOp = decision.op ?? curEntry.op;
      const nextMutationId = this.nextMutationId();
      const nextGen =
        decision.recordGeneration !== undefined
          ? decision.recordGeneration
          : curEntry.recordGeneration !== null && curEntry.recordGeneration !== undefined
            ? (serverRecord?.generation ?? null)
            : curEntry.recordGeneration;
      const nextCasRev =
        decision.casExpectedRevision !== undefined
          ? decision.casExpectedRevision
          : nextOp === MutationOp.COMPARE_AND_SET
            ? (serverRecord?.revision ?? curEntry.casExpectedRevision)
            : curEntry.casExpectedRevision;
      const nextCasGen =
        decision.casExpectedGeneration !== undefined
          ? decision.casExpectedGeneration
          : nextOp === MutationOp.COMPARE_AND_SET
            ? (serverRecord?.generation ?? curEntry.casExpectedGeneration)
            : curEntry.casExpectedGeneration;

      const retryEnv: MutationEnvelope = {
        clientId: curEntry.clientId,
        mutationId: nextMutationId,
        baseRevision: serverRecord?.revision ?? curEntry.baseRevision,
        recordGeneration: nextGen,
        op: nextOp,
        path: curEntry.path,
        payload: decision.payload,
        casExpectedRevision: nextCasRev,
        casExpectedGeneration: nextCasGen,
      };

      try {
        const receipt = await transport.executeMutate(retryEnv);
        this.assertSessionCurrent(session, "conflict resolution");
        if (receipt.status === ErrorCode.OK) {
          return {
            action: "resolved",
            receipt,
            resolvedEntry: {
              ...curEntry,
              mutationId: nextMutationId,
              op: nextOp,
              payload: decision.payload ?? ABSENT,
              recordGeneration: nextGen ?? null,
              casExpectedRevision: nextCasRev,
              casExpectedGeneration: nextCasGen,
            },
          };
        }
        if (isConflictErrorCode(receipt.status)) {
          curEntry = {
            ...curEntry,
            mutationId: nextMutationId,
            op: nextOp,
            payload: decision.payload ?? ABSENT,
            recordGeneration: nextGen ?? null,
            casExpectedRevision: nextCasRev,
            casExpectedGeneration: nextCasGen,
          };
          curCode = receipt.status;
          curMessage = `Conflict retry rejected with code ${receipt.status}`;
          continue;
        }
        return { action: "reject" };
      } catch (err) {
        this.assertSessionCurrent(session, "conflict resolution");
        if (err instanceof ZdbError && isConflictErrorCode(err.code)) {
          curEntry = {
            ...curEntry,
            mutationId: nextMutationId,
            op: nextOp,
            payload: decision.payload ?? ABSENT,
            recordGeneration: nextGen ?? null,
            casExpectedRevision: nextCasRev,
            casExpectedGeneration: nextCasGen,
          };
          curCode = err.code;
          curMessage = err.message;
          continue;
        }
        throw err;
      }
    }

    return { action: "reject" };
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

  /** Refresh only the affected partition. An empty restricted pull is
   * indistinguishable from an idle journal, even for a healthy connection. */
  private async refreshMaskedPartition(
    id: string,
    epoch: bigint,
    session: CapturedOfflineSession,
  ): Promise<{ resyncedRecordsCount: number; incomplete: boolean; failedPaths: string[] }> {
    const seed = this.cache.preparePartitionRefresh(id, session.authGeneration);
    const paths = new Set(seed.paths);
    const queries = new Map<string, QueryRequest>();
    const rows = new Map<string, RecordEnvelope>();
    const scopes: RefreshedScope[] = [];
    const fail = (path: string) => ({ resyncedRecordsCount: 0, incomplete: true, failedPaths: [path] });
    if (!this.transport) return fail(id);

    for (const handle of this.activeWatches.values()) {
      const req = handle.request;
      if (handle.exactGet) {
        const target = this.boundaries.resolve(req.path);
        if (target?.partitionId === id) paths.add(target.boundaryPath);
      } else if (!req.collectionGroup && req.pageCursor?.queryHash !== 0n &&
                 this.boundaries.resolveCollectionPartition(req.path) === id) {
        const scope = { ...req, pageCursor: undefined, projection: undefined, includeRefs: undefined };
        queries.set(canonicalQueryKey(scope), scope);
      }
    }
    for (const cov of seed.coverage) {
      if (cov.exactGet) {
        paths.add(this.boundaries.resolve(cov.path)?.boundaryPath ?? cov.path);
      } else {
        const { shallow, depth } = this.resolveCoverageDepth(cov);
        const scope = cov.request ?? { path: cov.path, shallow, depth };
        // Do not broaden an old filtered or ranked query into a full scan.
        if (scope.path === cov.path && canonicalQueryKey(scope) === cov.queryKey &&
            !scope.collectionGroup && !scope.pageCursor && !scope.countOnly) {
          queries.set(cov.queryKey, scope);
        }
      }
    }

    // Query collections first. Any cached path missing from the result
    // (including children of shallow queries) still needs its own exact get.
    const requests = function* () {
      yield* queries.values();
      for (const path of paths) {
        if (!rows.has(path)) yield { path, exactGet: true } as QueryRequest;
      }
    };
    for (const root of requests()) {
      let cursor: PageCursor | undefined;
      let snapshot: bigint | undefined;
      const collected: string[] = [];
      for (let page = 0; ; page++) {
        if (page >= this.maxSyncPullPages) return fail(root.path);
        this.assertSessionCurrent(session, "partition refresh");
        let result: QueryResponse;
        try {
          result = await this.transport.executeQuery({ ...root, pageCursor: cursor });
        } catch (err) {
          this.assertSessionCurrent(session, "partition refresh");
          if (err instanceof ZdbError && err.code === ErrorCode.PERMISSION_DENIED) {
            // An explicit denial invalidates this partition's cached view.
            await seed.publish(new Map(), [], epoch);
            throw err;
          }
          if (!root.exactGet || !(err instanceof ZdbError) || !isPermanentResyncEvictionCode(err.code)) {
            return fail(root.path);
          }
          break;
        }
        this.assertSessionCurrent(session, "partition refresh");
        if (result.databaseEpoch !== epoch ||
            (snapshot !== undefined && result.snapshotRevision !== snapshot)) return fail(root.path);
        snapshot = result.snapshotRevision;
        for (const row of result.items) {
          if (row.partitionId !== id || (root.exactGet && row.path !== root.path)) return fail(root.path);
          if ((rows.get(row.path)?.revision ?? 0n) <= row.revision) rows.set(row.path, row);
          collected.push(row.path);
        }
        const next = result.nextPageCursor;
        if (!next) {
          scopes.push({ request: root, revision: snapshot, paths: collected });
          break;
        }
        if (root.exactGet || !next.queryHash || next.databaseEpoch !== epoch ||
            next.snapshotRevision !== snapshot ||
            (cursor && (cursor.queryHash !== next.queryHash || next.lastPath === cursor.lastPath))) {
          return fail(root.path);
        }
        cursor = next;
      }
    }
    this.assertSessionCurrent(session, "partition refresh");
    if (!await seed.publish(rows, scopes, epoch)) return fail(id);
    return { resyncedRecordsCount: rows.size, incomplete: false, failedPaths: [] };
  }

  private async executePaginatedSnapshotQuery(
    baseReq: QueryRequest,
    session: CapturedOfflineSession,
    partitionIdHint?: string,
  ): Promise<{ count: number; completed: boolean; writtenPaths: string[] }> {
    if (!this.transport) return { count: 0, completed: false, writtenPaths: [] };
    let pageCursor: PageCursor | undefined = undefined;
    let pages = 0;
    let totalItems = 0;
    const collectedPaths: string[] = [];
    let highestSnapRev = 0n;
    let snapEpoch = 0n;
    let resolvedPid =
      partitionIdHint ??
      (baseReq.exactGet
        ? this.boundaries.resolve(baseReq.path)?.partitionId
        : this.boundaries.resolveCollectionPartition(baseReq.path)) ??
      "";

    while (pages < this.maxSyncPullPages) {
      pages += 1;
      if (!this.isSessionCurrent(session)) {
        return { count: totalItems, completed: false, writtenPaths: collectedPaths };
      }
      const pageReq: QueryRequest = pageCursor ? { ...baseReq, pageCursor } : { ...baseReq, pageCursor: undefined };
      assertOnlinePageCursorAllowed(pageReq);
      const resp = await this.transport.executeQuery(pageReq);
      if (!this.isSessionCurrent(session)) {
        return { count: totalItems, completed: false, writtenPaths: collectedPaths };
      }

      const isProjected = Boolean(baseReq.projection && baseReq.projection.length > 0);
      await this.cache.applyQueryResponse(pageReq, resp, session.authGeneration);
      totalItems += resp.items.length;
      if (!isProjected) {
        for (const it of resp.items) {
          collectedPaths.push(it.path);
          if (!resolvedPid && it.partitionId) resolvedPid = it.partitionId;
        }
      }
      if (resp.snapshotRevision > highestSnapRev) highestSnapRev = resp.snapshotRevision;
      if (resp.databaseEpoch > 0n) snapEpoch = resp.databaseEpoch;

      if (!resp.nextPageCursor) {
        if (isProjected) {
          return { count: totalItems, completed: false, writtenPaths: [] };
        }
        if (!resolvedPid) {
          const segs = baseReq.path.split("/").filter(Boolean);
          if (segs.length > 0) resolvedPid = segs[0];
        }
        await this.cache.markQueryCoverageComplete(
          baseReq,
          highestSnapRev,
          snapEpoch,
          collectedPaths,
          resolvedPid,
          session.authGeneration,
        );
        return { count: totalItems, completed: true, writtenPaths: collectedPaths };
      }
      pageCursor = resp.nextPageCursor;
    }

    return { count: totalItems, completed: false, writtenPaths: collectedPaths };
  }

  private resolveCoverageDepth(cov: QueryCoverageEntry): { shallow: boolean; depth: number | undefined } {
    if (cov.shallow !== undefined || cov.depth !== undefined) {
      return { shallow: Boolean(cov.shallow), depth: cov.depth };
    }
    try {
      const parsed = JSON.parse(cov.queryKey) as { shallow?: unknown; depth?: unknown };
      return {
        shallow: parsed.shallow === true,
        depth: typeof parsed.depth === "number" ? parsed.depth : undefined,
      };
    } catch {
      return { shallow: false, depth: undefined };
    }
  }

  private isFullDepthUnfilteredCollectionQuery(req: QueryRequest): boolean {
    return (
      !req.exactGet &&
      !req.shallow &&
      req.depth === undefined &&
      !req.countOnly &&
      !(req.filters && req.filters.length > 0) &&
      !(req.orGroups && req.orGroups.length > 0) &&
      req.fulltext === undefined &&
      req.limit === undefined &&
      !(req.projection && req.projection.length > 0)
    );
  }

  private async fetchExactPathWithRetries(
    targetPath: string,
    session: CapturedOfflineSession,
    maxAttempts = 2,
  ): Promise<{ ok: boolean; count: number; permanentlyEvicted: boolean }> {
    const req: QueryRequest = { path: targetPath, exactGet: true };
    const attempts = Math.max(1, maxAttempts);
    for (let attempt = 0; attempt < attempts; attempt++) {
      if (!this.isSessionCurrent(session)) {
        return { ok: false, count: 0, permanentlyEvicted: false };
      }
      try {
        const res = await this.executePaginatedSnapshotQuery(req, session);
        return { ok: res.completed, count: res.count, permanentlyEvicted: false };
      } catch (err) {
        if (!this.isSessionCurrent(session)) {
          return { ok: false, count: 0, permanentlyEvicted: false };
        }
        if (err instanceof ZdbError && isPermanentResyncEvictionCode(err.code)) {
          await this.evictPathFromLocalCache(targetPath, session).catch(() => {});
          this.pendingResyncPaths.delete(targetPath);
          return { ok: false, count: 0, permanentlyEvicted: true };
        }
        if (err instanceof ZdbError && isPermanentRejectionCode(err.code)) {
          break;
        }
      }
    }
    return { ok: false, count: 0, permanentlyEvicted: false };
  }

  private async retryPendingResyncPaths(
    session: CapturedOfflineSession,
  ): Promise<{ resyncedRecordsCount: number; failedDescendantPaths: string[]; incomplete: boolean }> {
    if (!this.isOnline() || !this.transport || !this.isSessionCurrent(session)) {
      const failed = Array.from(this.pendingResyncPaths);
      return {
        resyncedRecordsCount: 0,
        failedDescendantPaths: failed,
        incomplete: failed.length > 0,
      };
    }
    let resyncedRecordsCount = 0;
    const failedDescendantPaths: string[] = [];
    for (const pendingPath of Array.from(this.pendingResyncPaths)) {
      if (!this.isSessionCurrent(session)) {
        failedDescendantPaths.push(pendingPath);
        continue;
      }
      if (this.cache.getRecord(pendingPath)) {
        // Verify record is durably persisted in storage with matching owner identity before dropping pending resync intent
        const durablyStored = await this.cache.hasDurableRecord(pendingPath);
        if (durablyStored) {
          this.pendingResyncPaths.delete(pendingPath);
          continue;
        }
      }
      const res = await this.fetchExactPathWithRetries(pendingPath, session, 2);
      resyncedRecordsCount += res.count;
      if (res.ok || res.permanentlyEvicted) {
        this.pendingResyncPaths.delete(pendingPath);
      } else {
        failedDescendantPaths.push(pendingPath);
      }
    }
    let persisted = true;
    if (this.isSessionCurrent(session)) {
      persisted = await this.persistPendingResyncPaths(session.authGeneration);
    }
    return {
      resyncedRecordsCount,
      failedDescendantPaths,
      incomplete: failedDescendantPaths.length > 0 || !persisted,
    };
  }

  private async paginatedSnapshotResync(
    previouslyCoveredQueries: ReturnType<NormalizedRecordCache["listCoveredQueries"]>,
    previouslyCachedPaths: readonly string[],
    ackedPaths: Set<string>,
    session: CapturedOfflineSession,
  ): Promise<{ resyncedRecordsCount: number; failedDescendantPaths: string[]; incomplete: boolean }> {
    if (!this.isOnline() || !this.transport || !this.isSessionCurrent(session)) {
      let persisted = true;
      let truncated = false;
      if (this.isSessionCurrent(session)) {
        const seeded = await this.seedPendingResyncPaths(
          [...previouslyCachedPaths, ...ackedPaths],
          session.authGeneration,
        );
        persisted = seeded.persisted;
        truncated = seeded.truncated;
      }
      const failed = Array.from(this.pendingResyncPaths);
      return {
        resyncedRecordsCount: 0,
        failedDescendantPaths: failed,
        incomplete:
          failed.length > 0 ||
          !persisted ||
          truncated ||
          previouslyCoveredQueries.length > 0 ||
          previouslyCachedPaths.length > 0 ||
          ackedPaths.size > 0,
      };
    }
    const fetchedQueries = new Set<string>();
    const attemptedExactPaths = new Set<string>();
    const succeededExactPaths = new Set<string>();
    const durablyWrittenPaths = new Set<string>();
    const permanentlyEvictedPaths = new Set<string>();
    const failedSet = new Set<string>();
    // Only non-shallow, full-depth, unfiltered collection queries cover nested descendants.
    const coveredCollectionPrefixes = new Set<string>();
    let totalResynced = 0;
    let truncated = false;

    for (const handle of this.activeWatches.values()) {
      if (!this.isSessionCurrent(session)) {
        return {
          resyncedRecordsCount: totalResynced,
          failedDescendantPaths: Array.from(failedSet),
          incomplete: true,
        };
      }
      // Strip projection during durable CURSOR_EXPIRED cache resync so full records are durably cached.
      const resyncReq: QueryRequest =
        handle.request.projection && handle.request.projection.length > 0
          ? { ...handle.request, projection: undefined, pageCursor: undefined }
          : { ...handle.request, pageCursor: undefined };
      const key = canonicalQueryKey(resyncReq);
      if (fetchedQueries.has(key)) continue;
      fetchedQueries.add(key);
      try {
        const res = await this.executePaginatedSnapshotQuery(resyncReq, session);
        totalResynced += res.count;
        for (const p of res.writtenPaths) {
          durablyWrittenPaths.add(p);
          this.pendingResyncPaths.delete(p);
        }
        if (res.completed) {
          if (resyncReq.exactGet) {
            succeededExactPaths.add(resyncReq.path);
            this.pendingResyncPaths.delete(resyncReq.path);
          } else if (this.isFullDepthUnfilteredCollectionQuery(resyncReq)) {
            coveredCollectionPrefixes.add(resyncReq.path);
          }
        } else {
          if (resyncReq.exactGet) {
            attemptedExactPaths.add(resyncReq.path);
          } else {
            failedSet.add(resyncReq.path);
          }
        }
      } catch (err) {
        if (handle.request.exactGet) {
          if (err instanceof ZdbError && isPermanentResyncEvictionCode(err.code)) {
            await this.evictPathFromLocalCache(handle.request.path, session).catch(() => {});
            this.pendingResyncPaths.delete(handle.request.path);
            permanentlyEvictedPaths.add(handle.request.path);
          } else {
            attemptedExactPaths.add(handle.request.path);
          }
        } else {
          failedSet.add(handle.request.path);
        }
      }
    }

    for (const cov of previouslyCoveredQueries) {
      if (!this.isSessionCurrent(session)) {
        return {
          resyncedRecordsCount: totalResynced,
          failedDescendantPaths: Array.from(failedSet),
          incomplete: true,
        };
      }
      const { shallow, depth } = this.resolveCoverageDepth(cov);
      const req: QueryRequest = cov.exactGet
        ? { path: cov.path, exactGet: true }
        : {
            path: cov.path,
            exactGet: false,
            ...(shallow ? { shallow: true } : {}),
            ...(depth !== undefined ? { depth } : {}),
          };
      const key = canonicalQueryKey({ ...req, pageCursor: undefined });
      if (fetchedQueries.has(key)) continue;
      fetchedQueries.add(key);
      try {
        const res = await this.executePaginatedSnapshotQuery(req, session, cov.partitionId);
        totalResynced += res.count;
        for (const p of res.writtenPaths) {
          durablyWrittenPaths.add(p);
          this.pendingResyncPaths.delete(p);
        }
        if (res.completed) {
          if (req.exactGet) {
            succeededExactPaths.add(req.path);
            this.pendingResyncPaths.delete(req.path);
          } else if (this.isFullDepthUnfilteredCollectionQuery(req)) {
            coveredCollectionPrefixes.add(req.path);
          }
        } else {
          if (req.exactGet) {
            attemptedExactPaths.add(req.path);
          } else {
            failedSet.add(req.path);
          }
        }
      } catch (err) {
        if (req.exactGet) {
          if (err instanceof ZdbError && isPermanentResyncEvictionCode(err.code)) {
            await this.evictPathFromLocalCache(req.path, session).catch(() => {});
            this.pendingResyncPaths.delete(req.path);
            permanentlyEvictedPaths.add(req.path);
          } else {
            attemptedExactPaths.add(req.path);
          }
        } else {
          failedSet.add(req.path);
        }
      }
    }

    for (const bpath of ackedPaths) {
      if (!this.isSessionCurrent(session)) {
        return {
          resyncedRecordsCount: totalResynced,
          failedDescendantPaths: Array.from(failedSet),
          incomplete: true,
        };
      }
      if (permanentlyEvictedPaths.has(bpath)) {
        this.pendingResyncPaths.delete(bpath);
        continue;
      }
      if (durablyWrittenPaths.has(bpath) || succeededExactPaths.has(bpath)) {
        this.pendingResyncPaths.delete(bpath);
        continue;
      }
      const maxAttempts = attemptedExactPaths.has(bpath) ? 1 : 2;
      const res = await this.fetchExactPathWithRetries(bpath, session, maxAttempts);
      totalResynced += res.count;
      if (res.ok) {
        succeededExactPaths.add(bpath);
        this.pendingResyncPaths.delete(bpath);
      } else if (res.permanentlyEvicted) {
        permanentlyEvictedPaths.add(bpath);
        this.pendingResyncPaths.delete(bpath);
      } else {
        failedSet.add(bpath);
        if (!this.addPendingResyncPath(bpath)) {
          truncated = true;
        }
      }
    }

    // Also resync any previously cached individual records (including nested descendants under
    // shallow or depth-limited parent queries) and any previously failed paths retained in
    // `pendingResyncPaths`, unless already covered by a full-depth collection resync.
    const candidatePaths = new Set<string>(previouslyCachedPaths);
    for (const pendingPath of this.pendingResyncPaths) {
      candidatePaths.add(pendingPath);
    }
    for (const attemptedPath of attemptedExactPaths) {
      candidatePaths.add(attemptedPath);
    }
    for (const cachedPath of candidatePaths) {
      if (!this.isSessionCurrent(session)) {
        return {
          resyncedRecordsCount: totalResynced,
          failedDescendantPaths: Array.from(failedSet),
          incomplete: true,
        };
      }
      if (permanentlyEvictedPaths.has(cachedPath)) {
        this.pendingResyncPaths.delete(cachedPath);
        continue;
      }
      if (durablyWrittenPaths.has(cachedPath) || succeededExactPaths.has(cachedPath)) {
        this.pendingResyncPaths.delete(cachedPath);
        continue;
      }
      let coveredByCollection = false;
      for (const col of coveredCollectionPrefixes) {
        const normCol = col.length > 1 && col.endsWith("/") ? col.slice(0, -1) : col;
        if (normCol === "/" || cachedPath === normCol || cachedPath.startsWith(normCol + "/")) {
          coveredByCollection = true;
          break;
        }
      }
      if (coveredByCollection) {
        this.pendingResyncPaths.delete(cachedPath);
        continue;
      }
      if (failedSet.has(cachedPath)) continue;
      const maxAttempts = attemptedExactPaths.has(cachedPath) ? 1 : 2;
      const res = await this.fetchExactPathWithRetries(cachedPath, session, maxAttempts);
      totalResynced += res.count;
      if (res.ok) {
        succeededExactPaths.add(cachedPath);
        this.pendingResyncPaths.delete(cachedPath);
      } else if (res.permanentlyEvicted) {
        permanentlyEvictedPaths.add(cachedPath);
        this.pendingResyncPaths.delete(cachedPath);
      } else {
        failedSet.add(cachedPath);
        if (!this.addPendingResyncPath(cachedPath)) {
          truncated = true;
        }
      }
    }

    let persisted = true;
    if (this.isSessionCurrent(session)) {
      persisted = await this.persistPendingResyncPaths(session.authGeneration);
    }

    return {
      resyncedRecordsCount: totalResynced,
      failedDescendantPaths: Array.from(failedSet),
      incomplete: failedSet.size > 0 || !persisted || truncated,
    };
  }

  private async resyncWatchedQueries(session: CapturedOfflineSession): Promise<void> {
    const resyncRes = await this.paginatedSnapshotResync([], [], new Set(), session);
    if (!this.isSessionCurrent(session)) return;
    this.onResync?.({
      reason: "subscription_resync",
      newDatabaseEpoch: this.cache.getDatabaseEpoch(),
      resyncedRecordsCount: resyncRes.resyncedRecordsCount,
      incomplete: resyncRes.incomplete || resyncRes.failedDescendantPaths.length > 0,
      failedPaths: resyncRes.failedDescendantPaths,
    });
    await this.reattachRemoteSubscriptions(session);
  }

  private buildSubscribeQuerySpec(req: QueryRequest): SubscribeQuerySpec | undefined {
    const spec: SubscribeQuerySpec = {
      filters: req.filters && req.filters.length > 0 ? req.filters : undefined,
      orGroups: req.orGroups && req.orGroups.length > 0 ? req.orGroups : undefined,
      orderBy: req.orderBy && req.orderBy.length > 0 ? req.orderBy : undefined,
      limit: req.limit,
      fulltext: req.fulltext,
      countOnly: req.countOnly ? true : undefined,
    };
    return hasSubscribeQuerySpec(spec) ? spec : undefined;
  }

  private applyWatchExitFilter(
    handle: ActiveWatchHandle,
    env: ResultEnvelope<ZdbValue | RecordEnvelope[]>,
  ): ResultEnvelope<ZdbValue | RecordEnvelope[]> {
    if (handle.exitedPaths.size === 0) return env;
    if (handle.exactGet) {
      const resolved = this.boundaries.resolve(handle.request.path);
      const targetPath = resolved?.boundaryPath ?? handle.request.path;
      const exitRev = handle.exitedPaths.get(targetPath);
      if (exitRev !== undefined && env.revision <= exitRev) {
        return { ...env, data: ABSENT };
      }
      return env;
    }
    if (Array.isArray(env.data)) {
      const filtered = env.data.filter((rec) => {
        const exitRev = handle.exitedPaths.get(rec.path);
        return exitRev === undefined || rec.revision > exitRev;
      });
      if (filtered.length !== env.data.length) {
        return { ...env, data: filtered };
      }
    }
    return env;
  }

  private async requerySingleWatch(
    handle: ActiveWatchHandle,
    session: CapturedOfflineSession,
  ): Promise<void> {
    if (!this.isOnline() || !this.transport || !this.isSessionCurrent(session) || !this.activeWatches.has(handle.id)) {
      return;
    }
    assertOnlinePageCursorAllowed(handle.request);
    const resp = await this.transport.executeQuery(handle.request);
    if (!this.isSessionCurrent(session) || !this.activeWatches.has(handle.id)) {
      return;
    }
    handle.exitedPaths.clear();
    await this.cache.applyQueryResponse(handle.request, resp, session.authGeneration);
    if (!this.isSessionCurrent(session) || !this.activeWatches.has(handle.id)) {
      return;
    }
    this.mirror.reconcile(this.outbox.getPending());
    const isProjected = Boolean(handle.request.projection && handle.request.projection.length > 0);
    const pending = this.mirror.hasPendingWriteAt(handle.request.path, handle.exactGet);
    if (!pending || isProjected) {
      if (handle.exactGet) {
        const val: ZdbValue = resp.items.length > 0 ? resp.items[0].payload : ABSENT;
        handle.callback({
          data: val,
          source: "server",
          complete: true,
          pendingWrites: false,
          revision: resp.snapshotRevision,
          databaseEpoch: resp.databaseEpoch,
          includedRefs: resp.includedRefs,
        });
      } else {
        handle.callback({
          data: resp.items,
          source: "server",
          complete: resp.nextPageCursor === null,
          pendingWrites: false,
          revision: resp.snapshotRevision,
          databaseEpoch: resp.databaseEpoch,
          nextPageCursor: resp.nextPageCursor ?? undefined,
          includedRefs: resp.includedRefs,
        });
      }
    } else {
      const evaluated = this.mirror.evaluateSubscription(
        handle.request,
        handle.exactGet,
        "server",
        resp.snapshotRevision,
      );
      handle.callback(this.applyWatchExitFilter(handle, evaluated));
    }
  }

  private async applyWatchDeltas(
    handle: ActiveWatchHandle,
    deltas: readonly ChangeEvent[],
    session: CapturedOfflineSession,
  ): Promise<{ invalidated: boolean; touchedSharedCache: boolean }> {
    let invalidated = false;
    let touchedSharedCache = false;
    for (const d of deltas) {
      if (!this.isSessionCurrent(session)) return { invalidated, touchedSharedCache };
      if (d.op === ChangeOp.VIEW_INVALIDATE) {
        invalidated = true;
        continue;
      }
      if (d.op === ChangeOp.VIEW_EXIT) {
        // Remove record from THIS filtered watch view only; NEVER tombstone/delete in shared offline cache!
        handle.exitedPaths.set(d.recordPath, d.revision);
        if (d.afterOrDelta !== ABSENT) {
          await this.cache.applyChangeEvent(d, undefined, session.authGeneration);
          touchedSharedCache = true;
        }
        continue;
      }
      handle.exitedPaths.delete(d.recordPath);
      await this.acknowledgeCommittedMutationEvent(d, session);
      await this.cache.applyChangeEvent(d, undefined, session.authGeneration);
      touchedSharedCache = true;
    }
    return { invalidated, touchedSharedCache };
  }

  private async reattachRemoteSubscriptions(session: CapturedOfflineSession): Promise<void> {
    if (!this.isOnline() || !this.transport?.subscribe || !this.isSessionCurrent(session)) return;
    for (const handle of this.activeWatches.values()) {
      if (!this.isSessionCurrent(session)) return;
      if (handle.unsubscribeRemote) continue;
      try {
        assertOnlinePageCursorAllowed(handle.request);
        const querySpec = this.buildSubscribeQuerySpec(handle.request);
        const { ack, unsubscribe } = await this.transport.subscribe(
          handle.request.path,
          handle.kind,
          (ev) => this.handleRemoteWatchEvent(handle, ev, session),
          handle.cursor,
          querySpec,
        );
        if (!this.isSessionCurrent(session) || !this.activeWatches.has(handle.id)) {
          void unsubscribe().catch(() => {});
          return;
        }
        handle.cursor = ack.cursor;
        handle.unsubscribeRemote = unsubscribe;
        if (ack.snapshot.length > 0) {
          handle.exitedPaths.clear();
          await this.cache.putRecords(ack.snapshot, session.authGeneration);
        }
        const { invalidated } = await this.applyWatchDeltas(handle, ack.deltas, session);
        if (invalidated) {
          await this.requerySingleWatch(handle, session);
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
          handle.exitedPaths.clear();
          if (ev.snapshot && ev.snapshot.length > 0) {
            await this.cache.putRecords(ev.snapshot, session.authGeneration);
          }
          if (ev.deltas && ev.deltas.length > 0) {
            const { invalidated } = await this.applyWatchDeltas(handle, ev.deltas, session);
            if (invalidated) {
              await this.requerySingleWatch(handle, session);
              return;
            }
          }
        } else if (ev.type === "delta" && ev.deltas) {
          const { invalidated, touchedSharedCache } = await this.applyWatchDeltas(handle, ev.deltas, session);
          if (invalidated) {
            // Targeted re-query for THIS subscription ONLY — NEVER reset database_epoch!
            await this.requerySingleWatch(handle, session);
            return;
          }
          if (!this.isSessionCurrent(session)) return;
          if (!touchedSharedCache) {
            // Pure VIEW_EXIT with ABSENT payload: only re-emit THIS filtered watch view
            const evaluated = this.mirror.evaluateSubscription(handle.request, handle.exactGet, "server");
            handle.callback(this.applyWatchExitFilter(handle, evaluated));
            return;
          }
        } else if (ev.type === "resync") {
          const cachedPaths = this.cache
            .getAllRecords()
            .filter((r) => !r.deleted)
            .map((r) => r.path);
          await this.seedPendingResyncPaths(cachedPaths, session.authGeneration);
          if (!this.isSessionCurrent(session)) return;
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
    if (request.hybrid !== undefined) {
      throw new ZdbError(ErrorCode.INVALID_ARGUMENT, "watch() is not supported on hybrid queries");
    }
    if (request.vector !== undefined) {
      throw new ZdbError(ErrorCode.INVALID_ARGUMENT, "watch() is not supported on vector queries");
    }
    if (request.aggregate !== undefined) {
      throw new ZdbError(ErrorCode.INVALID_ARGUMENT, "watch() is not supported on aggregate queries");
    }
    if (request.collectionGroup !== undefined) {
      throw new ZdbError(ErrorCode.INVALID_ARGUMENT, "watch() is not supported on collectionGroup queries");
    }
    if (request.geo !== undefined) {
      throw new ZdbError(ErrorCode.INVALID_ARGUMENT, "watch() is not supported on geo queries");
    }
    await this.ensureInit();
    if (this.isOnline() && this.transport) {
      assertOnlinePageCursorAllowed(request);
    }
    const watchId = this.nextWatchId++;
    const kind =
      opts.kind ?? (exactGet ? SubscriptionKind.EXACT_PATH : SubscriptionKind.DIRECT_COLLECTION);

    const handle: ActiveWatchHandle = {
      id: watchId,
      request,
      exactGet,
      kind,
      callback,
      unsubscribeLocal: () => {},
      exitedPaths: new Map(),
    };

    const emitInitial = !this.isIdentityLocked() && (opts.emitInitialCache ?? true);
    handle.unsubscribeLocal = this.mirror.subscribe(
      request,
      exactGet,
      (env) => callback(this.applyWatchExitFilter(handle, env)),
      emitInitial,
    );
    this.activeWatches.set(watchId, handle);

    if (!this.isIdentityLocked() && this.isOnline() && this.transport) {
      const session = this.captureSession();
      // Fetch initial server snapshot so cache and subscriber converge immediately
      try {
        assertOnlinePageCursorAllowed(request);
        const resp = await this.transport.executeQuery(request);
        if (this.isSessionCurrent(session) && this.activeWatches.has(watchId)) {
          const isProjected = Boolean(request.projection && request.projection.length > 0);
          await this.cache.applyQueryResponse(request, resp, session.authGeneration);
          if (this.isSessionCurrent(session) && this.activeWatches.has(watchId)) {
            this.mirror.reconcile(this.outbox.getPending());
            if (isProjected) {
              const projectedEnv: ResultEnvelope<any> = exactGet
                ? {
                    data: resp.items.length > 0 ? resp.items[0].payload : ABSENT,
                    source: "server",
                    complete: true,
                    pendingWrites: false,
                    revision: resp.snapshotRevision,
                    databaseEpoch: resp.databaseEpoch,
                    includedRefs: resp.includedRefs,
                  }
                : {
                    data: resp.items,
                    source: "server",
                    complete: resp.nextPageCursor === null,
                    pendingWrites: false,
                    revision: resp.snapshotRevision,
                    databaseEpoch: resp.databaseEpoch,
                    nextPageCursor: resp.nextPageCursor ?? undefined,
                    includedRefs: resp.includedRefs,
                  };
              callback(this.applyWatchExitFilter(handle, projectedEnv));
            } else {
              callback(
                this.applyWatchExitFilter(
                  handle,
                  this.mirror.evaluateSubscription(
                    request,
                    exactGet,
                    "server",
                    resp.snapshotRevision,
                  ),
                ),
              );
            }
          }
        }
      } catch {
        // Offline or transient/stale error: do not pollute cache or invoke callback with stale data
      }

      if (this.isSessionCurrent(session) && this.activeWatches.has(watchId) && this.transport.subscribe) {
        try {
          const querySpec = this.buildSubscribeQuerySpec(request);
          const { ack, unsubscribe } = await this.transport.subscribe(
            request.path,
            kind,
            (ev) => this.handleRemoteWatchEvent(handle, ev, session),
            undefined,
            querySpec,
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

export class OfflineZdbBuilder<T = ZdbValue> {
  private readonly client: OfflineZdbClient;
  private readonly path: string;
  private readonly filters: QueryFilter[] = [];
  private readonly orGroupsList: QueryFilter[][] = [];
  private fulltextVal: FulltextQuery | undefined;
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

  clone(): OfflineZdbBuilder<T> {
    const copy = new OfflineZdbBuilder<T>(this.client, this.path);
    for (const f of this.filters) {
      copy.filters.push({ ...f });
    }
    for (const group of this.orGroupsList) {
      copy.orGroupsList.push(group.map((f) => ({ ...f })));
    }
    copy.fulltextVal = this.fulltextVal !== undefined ? { ...this.fulltextVal } : undefined;
    for (const o of this.orderByList) {
      copy.orderByList.push({ ...o });
    }
    copy.limitVal = this.limitVal;
    copy.shallowVal = this.shallowVal;
    copy.depthVal = this.depthVal;
    copy.projectionList = [...this.projectionList];
    copy.countOnlyVal = this.countOnlyVal;
    copy.includeRefsList = [...this.includeRefsList];
    copy.pageCursorVal =
      this.pageCursorVal !== undefined
        ? { ...this.pageCursorVal, lastSortTuple: [...this.pageCursorVal.lastSortTuple] }
        : undefined;
    copy.hasQueryModifiers = this.hasQueryModifiers;
    return copy;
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

  or(...branches: OrBranchInput[]): this {
    const normalized = normalizeOrBranches(branches);
    if (normalized.length > 0) {
      this.hasQueryModifiers = true;
      this.orGroupsList.push(...normalized);
    }
    return this;
  }

  fulltext(field: string, query: string): this {
    this.hasQueryModifiers = true;
    this.fulltextVal = { field, query };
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
      orGroups: this.orGroupsList.length > 0 ? this.orGroupsList : undefined,
      fulltext: this.fulltextVal,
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
  getSync(reqPathOverride?: never): ResultEnvelope<T | typeof ABSENT | RecordEnvelope<T>[]> {
    void reqPathOverride;
    return this.client.readSync(this.buildRequest(!this.hasQueryModifiers)) as ResultEnvelope<
      T | typeof ABSENT | RecordEnvelope<T>[]
    >;
  }

  listSync(): ResultEnvelope<RecordEnvelope<T>[]> {
    return this.client.readSync(this.buildRequest(false)) as ResultEnvelope<RecordEnvelope<T>[]>;
  }

  async get(): Promise<ResultEnvelope<T | typeof ABSENT | RecordEnvelope<T>[]>> {
    return this.client.executeQueryEnvelope(this.buildRequest(!this.hasQueryModifiers)) as Promise<
      ResultEnvelope<T | typeof ABSENT | RecordEnvelope<T>[]>
    >;
  }

  async list(): Promise<ResultEnvelope<RecordEnvelope<T>[]>> {
    return this.client.executeQueryEnvelope(this.buildRequest(false)) as Promise<
      ResultEnvelope<RecordEnvelope<T>[]>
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

  async set(value: T, opts: MutationOptions = {}): Promise<MutationReceipt> {
    return this.client.executeMutate({
      clientId: opts.clientId ?? this.client.defaultClientId,
      mutationId: opts.mutationId ?? this.client.nextMutationId(),
      baseRevision: toBigIntOpt(opts.baseRevision),
      recordGeneration: toNullableBigInt(opts.recordGeneration),
      op: MutationOp.SET,
      path: this.path,
      payload: value as unknown as ZdbValue,
    });
  }

  async patch(fields: Partial<T> | Record<string, ZdbValue>, opts: MutationOptions = {}): Promise<MutationReceipt> {
    return this.client.executeMutate({
      clientId: opts.clientId ?? this.client.defaultClientId,
      mutationId: opts.mutationId ?? this.client.nextMutationId(),
      baseRevision: toBigIntOpt(opts.baseRevision),
      recordGeneration: toNullableBigInt(opts.recordGeneration),
      op: MutationOp.PATCH,
      path: this.path,
      payload: fields as unknown as ZdbValue,
    });
  }

  async update(fields: Partial<T>, opts: MutationOptions = {}): Promise<MutationReceipt> {
    return this.patch(fields, opts);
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

/**
 * Offline-first strongly-typed document handle returned by `offlineClient.doc<T>(path)`
 * or `offlineClient.collection<T>(path).doc(id)`.
 * Supports 0ms synchronous reads (`getSync`), honest offline/optimistic `ResultEnvelope`s,
 * and reactive offline+online `.watch()`.
 */
export class OfflineZdbDocRef<T = Record<string, ZdbValue>> {
  readonly path: string;
  private readonly builder: OfflineZdbBuilder<T>;

  constructor(client: OfflineZdbClient, path: string) {
    this.path = path;
    this.builder = new OfflineZdbBuilder<T>(client, path);
  }

  include(...refFields: string[]): this {
    this.builder.include(...refFields);
    return this;
  }

  /**
   * 0ms synchronous RAM read from reactive mirror (0 FFI/WASM calls).
   */
  getSync(): ResultEnvelope<T | typeof ABSENT> {
    return this.builder.getSync() as ResultEnvelope<T | typeof ABSENT>;
  }

  async get(): Promise<T | typeof ABSENT> {
    const env = await this.builder.get();
    return env.data as T | typeof ABSENT;
  }

  async getEnvelope(): Promise<ResultEnvelope<T | typeof ABSENT>> {
    return (await this.builder.get()) as ResultEnvelope<T | typeof ABSENT>;
  }

  async set(value: T, opts: MutationOptions = {}): Promise<MutationReceipt> {
    return this.builder.set(value, opts);
  }

  async update(patch: Partial<T>, opts: MutationOptions = {}): Promise<MutationReceipt> {
    return this.builder.update(patch, opts);
  }

  async patch(fields: Partial<T> | Record<string, ZdbValue>, opts: MutationOptions = {}): Promise<MutationReceipt> {
    return this.builder.patch(fields, opts);
  }

  async increment(delta: bigint | number, opts: MutationOptions = {}): Promise<MutationReceipt> {
    return this.builder.increment(delta, opts);
  }

  async compareAndSet(
    expectedRevision: bigint | number,
    expectedGeneration: bigint | number,
    value: T,
    opts: MutationOptions = {},
  ): Promise<MutationReceipt> {
    return this.builder.compareAndSet(expectedRevision, expectedGeneration, value as unknown as ZdbValue, opts);
  }

  async delete(opts: MutationOptions = {}): Promise<MutationReceipt> {
    return this.builder.delete(opts);
  }

  async watch(
    cb: OfflineWatchCallback<T | typeof ABSENT>,
    opts: OfflineWatchOptions = {},
  ): Promise<() => Promise<void>> {
    return this.builder.watch(cb as OfflineWatchCallback<ZdbValue | RecordEnvelope[]>, {
      ...opts,
      kind: opts.kind ?? SubscriptionKind.EXACT_PATH,
    });
  }
}

/**
 * Immutable, offline-first strongly-typed collection handle returned by `offlineClient.collection<T>(path)`.
 * Supports 0ms synchronous reads (`listSync`), honest offline/optimistic `ResultEnvelope`s,
 * immutable fluent queries (every modifier returns a new handle), and reactive offline+online `.watch()`.
 */
export class OfflineZdbCollectionRef<T = Record<string, ZdbValue>> {
  readonly path: string;
  private readonly client: OfflineZdbClient;
  private readonly builder: OfflineZdbBuilder<T>;

  constructor(client: OfflineZdbClient, path: string, builder?: OfflineZdbBuilder<T>) {
    this.client = client;
    this.path = path;
    this.builder = builder ?? new OfflineZdbBuilder<T>(client, path);
  }

  private derive(configure: (builder: OfflineZdbBuilder<T>) => void): OfflineZdbCollectionRef<T> {
    const next = this.builder.clone();
    configure(next);
    return new OfflineZdbCollectionRef<T>(this.client, this.path, next);
  }

  doc(id: string): OfflineZdbDocRef<T> {
    const cleanId = id.startsWith("/") ? id.slice(1) : id;
    const base = this.path.endsWith("/") ? this.path.slice(0, -1) : this.path;
    return new OfflineZdbDocRef<T>(this.client, `${base}/${cleanId}`);
  }

  where(field: (keyof T & string) | (string & {}), op: FilterOpInput, value: ZdbValue): OfflineZdbCollectionRef<T> {
    return this.derive((b) => b.where(field, op, value));
  }

  or(...branches: OrBranchInput[]): OfflineZdbCollectionRef<T> {
    return this.derive((b) => b.or(...branches));
  }

  fulltext(field: (keyof T & string) | (string & {}), query: string): OfflineZdbCollectionRef<T> {
    return this.derive((b) => b.fulltext(field, query));
  }

  orderBy(
    field: (keyof T & string) | (string & {}),
    direction: SortDirectionInput = "asc",
  ): OfflineZdbCollectionRef<T> {
    return this.derive((b) => b.orderBy(field, direction));
  }

  limit(n: number): OfflineZdbCollectionRef<T> {
    return this.derive((b) => b.limit(n));
  }

  shallow(enabled = true): OfflineZdbCollectionRef<T> {
    return this.derive((b) => b.shallow(enabled));
  }

  depth(n: number): OfflineZdbCollectionRef<T> {
    return this.derive((b) => b.depth(n));
  }

  select(...fields: Array<(keyof T & string) | (string & {})>): OfflineZdbCollectionRef<T> {
    return this.derive((b) => b.select(...fields));
  }

  include(...refFields: string[]): OfflineZdbCollectionRef<T> {
    return this.derive((b) => b.include(...refFields));
  }

  cursor(pc: PageCursor): OfflineZdbCollectionRef<T> {
    return this.derive((b) => b.cursor(pc));
  }

  /**
   * 0ms synchronous RAM read from reactive mirror (0 FFI/WASM calls).
   */
  listSync(): ResultEnvelope<RecordEnvelope<T>[]> {
    return this.builder.listSync();
  }

  async get(): Promise<RecordEnvelope<T>[]> {
    const env = await this.builder.list();
    return env.data;
  }

  async list(): Promise<ResultEnvelope<RecordEnvelope<T>[]>> {
    return this.builder.list();
  }

  async count(): Promise<ResultEnvelope<bigint>> {
    return this.builder.clone().count();
  }

  async explain(): Promise<ExplainReport> {
    return this.builder.explain();
  }

  async watch(
    cb: OfflineWatchCallback<RecordEnvelope<T>[]>,
    opts: Omit<OfflineWatchOptions, "kind"> = {},
  ): Promise<() => Promise<void>> {
    return this.builder.watchCollection(cb as OfflineWatchCallback<ZdbValue | RecordEnvelope[]>, opts);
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
