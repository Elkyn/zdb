import {
  ABSENT,
  ErrorCode,
  ZdbError,
  type MutationEnvelope,
  type MutationOp,
  type MutationReceipt,
  type ZdbValue,
} from "../types.ts";
import { cloneValue, readPersistedIdentity } from "./cache.ts";
import {
  decodeJsonBytes,
  encodeJsonBytes,
  type StorageBackend,
} from "./idb_opfs_adapter.ts";
import {
  canonicalIdentityKey,
  type OfflineIdentityBinding,
  type QuarantinedOutboxBatch,
} from "./identity.ts";

const QUARANTINE_META_KEY = "quarantined_outbox_v1";

export type OutboxStatus = "pending" | "inflight" | "acked" | "rejected";

export interface OutboxEntry {
  seq: number;
  clientId: string;
  mutationId: string;
  baseRevision: bigint;
  recordGeneration: bigint | null;
  op: MutationOp;
  path: string;
  payload: ZdbValue;
  casExpectedRevision?: bigint;
  casExpectedGeneration?: bigint;
  status: OutboxStatus;
  errorCode?: ErrorCode;
  errorMessage?: string;
  attempts: number;
  createdAtMs: number;
  updatedAtMs: number;
  ownerIdentityKey?: string;
}

export interface OutboxEnqueueInput {
  clientId: string;
  mutationId: string;
  baseRevision: bigint;
  recordGeneration: bigint | null;
  op: MutationOp;
  path: string;
  payload: ZdbValue;
  casExpectedRevision?: bigint;
  casExpectedGeneration?: bigint;
  createdAtMs?: number;
}

export type OutboxConflictOutcome =
  | { action: "resolved"; receipt: MutationReceipt; resolvedEntry?: OutboxEntry }
  | { action: "discarded" }
  | { action: "reject" };

export interface OutboxDrainCallbacks {
  sendMutation(env: MutationEnvelope): Promise<MutationReceipt>;
  onAck?(entry: OutboxEntry, receipt: MutationReceipt): Promise<void> | void;
  onReject?(entry: OutboxEntry, code: ErrorCode, message: string): Promise<void> | void;
  onConflict?(entry: OutboxEntry, code: ErrorCode, message: string): Promise<OutboxConflictOutcome>;
  expectedGeneration?: number;
  expectedOwnerIdentityKey?: string;
  isStale?: () => boolean;
}

export interface OutboxDrainReport {
  acked: Array<{ entry: OutboxEntry; receipt: MutationReceipt }>;
  rejected: Array<{ entry: OutboxEntry; code: ErrorCode; message: string }>;
  discarded?: OutboxEntry[];
  remainingCount: number;
  haltedOnTransientError: boolean;
  abortedOnIdentityChange?: boolean;
}

const PERMANENT_ERROR_CODES = new Set<ErrorCode>([
  ErrorCode.GENERATION_MISMATCH,
  ErrorCode.RECORD_DELETED,
  ErrorCode.CAS_CONFLICT,
  ErrorCode.TX_CONFLICT,
  ErrorCode.CROSS_PARTITION_TX_NOT_SUPPORTED,
  ErrorCode.TYPE_MISMATCH,
  ErrorCode.NUMERIC_OVERFLOW,
  ErrorCode.RECEIPT_EXPIRED,
  ErrorCode.BATCH_LIMIT_EXCEEDED,
  ErrorCode.INDEX_REQUIRED,
  ErrorCode.QUERY_TOO_EXPENSIVE,
  ErrorCode.TOO_MANY_PARTITIONS,
  ErrorCode.PERMISSION_DENIED,
  ErrorCode.RECORD_TOO_LARGE,
  ErrorCode.SCHEMA_VALIDATION_FAILED,
  ErrorCode.ARRAY_INDEX_LIMIT_EXCEEDED,
  ErrorCode.INVALID_PATH,
  ErrorCode.INVALID_ARGUMENT,
  ErrorCode.NOT_FOUND,
]);

export function isPermanentRejectionCode(code: ErrorCode): boolean {
  return PERMANENT_ERROR_CODES.has(code);
}

export function isConflictErrorCode(code: ErrorCode): boolean {
  return (
    code === ErrorCode.CAS_CONFLICT ||
    code === ErrorCode.GENERATION_MISMATCH ||
    code === ErrorCode.TX_CONFLICT ||
    code === ErrorCode.RECORD_DELETED ||
    code === ErrorCode.RECEIPT_EXPIRED
  );
}

export function toMutationEnvelope(entry: OutboxEntry): MutationEnvelope {
  return {
    clientId: entry.clientId,
    mutationId: entry.mutationId,
    baseRevision: entry.baseRevision,
    recordGeneration: entry.recordGeneration,
    op: entry.op,
    path: entry.path,
    payload: entry.payload,
    casExpectedRevision: entry.casExpectedRevision,
    casExpectedGeneration: entry.casExpectedGeneration,
  };
}

export class PersistentOutbox {
  private readonly storage: StorageBackend;
  private readonly entriesMap = new Map<string, OutboxEntry>();
  private nextSeq = 1;
  private generation = 1;
  private ownerIdentityKey = "";
  private onOwnershipLost?: (observedPersisted: OfflineIdentityBinding | null) => void;

  constructor(storage: StorageBackend) {
    this.storage = storage;
  }

  setOnOwnershipLost(cb?: (observedPersisted: OfflineIdentityBinding | null) => void): void {
    this.onOwnershipLost = cb;
  }

  getOwnerIdentityKey(): string {
    return this.ownerIdentityKey;
  }

  setOwnerIdentityKey(key: string): void {
    this.ownerIdentityKey = key;
  }

  invalidateInMemoryOnly(): void {
    this.generation += 1;
    this.entriesMap.clear();
    this.nextSeq = 1;
  }

  getGeneration(): number {
    return this.generation;
  }

  advanceGeneration(): number {
    this.generation += 1;
    return this.generation;
  }

  private assertGeneration(expectedGeneration?: number): void {
    if (expectedGeneration !== undefined && this.generation !== expectedGeneration) {
      throw new ZdbError(
        ErrorCode.PERMISSION_DENIED,
        `Stale outbox generation (${expectedGeneration} != ${this.generation}); refusing outbox mutation`,
      );
    }
  }

  private static ownerKeyMatches(entryOwnerKey: string | undefined, activeIdentityKey: string): boolean {
    if (activeIdentityKey !== "") {
      return entryOwnerKey === activeIdentityKey;
    }
    return entryOwnerKey === undefined || entryOwnerKey === "";
  }

  async assertStorageOwnership(expectedGeneration?: number): Promise<void> {
    this.assertGeneration(expectedGeneration);
    const storageIdentity = await readPersistedIdentity(this.storage);
    const actualKey = canonicalIdentityKey(storageIdentity);
    if (actualKey !== this.ownerIdentityKey) {
      this.invalidateInMemoryOnly();
      this.onOwnershipLost?.(storageIdentity);
      throw new ZdbError(
        ErrorCode.PERMISSION_DENIED,
        "Offline store ownership changed to another identity",
      );
    }
    this.assertGeneration(expectedGeneration);
  }

  async adoptOwnerIdentityKey(newKey: string, expectedGeneration?: number): Promise<void> {
    const gen = expectedGeneration ?? this.generation;
    this.assertGeneration(gen);
    this.ownerIdentityKey = newKey;
    await this.assertStorageOwnership(gen);
    for (const entry of this.entriesMap.values()) {
      await this.assertStorageOwnership(gen);
      entry.ownerIdentityKey = newKey;
      await this.storage.set("outbox", entry.mutationId, encodeJsonBytes(entry));
      this.assertGeneration(gen);
    }
  }

  async load(activeIdentityKey?: string): Promise<void> {
    this.entriesMap.clear();
    let resolvedKey = activeIdentityKey;
    if (resolvedKey === undefined) {
      const storageIdentity = await readPersistedIdentity(this.storage);
      resolvedKey = canonicalIdentityKey(storageIdentity);
    }
    this.ownerIdentityKey = resolvedKey;
    let maxSeq = 0;
    const rawEntries = await this.storage.entries("outbox");
    for (const item of rawEntries) {
      let entry: OutboxEntry;
      try {
        entry = decodeJsonBytes<OutboxEntry>(item.value);
      } catch {
        await this.storage.delete("outbox", item.key).catch(() => {});
        continue;
      }
      if (!entry || typeof entry !== "object" || typeof entry.mutationId !== "string") {
        await this.storage.delete("outbox", item.key).catch(() => {});
        continue;
      }
      const entryOwnerKey =
        typeof entry.ownerIdentityKey === "string" ? entry.ownerIdentityKey : undefined;
      if (!PersistentOutbox.ownerKeyMatches(entryOwnerKey, resolvedKey)) {
        await this.storage.delete("outbox", item.key).catch(() => {});
        continue;
      }
      // Crash recovery: any previously inflight entry becomes pending for safe idempotent retry
      if (entry.status === "inflight") {
        entry.status = "pending";
      }
      this.entriesMap.set(entry.mutationId, entry);
      if (entry.seq > maxSeq) maxSeq = entry.seq;
    }
    this.nextSeq = maxSeq + 1;
  }

  async enqueue(input: OutboxEnqueueInput, expectedGeneration?: number): Promise<OutboxEntry> {
    const gen = expectedGeneration ?? this.generation;
    await this.assertStorageOwnership(gen);
    const existing = this.entriesMap.get(input.mutationId);
    if (existing) {
      const incomingPayload = cloneValue(input.payload === undefined ? ABSENT : input.payload);
      const sameLogicalMutation =
        existing.clientId === input.clientId &&
        existing.op === input.op &&
        existing.path === input.path &&
        bytesEqual(encodeJsonBytes(existing.payload), encodeJsonBytes(incomingPayload));
      if (!sameLogicalMutation) {
        throw new Error(
          `Outbox mutationId collision for "${input.mutationId}": existing mutation (${existing.op} ${existing.path}) differs from incoming (${input.op} ${input.path})`,
        );
      }
      return this.cloneEntry(existing);
    }
    const now = input.createdAtMs ?? Date.now();
    const entry: OutboxEntry = {
      seq: this.nextSeq++,
      clientId: input.clientId,
      mutationId: input.mutationId,
      baseRevision: input.baseRevision,
      recordGeneration: input.recordGeneration,
      op: input.op,
      path: input.path,
      payload: cloneValue(input.payload === undefined ? ABSENT : input.payload),
      casExpectedRevision: input.casExpectedRevision,
      casExpectedGeneration: input.casExpectedGeneration,
      status: "pending",
      attempts: 0,
      createdAtMs: now,
      updatedAtMs: now,
      ownerIdentityKey: this.ownerIdentityKey,
    };
    await this.storage.set("outbox", entry.mutationId, encodeJsonBytes(entry));
    this.assertGeneration(gen);
    this.entriesMap.set(entry.mutationId, entry);
    return this.cloneEntry(entry);
  }

  getPending(): OutboxEntry[] {
    const pending: OutboxEntry[] = [];
    for (const entry of this.entriesMap.values()) {
      if (entry.status === "pending" || entry.status === "inflight") {
        pending.push(this.cloneEntry(entry));
      }
    }
    pending.sort((a, b) => a.seq - b.seq);
    return pending;
  }

  getRejected(): OutboxEntry[] {
    const rejected: OutboxEntry[] = [];
    for (const entry of this.entriesMap.values()) {
      if (entry.status === "rejected") {
        rejected.push(this.cloneEntry(entry));
      }
    }
    rejected.sort((a, b) => a.seq - b.seq);
    return rejected;
  }

  getEntry(mutationId: string): OutboxEntry | undefined {
    const e = this.entriesMap.get(mutationId);
    return e ? this.cloneEntry(e) : undefined;
  }

  hasPending(): boolean {
    for (const entry of this.entriesMap.values()) {
      if (entry.status === "pending" || entry.status === "inflight") {
        return true;
      }
    }
    return false;
  }

  pendingCount(): number {
    let count = 0;
    for (const entry of this.entriesMap.values()) {
      if (entry.status === "pending" || entry.status === "inflight") {
        count++;
      }
    }
    return count;
  }

  async acknowledge(mutationId: string, expectedGeneration?: number): Promise<OutboxEntry | undefined> {
    const gen = expectedGeneration ?? this.generation;
    await this.assertStorageOwnership(gen);
    const entry = this.entriesMap.get(mutationId);
    if (!entry) return undefined;
    // Duplicate ACK tolerance: if already acked/deleted, return cleanly
    entry.status = "acked";
    entry.updatedAtMs = Date.now();
    this.entriesMap.delete(mutationId);
    await this.storage.delete("outbox", mutationId);
    this.assertGeneration(gen);
    return this.cloneEntry(entry);
  }

  async reject(
    mutationId: string,
    code: ErrorCode,
    message: string,
    expectedGeneration?: number,
  ): Promise<OutboxEntry | undefined> {
    const gen = expectedGeneration ?? this.generation;
    await this.assertStorageOwnership(gen);
    const entry = this.entriesMap.get(mutationId);
    if (!entry) return undefined;
    entry.status = "rejected";
    entry.errorCode = code;
    entry.errorMessage = message;
    entry.updatedAtMs = Date.now();
    entry.ownerIdentityKey = this.ownerIdentityKey;
    await this.storage.set("outbox", mutationId, encodeJsonBytes(entry));
    this.assertGeneration(gen);
    return this.cloneEntry(entry);
  }

  async discardPending(mutationId: string, expectedGeneration?: number): Promise<OutboxEntry | undefined> {
    const gen = expectedGeneration ?? this.generation;
    await this.assertStorageOwnership(gen);
    const entry = this.entriesMap.get(mutationId);
    if (!entry) return undefined;
    const cloned = this.cloneEntry(entry);
    this.entriesMap.delete(mutationId);
    await this.storage.delete("outbox", mutationId);
    this.assertGeneration(gen);
    return cloned;
  }

  async discardRejected(mutationId: string, expectedGeneration?: number): Promise<void> {
    const gen = expectedGeneration ?? this.generation;
    await this.assertStorageOwnership(gen);
    const entry = this.entriesMap.get(mutationId);
    if (entry && entry.status === "rejected") {
      this.entriesMap.delete(mutationId);
      await this.storage.delete("outbox", mutationId);
      this.assertGeneration(gen);
    }
  }

  async clearAll(): Promise<void> {
    await this.assertStorageOwnership();
    this.advanceGeneration();
    this.entriesMap.clear();
    await this.storage.clearNamespace("outbox");
  }

  /**
   * Moves all pending/rejected outbox entries out of the active outbox into
   * quarantined metadata and clears the active outbox so prior-user mutations
   * can never be replayed under a different identity.
   */
  async quarantineAll(
    previousIdentity: OfflineIdentityBinding | null,
    newIdentity: OfflineIdentityBinding | null,
  ): Promise<OutboxEntry[]> {
    this.advanceGeneration();
    const existingEntries = Array.from(this.entriesMap.values())
      .map((e) => this.cloneEntry(e))
      .sort((a, b) => a.seq - b.seq);

    this.entriesMap.clear();
    this.nextSeq = 1;

    if (existingEntries.length > 0) {
      const priorBatches = await this.getQuarantinedBatches();
      priorBatches.push({
        previousIdentity: previousIdentity ? { ...previousIdentity } : null,
        newIdentity: newIdentity ? { ...newIdentity } : null,
        quarantinedAtMs: Date.now(),
        entries: existingEntries,
      });
      await this.storage.set("meta", QUARANTINE_META_KEY, encodeJsonBytes(priorBatches));
    }

    await this.storage.clearNamespace("outbox");
    return existingEntries;
  }

  async getQuarantinedBatches(): Promise<QuarantinedOutboxBatch[]> {
    const raw = await this.storage.get("meta", QUARANTINE_META_KEY);
    if (!raw) return [];
    try {
      const parsed = decodeJsonBytes<QuarantinedOutboxBatch[]>(raw);
      return Array.isArray(parsed) ? parsed : [];
    } catch {
      return [];
    }
  }

  async drain(callbacks: OutboxDrainCallbacks): Promise<OutboxDrainReport> {
    const drainGen = callbacks.expectedGeneration ?? this.generation;
    const activeOwnerKey = callbacks.expectedOwnerIdentityKey ?? this.ownerIdentityKey;
    const isStale = (): boolean =>
      this.generation !== drainGen ||
      this.ownerIdentityKey !== activeOwnerKey ||
      Boolean(callbacks.isStale?.());

    const verifyPersistedOwnerStillCurrent = async (): Promise<boolean> => {
      if (isStale()) return false;
      const storageIdentity = await readPersistedIdentity(this.storage);
      const actualKey = canonicalIdentityKey(storageIdentity);
      if (actualKey !== activeOwnerKey) {
        this.invalidateInMemoryOnly();
        this.onOwnershipLost?.(storageIdentity);
        return false;
      }
      return !isStale();
    };

    const queue = this.getPending();
    const acked: OutboxDrainReport["acked"] = [];
    const rejected: OutboxDrainReport["rejected"] = [];
    const discarded: OutboxEntry[] = [];
    let haltedOnTransientError = false;
    let abortedOnIdentityChange = false;

    const handlePermanentError = async (
      live: OutboxEntry,
      code: ErrorCode,
      message: string,
    ): Promise<boolean> => {
      if (isConflictErrorCode(code) && callbacks.onConflict) {
        const outcome = await callbacks.onConflict(this.cloneEntry(live), code, message);
        if (isStale()) {
          abortedOnIdentityChange = true;
          return true;
        }
        if (outcome.action === "resolved") {
          const ackedEntry =
            outcome.resolvedEntry ??
            (await this.acknowledge(live.mutationId, drainGen)) ??
            this.cloneEntry(live);
          if (outcome.resolvedEntry) {
            await this.acknowledge(live.mutationId, drainGen);
          }
          if (isStale()) {
            abortedOnIdentityChange = true;
            return true;
          }
          acked.push({ entry: ackedEntry, receipt: outcome.receipt });
          await callbacks.onAck?.(ackedEntry, outcome.receipt);
          return false;
        }
        if (outcome.action === "discarded") {
          const disc = (await this.discardPending(live.mutationId, drainGen)) ?? this.cloneEntry(live);
          if (isStale()) {
            abortedOnIdentityChange = true;
            return true;
          }
          discarded.push(disc);
          return false;
        }
      }

      const rejEntry =
        (await this.reject(live.mutationId, code, message, drainGen)) ?? this.cloneEntry(live);
      if (isStale()) {
        abortedOnIdentityChange = true;
        return true;
      }
      rejected.push({ entry: rejEntry, code, message });
      await callbacks.onReject?.(rejEntry, code, message);
      return false;
    };

    for (const item of queue) {
      if (!(await verifyPersistedOwnerStillCurrent())) {
        abortedOnIdentityChange = true;
        break;
      }
      const live = this.entriesMap.get(item.mutationId);
      if (!live || (live.status !== "pending" && live.status !== "inflight")) {
        continue;
      }

      const entryOwnerKey =
        typeof live.ownerIdentityKey === "string" ? live.ownerIdentityKey : undefined;
      if (!PersistentOutbox.ownerKeyMatches(entryOwnerKey, activeOwnerKey)) {
        // Entry lacks matching owner identity tag -> purge immediately and NEVER send over transport!
        this.entriesMap.delete(live.mutationId);
        await this.storage.delete("outbox", live.mutationId).catch(() => {});
        continue;
      }

      live.status = "inflight";
      live.attempts += 1;
      live.updatedAtMs = Date.now();
      await this.storage.set("outbox", live.mutationId, encodeJsonBytes(live));

      if (!(await verifyPersistedOwnerStillCurrent())) {
        abortedOnIdentityChange = true;
        break;
      }

      try {
        const receipt = await callbacks.sendMutation(toMutationEnvelope(live));
        if (isStale()) {
          abortedOnIdentityChange = true;
          break;
        }
        if (receipt.status !== ErrorCode.OK && isPermanentRejectionCode(receipt.status)) {
          const msg = `Server rejected mutation ${live.mutationId} with code ${receipt.status}`;
          const stop = await handlePermanentError(live, receipt.status, msg);
          if (stop) break;
          continue;
        }

        const ackedEntry =
          (await this.acknowledge(live.mutationId, drainGen)) ?? this.cloneEntry(live);
        if (isStale()) {
          abortedOnIdentityChange = true;
          break;
        }
        acked.push({ entry: ackedEntry, receipt });
        await callbacks.onAck?.(ackedEntry, receipt);
      } catch (err) {
        if (isStale()) {
          abortedOnIdentityChange = true;
          break;
        }
        if (err instanceof ZdbError && isPermanentRejectionCode(err.code)) {
          const stop = await handlePermanentError(live, err.code, err.message);
          if (stop) break;
          continue;
        }

        // Transient/disconnect/timeout error -> revert to pending only if still on same generation & storage owner
        if (this.entriesMap.get(live.mutationId) === live && (await verifyPersistedOwnerStillCurrent())) {
          live.status = "pending";
          live.updatedAtMs = Date.now();
          await this.storage.set("outbox", live.mutationId, encodeJsonBytes(live));
        }
        haltedOnTransientError = true;
        break;
      }
    }

    return {
      acked,
      rejected,
      discarded,
      remainingCount: this.pendingCount(),
      haltedOnTransientError,
      abortedOnIdentityChange,
    };
  }

  private cloneEntry(entry: OutboxEntry): OutboxEntry {
    return {
      ...entry,
      payload: cloneValue(entry.payload),
    };
  }
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}
