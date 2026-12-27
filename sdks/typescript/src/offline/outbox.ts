import {
  ABSENT,
  ErrorCode,
  ZdbError,
  type MutationEnvelope,
  type MutationOp,
  type MutationReceipt,
  type ZdbValue,
} from "../types.ts";
import { cloneValue } from "./cache.ts";
import {
  decodeJsonBytes,
  encodeJsonBytes,
  type StorageBackend,
} from "./idb_opfs_adapter.ts";
import type { OfflineIdentityBinding, QuarantinedOutboxBatch } from "./identity.ts";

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

export interface OutboxDrainCallbacks {
  sendMutation(env: MutationEnvelope): Promise<MutationReceipt>;
  onAck?(entry: OutboxEntry, receipt: MutationReceipt): Promise<void> | void;
  onReject?(entry: OutboxEntry, code: ErrorCode, message: string): Promise<void> | void;
  expectedGeneration?: number;
  isStale?: () => boolean;
}

export interface OutboxDrainReport {
  acked: Array<{ entry: OutboxEntry; receipt: MutationReceipt }>;
  rejected: Array<{ entry: OutboxEntry; code: ErrorCode; message: string }>;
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

  constructor(storage: StorageBackend) {
    this.storage = storage;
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

  async load(): Promise<void> {
    this.entriesMap.clear();
    let maxSeq = 0;
    const rawEntries = await this.storage.entries("outbox");
    for (const item of rawEntries) {
      const entry = decodeJsonBytes<OutboxEntry>(item.value);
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
    this.assertGeneration(gen);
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
    };
    this.entriesMap.set(entry.mutationId, entry);
    await this.storage.set("outbox", entry.mutationId, encodeJsonBytes(entry));
    this.assertGeneration(gen);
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
    this.assertGeneration(gen);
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
    this.assertGeneration(gen);
    const entry = this.entriesMap.get(mutationId);
    if (!entry) return undefined;
    entry.status = "rejected";
    entry.errorCode = code;
    entry.errorMessage = message;
    entry.updatedAtMs = Date.now();
    await this.storage.set("outbox", mutationId, encodeJsonBytes(entry));
    this.assertGeneration(gen);
    return this.cloneEntry(entry);
  }

  async discardRejected(mutationId: string, expectedGeneration?: number): Promise<void> {
    const gen = expectedGeneration ?? this.generation;
    this.assertGeneration(gen);
    const entry = this.entriesMap.get(mutationId);
    if (entry && entry.status === "rejected") {
      this.entriesMap.delete(mutationId);
      await this.storage.delete("outbox", mutationId);
      this.assertGeneration(gen);
    }
  }

  async clearAll(): Promise<void> {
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
    const isStale = (): boolean =>
      this.generation !== drainGen || Boolean(callbacks.isStale?.());

    const queue = this.getPending();
    const acked: OutboxDrainReport["acked"] = [];
    const rejected: OutboxDrainReport["rejected"] = [];
    let haltedOnTransientError = false;
    let abortedOnIdentityChange = false;

    for (const item of queue) {
      if (isStale()) {
        abortedOnIdentityChange = true;
        break;
      }
      const live = this.entriesMap.get(item.mutationId);
      if (!live || (live.status !== "pending" && live.status !== "inflight")) {
        continue;
      }

      live.status = "inflight";
      live.attempts += 1;
      live.updatedAtMs = Date.now();
      await this.storage.set("outbox", live.mutationId, encodeJsonBytes(live));

      if (isStale()) {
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
          const rejEntry =
            (await this.reject(live.mutationId, receipt.status, msg, drainGen)) ?? this.cloneEntry(live);
          if (isStale()) {
            abortedOnIdentityChange = true;
            break;
          }
          rejected.push({ entry: rejEntry, code: receipt.status, message: msg });
          await callbacks.onReject?.(rejEntry, receipt.status, msg);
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
          const rejEntry =
            (await this.reject(live.mutationId, err.code, err.message, drainGen)) ??
            this.cloneEntry(live);
          if (isStale()) {
            abortedOnIdentityChange = true;
            break;
          }
          rejected.push({ entry: rejEntry, code: err.code, message: err.message });
          await callbacks.onReject?.(rejEntry, err.code, err.message);
          continue;
        }

        // Transient/disconnect/timeout error -> revert to pending only if still on same generation
        if (this.entriesMap.get(live.mutationId) === live && !isStale()) {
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
