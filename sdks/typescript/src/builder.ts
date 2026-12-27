import {
  ABSENT,
  MutationOp,
  SubscriptionKind,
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
  type SubscribeDelta,
  type SubscribeResync,
  type TxRequest,
  type ZdbValue,
} from "./types.ts";
import { normalizeFilterOp, normalizeSortDirection } from "./wire.ts";

export interface MutationOptions {
  clientId?: string;
  mutationId?: string;
  baseRevision?: bigint | number;
  recordGeneration?: bigint | number | null;
}

export interface WatchEvent {
  type: "snapshot" | "delta" | "resync";
  subscriptionId: bigint;
  cursor?: Cursor;
  snapshot?: RecordEnvelope[];
  deltas?: SubscribeDelta["deltas"];
  resync?: SubscribeResync;
}

export type WatchCallback = (event: WatchEvent) => void;

export interface WatchOptions {
  kind?: SubscriptionKind;
  cursor?: Cursor;
}

export type AuthChangePhase = "pending" | "ready";
export type AuthChangeListener = (generation: number, phase: AuthChangePhase) => void;

export interface ZdbTransport {
  readonly defaultClientId: string;
  nextMutationId(): string;
  getAuthGeneration?(): number;
  onAuthChange?(listener: AuthChangeListener): () => void;
  executeQuery(req: QueryRequest): Promise<QueryResponse>;
  executeExplain(req: QueryRequest): Promise<ExplainReport>;
  executeMutate(env: MutationEnvelope): Promise<MutationReceipt>;
  executeTx(tx: TxRequest): Promise<MutationReceipt>;
  subscribe?(
    path: string,
    kind: SubscriptionKind,
    cb: WatchCallback,
    cursor?: Cursor,
  ): Promise<{ ack: SubscribeAck; unsubscribe: () => Promise<void> }>;
}

export class ZdbBuilder {
  private readonly transport: ZdbTransport;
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

  constructor(transport: ZdbTransport, path: string) {
    this.transport = transport;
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

  async get(): Promise<ResultEnvelope<ZdbValue | RecordEnvelope[]>> {
    if (!this.hasQueryModifiers) {
      const resp = await this.transport.executeQuery(this.buildRequest(true));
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

    return this.list();
  }

  async list(): Promise<ResultEnvelope<RecordEnvelope[]>> {
    const resp = await this.transport.executeQuery(this.buildRequest(false));
    return {
      data: resp.items,
      source: "server",
      complete: true,
      pendingWrites: false,
      revision: resp.snapshotRevision,
      databaseEpoch: resp.databaseEpoch,
      nextPageCursor: resp.nextPageCursor ?? undefined,
      includedRefs: resp.includedRefs,
    };
  }

  async count(): Promise<ResultEnvelope<bigint>> {
    this.countOnlyVal = true;
    this.hasQueryModifiers = true;
    const resp = await this.transport.executeQuery(this.buildRequest(false));
    return {
      data: resp.count,
      source: "server",
      complete: true,
      pendingWrites: false,
      revision: resp.snapshotRevision,
      databaseEpoch: resp.databaseEpoch,
    };
  }

  async explain(): Promise<ExplainReport> {
    return this.transport.executeExplain(this.buildRequest(false));
  }

  async watch(cb: WatchCallback, opts: WatchOptions = {}): Promise<() => Promise<void>> {
    if (!this.transport.subscribe) {
      throw new Error("watch() is only supported on live WebSocket transports");
    }
    const kind =
      opts.kind ?? (this.hasQueryModifiers ? SubscriptionKind.DIRECT_COLLECTION : SubscriptionKind.EXACT_PATH);
    const { ack, unsubscribe } = await this.transport.subscribe(this.path, kind, cb, opts.cursor);
    cb({
      type: "snapshot",
      subscriptionId: ack.subscriptionId,
      cursor: ack.cursor,
      snapshot: ack.snapshot,
      deltas: ack.deltas,
    });
    return unsubscribe;
  }

  async watchCollection(cb: WatchCallback, opts: Omit<WatchOptions, "kind"> = {}): Promise<() => Promise<void>> {
    return this.watch(cb, { ...opts, kind: SubscriptionKind.DIRECT_COLLECTION });
  }

  async set(value: ZdbValue, opts: MutationOptions = {}): Promise<MutationReceipt> {
    return this.transport.executeMutate({
      clientId: opts.clientId ?? this.transport.defaultClientId,
      mutationId: opts.mutationId ?? this.transport.nextMutationId(),
      baseRevision: toBigIntOpt(opts.baseRevision),
      recordGeneration: toNullableBigInt(opts.recordGeneration),
      op: MutationOp.SET,
      path: this.path,
      payload: value,
    });
  }

  async patch(fields: Record<string, ZdbValue>, opts: MutationOptions = {}): Promise<MutationReceipt> {
    return this.transport.executeMutate({
      clientId: opts.clientId ?? this.transport.defaultClientId,
      mutationId: opts.mutationId ?? this.transport.nextMutationId(),
      baseRevision: toBigIntOpt(opts.baseRevision),
      recordGeneration: toNullableBigInt(opts.recordGeneration),
      op: MutationOp.PATCH,
      path: this.path,
      payload: fields,
    });
  }

  async increment(delta: bigint | number, opts: MutationOptions = {}): Promise<MutationReceipt> {
    return this.transport.executeMutate({
      clientId: opts.clientId ?? this.transport.defaultClientId,
      mutationId: opts.mutationId ?? this.transport.nextMutationId(),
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
    return this.transport.executeMutate({
      clientId: opts.clientId ?? this.transport.defaultClientId,
      mutationId: opts.mutationId ?? this.transport.nextMutationId(),
      baseRevision: toBigIntOpt(opts.baseRevision),
      op: MutationOp.COMPARE_AND_SET,
      path: this.path,
      payload: value,
      casExpectedRevision: BigInt(expectedRevision),
      casExpectedGeneration: BigInt(expectedGeneration),
    });
  }

  async delete(opts: MutationOptions = {}): Promise<MutationReceipt> {
    return this.transport.executeMutate({
      clientId: opts.clientId ?? this.transport.defaultClientId,
      mutationId: opts.mutationId ?? this.transport.nextMutationId(),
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
    return this.transport.executeTx({
      clientId: txDef.clientId ?? this.transport.defaultClientId,
      mutationId: txDef.mutationId ?? this.transport.nextMutationId(),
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
