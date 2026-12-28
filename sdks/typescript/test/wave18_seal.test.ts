import test from "node:test";
import assert from "node:assert/strict";

import {
  ABSENT,
  ByteWriter,
  ChangeOp,
  ErrorCode,
  MsgType,
  SubscriptionKind,
  ZdbClient,
  ZdbError,
  decodeFrame,
  encodeFrame,
  encodeValue,
  type RecordEnvelope,
  type SubscribeAck,
  type WatchCallback,
  type WatchEvent,
  type WebSocketCloseEvent,
  type WebSocketLike,
  type ZdbTransport,
  type ZdbValue,
} from "../src/client.ts";
import { ZdbBuilder } from "../src/builder.ts";
import { MemoryStorage, NormalizedRecordCache } from "../src/offline/index.ts";

function buildSubscribeAckPayload(
  subscriptionId: bigint,
  snapshot: Array<{ partitionId: string; path: string; revision: bigint; generation: bigint; payload: ZdbValue }>,
): Uint8Array {
  const w = new ByteWriter(256);
  w.writeU64Le(subscriptionId);
  w.writeU64Le(1n); // databaseEpoch
  w.writeString("default");
  w.writeU64Le(10n); // revision
  w.writeU64Le(0n); // queryHash
  w.writeU64Le(1n); // securityVersion
  w.writeU32Le(0); // partitionCursors
  w.writeU32Le(snapshot.length);
  for (const r of snapshot) {
    w.writeString(r.partitionId);
    w.writeString(r.path);
    w.writeU64Le(r.revision);
    w.writeU64Le(r.generation);
    w.writeU8(0); // deleted
    w.writeRaw(encodeValue(r.payload));
  }
  w.writeU32Le(0); // initial deltas
  return w.finish();
}

function buildSubscribeDeltaPayload(
  subscriptionId: bigint,
  recordPath: string,
  revision: bigint,
  op: ChangeOp,
  payload: ZdbValue,
): Uint8Array {
  const w = new ByteWriter(256);
  w.writeU64Le(subscriptionId);
  w.writeU64Le(1n); // databaseEpoch
  w.writeU64Le(1n); // securityVersion
  w.writeU32Le(1); // 1 ChangeEvent
  w.writeString("default");
  w.writeU64Le(revision);
  w.writeU32Le(0);
  w.writeU64Le(revision);
  w.writeString(`m-${revision}`);
  w.writeString(recordPath);
  w.writeU8(op);
  w.writeU32Le(0); // changedFields
  w.writeRaw(encodeValue(ABSENT, { preserveAbsent: true }));
  w.writeRaw(encodeValue(payload, { preserveAbsent: true }));
  return w.finish();
}

function buildEmptyQueryRespPayload(): Uint8Array {
  const w = new ByteWriter(64);
  w.writeU64Le(1n); // databaseEpoch
  w.writeU64Le(10n); // snapshotRevision
  w.writeU64Le(0n); // count
  w.writeU8(0); // hasNextPageCursor = false
  w.writeU32Le(0); // items.length
  w.writeU32Le(0); // includedRefs.length
  return w.finish();
}

// --- 1. Never strand RPC Promises on decode / onDecoded / error / resync exceptions ---

test("Wave 18 L7: decode, onDecoded, ERROR_RESP, and SUBSCRIBE_RESYNC exceptions reject pending RPC Promise immediately", async () => {
  let activeWs: MalformedRespWs | null = null;
  let mode: "bad-query" | "bad-error" | "bad-resync" | "pong" = "bad-query";

  class MalformedRespWs implements WebSocketLike {
    readyState = 1;
    binaryType = "arraybuffer";
    onopen: ((ev: unknown) => void) | null = null;
    onmessage: ((ev: { data: unknown }) => void) | null = null;
    onerror: ((ev: unknown) => void) | null = null;
    onclose: ((ev: WebSocketCloseEvent) => void) | null = null;
    constructor(_url: string) {
      activeWs = this;
    }
    send(data: Uint8Array): void {
      const f = decodeFrame(data);
      const reqId = f.header.requestId;
      queueMicrotask(() => {
        if (mode === "bad-query") {
          // Truncated QUERY_RESP payload (only 2 bytes) -> decodeQueryResp throws
          this.onmessage?.({ data: encodeFrame(MsgType.QUERY_RESP, reqId, new Uint8Array([0x01, 0x02])) });
        } else if (mode === "bad-error") {
          // Truncated ERROR_RESP payload (only 1 byte) -> decodeErrorResp throws
          this.onmessage?.({ data: encodeFrame(MsgType.ERROR_RESP, reqId, new Uint8Array([0x01])) });
        } else if (mode === "bad-resync") {
          // Truncated SUBSCRIBE_RESYNC payload (only 2 bytes) -> decodeSubscribeResync throws
          this.onmessage?.({ data: encodeFrame(MsgType.SUBSCRIBE_RESYNC, reqId, new Uint8Array([0x01, 0x02])) });
        } else {
          this.onmessage?.({ data: encodeFrame(MsgType.PONG, reqId, f.payload) });
        }
      });
    }
    close(): void {
      this.readyState = 3;
      this.onclose?.({ code: 1000, reason: "", wasClean: true });
    }
  }

  const client = new ZdbClient({
    url: "ws://fake/ws",
    WebSocket: MalformedRespWs,
    requestTimeoutMs: 5_000,
  });

  try {
    await client.connect();

    // 1a. Malformed QUERY_RESP payload rejects immediately (does NOT hang until timeout)
    mode = "bad-query";
    await assert.rejects(() => client.executeQuery({ path: "/items" }), /Unexpected EOF|Malformed|truncated/i);

    // 1b. Malformed ERROR_RESP payload rejects immediately (does NOT strand after pending.delete)
    mode = "bad-error";
    await assert.rejects(() => client.ping(new Uint8Array([1])), /Unexpected EOF|Malformed|truncated/i);

    // 1c. Malformed SUBSCRIBE_RESYNC payload rejects immediately (does NOT strand after pending.delete)
    mode = "bad-resync";
    await assert.rejects(
      () => client.subscribe("/items", SubscriptionKind.DIRECT_COLLECTION, () => {}),
      /Unexpected EOF|Malformed|truncated/i,
    );

    // 1d. Throwing onDecoded rejects the RPC Promise immediately
    mode = "pong";
    const sendTypedRpc = (
      client as unknown as {
        sendTypedRpc: <T>(
          reqId: number,
          frame: Uint8Array,
          expectedMsgType: MsgType | 0,
          decode: (payload: Uint8Array) => T,
          allowResync?: boolean,
          onDecoded?: (decoded: T) => void,
        ) => Promise<T>;
        allocReqId: () => number;
      }
    );
    const reqId = sendTypedRpc.allocReqId();
    const frame = encodeFrame(MsgType.PING, reqId, new Uint8Array([7]));
    await assert.rejects(
      () =>
        sendTypedRpc.sendTypedRpc(
          reqId,
          frame,
          MsgType.PONG,
          (p) => p,
          false,
          () => {
            throw new Error("boom in onDecoded");
          },
        ),
      /boom in onDecoded/,
    );

    // Pending map must be completely empty and connection still healthy
    const pendingMap = (client as unknown as { pending: Map<number, unknown> }).pending;
    assert.equal(pendingMap.size, 0);
    const pong = await client.ping(new Uint8Array([9, 8]));
    assert.deepEqual(pong, new Uint8Array([9, 8]));
    assert.ok(activeWs !== null);
  } finally {
    await client.close();
  }
});

// --- 2. Stale socket onmessage/onerror isolation + collision-free allocReqId() ---

test("Wave 18 L7: stale socket onmessage/onerror are ignored after replacement socket is active; allocReqId skips occupied IDs", async () => {
  // 2a. Stale socket onmessage & onerror isolation
  {
    const instances: ControlledWs[] = [];
    const errors: Error[] = [];

    class ControlledWs implements WebSocketLike {
      readyState = 0;
      binaryType = "arraybuffer";
      onopen: ((ev: unknown) => void) | null = null;
      onmessage: ((ev: { data: unknown }) => void) | null = null;
      onerror: ((ev: unknown) => void) | null = null;
      onclose: ((ev: WebSocketCloseEvent) => void) | null = null;
      sent: Uint8Array[] = [];
      constructor(_url: string) {
        instances.push(this);
        queueMicrotask(() => {
          this.readyState = 1;
          this.onopen?.({});
        });
      }
      send(data: Uint8Array): void {
        this.sent.push(data.slice());
      }
      close(): void {
        this.readyState = 3;
        this.onclose?.({ code: 1000, reason: "", wasClean: true });
      }
    }

    const client = new ZdbClient({
      url: "ws://fake/ws",
      WebSocket: ControlledWs,
      onError: (err) => errors.push(err),
    });

    await client.connect();
    const ws1 = instances[0];

    // Switch to a replacement socket ws2 while ws1 still has its handlers attached
    (client as unknown as { ws: WebSocketLike | null }).ws = null;
    await client.connect();
    const ws2 = instances[1];

    // Send an RPC on ws2
    const rpcOnWs2 = client.ping(new Uint8Array([42, 43]));
    assert.equal(ws2.sent.length, 1);
    const ws2ReqId = decodeFrame(ws2.sent[0]).header.requestId;

    // Deliver forged PONG (same requestId!), malformed frame, and error on STALE ws1!
    ws1.onmessage?.({
      data: encodeFrame(MsgType.PONG, ws2ReqId, new Uint8Array([0xff, 0xff])),
    });
    ws1.onmessage?.({
      data: new Uint8Array([0xde, 0xad, 0xbe, 0xef, 0x00, 0x00, 0x00, 0x00]),
    });
    ws1.onerror?.(new Error("stale socket error"));

    // None of the stale events should have fired onError or corrupted ws2's pending RPC!
    assert.equal(errors.length, 0, "Stale socket onmessage/onerror must NOT trigger onError");
    assert.equal(client.connectionState, "connected");

    // Now reply legitimately on ws2 -> must resolve with ws2's payload [42, 43], NOT stale [0xff, 0xff]!
    ws2.onmessage?.({
      data: encodeFrame(MsgType.PONG, ws2ReqId, new Uint8Array([42, 43])),
    });
    const pong = await rpcOnWs2;
    assert.deepEqual(pong, new Uint8Array([42, 43]));

    await client.close();
  }

  // 2b. allocReqId() skips occupied in-flight IDs on wraparound and never loops infinitely
  {
    const client = new ZdbClient({ url: "ws://127.0.0.1:1/ws" });
    const internal = client as unknown as {
      nextReqId: number;
      pending: Map<number, unknown>;
      allocReqId: () => number;
    };

    // Case 1: nextReqId at 0xffffffff with IDs 1 and 2 occupied in pending
    internal.nextReqId = 0xffffffff;
    internal.pending.set(1, {});
    internal.pending.set(2, {});
    assert.equal(internal.allocReqId(), 0xffffffff);
    assert.equal(internal.allocReqId(), 3, "Must wrap past 0 and skip occupied pending IDs 1 and 2");
    assert.equal(internal.allocReqId(), 4);

    // Case 2: nextReqId at 0xffffffff with BOTH 0xffffffff and 1 occupied
    internal.pending.clear();
    internal.pending.set(0xffffffff, {});
    internal.pending.set(1, {});
    internal.nextReqId = 0xffffffff;
    assert.equal(internal.allocReqId(), 2, "Must skip 0xffffffff, 0, and 1 to allocate 2");

    // Case 3: Bounded iteration guard if pending.has always reports occupied
    internal.pending.clear();
    internal.pending.set(1, {});
    const fakePending = {
      size: 1,
      has: () => true,
    };
    (client as unknown as { pending: unknown }).pending = fakePending;
    internal.nextReqId = 1;
    assert.throws(() => internal.allocReqId(), /No free request IDs/i);
  }
});

// --- 3. Throwing snapshot callback in watch() cleans up subscription & clears earlyEvents; earlyEvents capped ---

test("Wave 18 L7: throwing watch() snapshot callback cleans up subscription (unfiltered & filtered) and caps earlyEvents", async () => {
  // 3a & 3b: Real ZdbClient with coalesced SUBSCRIBE_ACK + SUBSCRIBE_DELTA
  {
    let unsubReqCount = 0;
    let nextSubId = 200n;
    let activeWs: CoalescedSubWs | null = null;

    class CoalescedSubWs implements WebSocketLike {
      readyState = 1;
      binaryType = "arraybuffer";
      onopen: ((ev: unknown) => void) | null = null;
      onmessage: ((ev: { data: unknown }) => void) | null = null;
      onerror: ((ev: unknown) => void) | null = null;
      onclose: ((ev: WebSocketCloseEvent) => void) | null = null;
      constructor(_url: string) {
        activeWs = this;
      }
      send(data: Uint8Array): void {
        const f = decodeFrame(data);
        if (f.header.msgType === MsgType.SUBSCRIBE_REQ) {
          const subId = nextSubId++;
          queueMicrotask(() => {
            // Deliver ACK and an immediate coalesced early delta synchronously back-to-back!
            this.onmessage?.({
              data: encodeFrame(
                MsgType.SUBSCRIBE_ACK,
                f.header.requestId,
                buildSubscribeAckPayload(subId, [
                  {
                    partitionId: "default",
                    path: "/items/a",
                    revision: 10n,
                    generation: 1n,
                    payload: { status: "open" },
                  },
                ]),
              ),
            });
            this.onmessage?.({
              data: encodeFrame(
                MsgType.SUBSCRIBE_DELTA,
                0,
                buildSubscribeDeltaPayload(subId, "/items/b", 11n, ChangeOp.INSERT, { status: "open" }),
              ),
            });
          });
        } else if (f.header.msgType === MsgType.UNSUBSCRIBE_REQ) {
          unsubReqCount += 1;
          queueMicrotask(() => {
            this.onmessage?.({ data: encodeFrame(MsgType.PONG, f.header.requestId, new Uint8Array(0)) });
          });
        }
      }
      close(): void {
        this.readyState = 3;
        this.onclose?.({ code: 1000, reason: "", wasClean: true });
      }
    }

    const client = new ZdbClient({ url: "ws://fake/ws", WebSocket: CoalescedSubWs });
    await client.connect();
    const watchers = (client as unknown as { watchers: Map<bigint, unknown> }).watchers;

    // 3a. Unfiltered watch() throwing on snapshot
    let unfilteredCalls = 0;
    await assert.rejects(
      () =>
        client.at("/items").watch(() => {
          unfilteredCalls += 1;
          throw new Error("unfiltered snapshot boom");
        }),
      /unfiltered snapshot boom/,
    );
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(unfilteredCalls, 1, "Queued earlyEvents must NOT be replayed after snapshot throw");
    assert.equal(watchers.size, 0, "Watcher must be removed from client map after snapshot throw");
    assert.equal(unsubReqCount, 1, "UNSUBSCRIBE_REQ must be sent to server after unfiltered snapshot throw");

    // Verify a subsequent delta for the old subscription is NOT delivered
    activeWs!.onmessage?.({
      data: encodeFrame(
        MsgType.SUBSCRIBE_DELTA,
        0,
        buildSubscribeDeltaPayload(200n, "/items/c", 12n, ChangeOp.INSERT, { status: "open" }),
      ),
    });
    assert.equal(unfilteredCalls, 1);

    // 3b. Filtered collection.where().watch() throwing on snapshot
    let filteredCalls = 0;
    await assert.rejects(
      () =>
        client
          .collection("/items")
          .where("status", "==", "open")
          .watch(() => {
            filteredCalls += 1;
            throw new Error("filtered snapshot boom");
          }),
      /filtered snapshot boom/,
    );
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(filteredCalls, 1, "Queued earlyEvents must NOT be replayed after filtered snapshot throw");
    assert.equal(watchers.size, 0, "Filtered watcher must be removed from client map after snapshot throw");
    assert.equal(unsubReqCount, 2, "UNSUBSCRIBE_REQ must be sent to server after filtered snapshot throw");

    await client.close();
  }

  // 3c. Early events buffer cap (MAX_EARLY_EVENTS = 10_000) prevents unbounded growth
  {
    let unsubscribed = false;
    const mockTransport: ZdbTransport = {
      defaultClientId: "c1",
      nextMutationId: () => "m1",
      executeQuery: async () => ({
        databaseEpoch: 1n,
        snapshotRevision: 1n,
        count: 0n,
        nextPageCursor: null,
        items: [],
        includedRefs: [],
      }),
      executeExplain: async () => ({
        planKind: "scan",
        indexName: "",
        estimatedCost: 0,
        notes: [],
      }),
      executeMutate: async () => {
        throw new Error("unused");
      },
      executeTx: async () => {
        throw new Error("unused");
      },
      subscribe: async (_path, _kind, cb: WatchCallback<ZdbValue>) => {
        // Flood 10_050 early events synchronously before subscribe() resolves!
        for (let i = 0; i < 10_050; i++) {
          cb({
            type: "delta",
            subscriptionId: 1n,
            deltas: [
              {
                partitionId: "default",
                revision: BigInt(i + 2),
                ordinal: 0,
                txId: BigInt(i + 2),
                mutationId: `m-${i}`,
                recordPath: `/items/${i}`,
                op: ChangeOp.INSERT,
                changedFields: [],
                beforeIndexedFields: ABSENT,
                afterOrDelta: { i },
              },
            ],
          });
        }
        const ack: SubscribeAck = {
          subscriptionId: 1n,
          cursor: {
            databaseEpoch: 1n,
            partitionId: "default",
            revision: 1n,
            queryHash: 0n,
            securityVersion: 1n,
            partitionCursors: [],
          },
          snapshot: [],
          deltas: [],
        };
        return {
          ack,
          unsubscribe: async () => {
            unsubscribed = true;
          },
        };
      },
    };

    const builder = new ZdbBuilder(mockTransport, "/items");
    let deltaCount = 0;
    await assert.rejects(
      () =>
        builder.watch((ev) => {
          if (ev.type === "delta") deltaCount += 1;
        }),
      (err: unknown) => err instanceof ZdbError && err.code === ErrorCode.CURSOR_EXPIRED,
      "earlyEvents overflow (>10_000) must reject with CURSOR_EXPIRED instead of silently dropping deltas",
    );
    assert.equal(deltaCount, 0);
    await new Promise((r) => setTimeout(r, 15));
    assert.equal(unsubscribed, true);
  }
});

// --- 4. Throwing inside onInvalidate callback never causes an unhandledRejection ---

test("Wave 18 L7: throwing inside onInvalidate callback (refreshed & fallback paths) produces zero unhandledRejections", async () => {
  const unhandled: unknown[] = [];
  const onUnhandled = (reason: unknown) => {
    unhandled.push(reason);
  };
  process.on("unhandledRejection", onUnhandled);

  let activeWs: InvalidateWs | null = null;
  let queryMode: "ok" | "fail" = "ok";

  class InvalidateWs implements WebSocketLike {
    readyState = 1;
    binaryType = "arraybuffer";
    onopen: ((ev: unknown) => void) | null = null;
    onmessage: ((ev: { data: unknown }) => void) | null = null;
    onerror: ((ev: unknown) => void) | null = null;
    onclose: ((ev: WebSocketCloseEvent) => void) | null = null;
    constructor(_url: string) {
      activeWs = this;
    }
    send(data: Uint8Array): void {
      const f = decodeFrame(data);
      if (f.header.msgType === MsgType.SUBSCRIBE_REQ) {
        queueMicrotask(() => {
          this.onmessage?.({
            data: encodeFrame(MsgType.SUBSCRIBE_ACK, f.header.requestId, buildSubscribeAckPayload(300n, [])),
          });
        });
      } else if (f.header.msgType === MsgType.QUERY_REQ) {
        queueMicrotask(() => {
          if (queryMode === "ok") {
            this.onmessage?.({
              data: encodeFrame(MsgType.QUERY_RESP, f.header.requestId, buildEmptyQueryRespPayload()),
            });
          } else {
            const w = new ByteWriter(32);
            w.writeU16Le(ErrorCode.INTERNAL_ERROR);
            w.writeString("query failed");
            this.onmessage?.({
              data: encodeFrame(MsgType.ERROR_RESP, f.header.requestId, w.finish()),
            });
          }
        });
      } else if (f.header.msgType === MsgType.UNSUBSCRIBE_REQ) {
        queueMicrotask(() => {
          this.onmessage?.({ data: encodeFrame(MsgType.PONG, f.header.requestId, new Uint8Array(0)) });
        });
      }
    }
    close(): void {
      this.readyState = 3;
      this.onclose?.({ code: 1000, reason: "", wasClean: true });
    }
  }

  const client = new ZdbClient({ url: "ws://fake/ws", WebSocket: InvalidateWs });
  try {
    await client.connect();

    let callNum = 0;
    const unsub = await client
      .collection("/items")
      .where("status", "==", "open")
      .watch(() => {
        callNum += 1;
        if (callNum >= 2) {
          throw new Error(`boom on invalidate delivery #${callNum}`);
        }
      });

    assert.equal(callNum, 1);

    // Trigger VIEW_INVALIDATE when executeQuery succeeds (refreshed !== null)
    queryMode = "ok";
    activeWs!.onmessage?.({
      data: encodeFrame(
        MsgType.SUBSCRIBE_DELTA,
        0,
        buildSubscribeDeltaPayload(300n, "/items", 11n, ChangeOp.VIEW_INVALIDATE, ABSENT),
      ),
    });
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(callNum, 2);

    // Trigger VIEW_INVALIDATE when executeQuery fails (refreshed === null fallback path)
    queryMode = "fail";
    activeWs!.onmessage?.({
      data: encodeFrame(
        MsgType.SUBSCRIBE_DELTA,
        0,
        buildSubscribeDeltaPayload(300n, "/items", 12n, ChangeOp.VIEW_INVALIDATE, ABSENT),
      ),
    });
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(callNum, 3);

    assert.equal(unhandled.length, 0, `Expected 0 unhandledRejections, got: ${String(unhandled)}`);
    await unsub();
  } finally {
    process.off("unhandledRejection", onUnhandled);
    await client.close();
  }
});

// --- 5. Offline cache putRecords revision monotonicity ---

test("Wave 18 L7: NormalizedRecordCache.putRecords never overwrites a higher-revision cached record in the same epoch", async () => {
  const storage = new MemoryStorage();
  const cache = new NormalizedRecordCache(storage);
  await cache.load();

  // Simulate coalesced early deltas already applied at rev 15 (live) and rev 16 (delete tombstone)
  await cache.applyChangeEvent({
    partitionId: "default",
    revision: 15n,
    ordinal: 0,
    txId: 15n,
    mutationId: "m-15",
    recordPath: "/items/a",
    op: ChangeOp.UPDATE,
    changedFields: ["v"],
    beforeIndexedFields: ABSENT,
    afterOrDelta: { v: "newer-delta-15" },
  });
  await cache.applyChangeEvent({
    partitionId: "default",
    revision: 16n,
    ordinal: 0,
    txId: 16n,
    mutationId: "m-16",
    recordPath: "/items/deleted",
    op: ChangeOp.DELETE,
    changedFields: [],
    beforeIndexedFields: ABSENT,
    afterOrDelta: ABSENT,
  });

  // Now a late ack.snapshot arrives with older rev 10 records for /items/a & /items/deleted,
  // plus a new record /items/b at rev 10 and a newer record /items/a-upgrade at rev 20.
  const lateSnapshot: RecordEnvelope[] = [
    {
      partitionId: "default",
      path: "/items/a",
      revision: 10n,
      generation: 1n,
      deleted: false,
      payload: { v: "stale-snapshot-10" },
    },
    {
      partitionId: "default",
      path: "/items/deleted",
      revision: 10n,
      generation: 1n,
      deleted: false,
      payload: { v: "zombie-snapshot-10" },
    },
    {
      partitionId: "default",
      path: "/items/b",
      revision: 10n,
      generation: 1n,
      deleted: false,
      payload: { v: "fresh-b-10" },
    },
  ];

  await cache.putRecords(lateSnapshot);

  // Verify in-memory cache preserved newer revisions and wrote genuinely new record
  const recA = cache.getRecord("/items/a");
  assert.equal(recA?.revision, 15n);
  assert.deepEqual(recA?.payload, { v: "newer-delta-15" });

  const recDeleted = cache.getRecord("/items/deleted");
  assert.equal(recDeleted?.revision, 16n);
  assert.equal(recDeleted?.deleted, true, "Stale snapshot must NEVER resurrect a newer DELETE tombstone");

  const recB = cache.getRecord("/items/b");
  assert.equal(recB?.revision, 10n);
  assert.deepEqual(recB?.payload, { v: "fresh-b-10" });

  // Verify equal or strictly higher revision DOES update
  await cache.putRecords([
    {
      partitionId: "default",
      path: "/items/a",
      revision: 15n,
      generation: 1n,
      deleted: false,
      payload: { v: "same-rev-15" },
    },
    {
      partitionId: "default",
      path: "/items/b",
      revision: 18n,
      generation: 1n,
      deleted: false,
      payload: { v: "upgraded-b-18" },
    },
  ]);
  assert.deepEqual(cache.getRecord("/items/a")?.payload, { v: "same-rev-15" });
  assert.equal(cache.getRecord("/items/b")?.revision, 18n);
  assert.deepEqual(cache.getRecord("/items/b")?.payload, { v: "upgraded-b-18" });

  // Verify durable storage agrees after reload
  const reloaded = new NormalizedRecordCache(storage);
  await reloaded.load();
  assert.equal(reloaded.getRecord("/items/a")?.revision, 15n);
  assert.equal(reloaded.getRecord("/items/deleted")?.deleted, true);
  assert.equal(reloaded.getRecord("/items/b")?.revision, 18n);

  // Verify after resetForEpochChange, lower revisions from the new epoch ARE accepted cleanly
  await cache.resetForEpochChange(2n);
  await cache.putRecords([
    {
      partitionId: "default",
      path: "/items/a",
      revision: 1n,
      generation: 1n,
      deleted: false,
      payload: { v: "new-epoch-rev-1" },
    },
  ]);
  assert.equal(cache.getRecord("/items/a")?.revision, 1n);
  assert.deepEqual(cache.getRecord("/items/a")?.payload, { v: "new-epoch-rev-1" });
});
