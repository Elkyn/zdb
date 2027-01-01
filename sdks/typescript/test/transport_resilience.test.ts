import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import net from "node:net";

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
import { NodeWebSocket, WS_CLOSED, WS_OPEN } from "../src/node_ws.ts";
import { MemoryStorage, NormalizedRecordCache } from "../src/offline/index.ts";

const WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

function makeServerWsFrame(opcode: number, payload: Uint8Array, fin = true): Buffer {
  const len = payload.length;
  let hdr: Buffer;
  const b0 = (fin ? 0x80 : 0x00) | (opcode & 0x0f);
  if (len < 126) {
    hdr = Buffer.from([b0, len]);
  } else if (len < 65536) {
    hdr = Buffer.alloc(4);
    hdr[0] = b0;
    hdr[1] = 126;
    hdr.writeUInt16BE(len, 2);
  } else {
    hdr = Buffer.alloc(10);
    hdr[0] = b0;
    hdr[1] = 127;
    hdr.writeBigUInt64BE(BigInt(len), 2);
  }
  return Buffer.concat([hdr, Buffer.from(payload.buffer, payload.byteOffset, payload.byteLength)]);
}

interface ParsedClientWsFrame {
  fin: boolean;
  opcode: number;
  masked: boolean;
  payload: Buffer;
  consumed: number;
}

function tryParseClientWsFrame(buf: Buffer): ParsedClientWsFrame | null {
  if (buf.length < 2) return null;
  const b0 = buf[0];
  const b1 = buf[1];
  const fin = (b0 & 0x80) !== 0;
  const opcode = b0 & 0x0f;
  const masked = (b1 & 0x80) !== 0;
  let payloadLen = b1 & 0x7f;
  let off = 2;
  if (payloadLen === 126) {
    if (buf.length < 4) return null;
    payloadLen = buf.readUInt16BE(2);
    off = 4;
  } else if (payloadLen === 127) {
    if (buf.length < 10) return null;
    payloadLen = Number(buf.readBigUInt64BE(2));
    off = 10;
  }
  const maskLen = masked ? 4 : 0;
  const total = off + maskLen + payloadLen;
  if (buf.length < total) return null;
  const payload = Buffer.alloc(payloadLen);
  if (masked) {
    const mask = buf.subarray(off, off + 4);
    const dataStart = off + 4;
    for (let i = 0; i < payloadLen; i++) {
      payload[i] = buf[dataStart + i] ^ mask[i & 3];
    }
  } else {
    buf.copy(payload, 0, off, off + payloadLen);
  }
  return { fin, opcode, masked, payload, consumed: total };
}

function writeChangeEvent(
  w: ByteWriter,
  ev: {
    partitionId: string;
    revision: bigint;
    ordinal: number;
    txId: bigint;
    mutationId: string;
    recordPath: string;
    op: ChangeOp;
    afterOrDelta: ZdbValue;
  },
): void {
  w.writeString(ev.partitionId);
  w.writeU64Le(ev.revision);
  w.writeU32Le(ev.ordinal);
  w.writeU64Le(ev.txId);
  w.writeString(ev.mutationId);
  w.writeString(ev.recordPath);
  w.writeU8(ev.op);
  w.writeU32Le(0); // changedFields
  w.writeRaw(encodeValue(ABSENT, { preserveAbsent: true })); // beforeIndexedFields
  w.writeRaw(encodeValue(ev.afterOrDelta, { preserveAbsent: true }));
}

function buildSubscribeAckPayload(
  subscriptionId: bigint,
  snapshot: Array<{ partitionId: string; path: string; revision: bigint; generation: bigint; payload: ZdbValue }>,
): Uint8Array {
  const w = new ByteWriter(256);
  w.writeU64Le(subscriptionId);
  // Cursor
  w.writeU64Le(1n); // databaseEpoch
  w.writeString("default"); // partitionId
  w.writeU64Le(10n); // revision
  w.writeU64Le(0n); // queryHash
  w.writeU64Le(1n); // securityVersion
  w.writeU32Le(0); // partitionCursors.length
  // Snapshot records
  w.writeU32Le(snapshot.length);
  for (const r of snapshot) {
    w.writeString(r.partitionId);
    w.writeString(r.path);
    w.writeU64Le(r.revision);
    w.writeU64Le(r.generation);
    w.writeU8(0); // deleted = false
    w.writeRaw(encodeValue(r.payload));
  }
  // Initial deltas = 0
  w.writeU32Le(0);
  return w.finish();
}

function buildSubscribeDeltaPayload(
  subscriptionId: bigint,
  recordPath: string,
  revision: bigint,
  payload: ZdbValue,
): Uint8Array {
  const w = new ByteWriter(256);
  w.writeU64Le(subscriptionId);
  w.writeU64Le(1n); // databaseEpoch
  w.writeU64Le(1n); // securityVersion
  w.writeU32Le(1); // 1 ChangeEvent
  writeChangeEvent(w, {
    partitionId: "default",
    revision,
    ordinal: 0,
    txId: revision,
    mutationId: `m-${revision}`,
    recordPath,
    op: ChangeOp.INSERT,
    afterOrDelta: payload,
  });
  return w.finish();
}

function buildErrorRespPayload(code: ErrorCode, message: string): Uint8Array {
  const w = new ByteWriter(64);
  w.writeU16Le(code);
  w.writeString(message);
  return w.finish();
}

// --- 1. Coalesced SUBSCRIBE_ACK + SUBSCRIBE_DELTA in a single TCP chunk ---

test("Coalesced SUBSCRIBE_ACK + SUBSCRIBE_DELTA in one TCP write is delivered (direct subscribe, watch, filtered watch)", async () => {
  const sockets = new Set<net.Socket>();
  let nextSubId = 100n;

  const srv = net.createServer((socket) => {
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
    let handshakeDone = false;
    let rx = Buffer.alloc(0);

    socket.on("data", (chunk) => {
      rx = Buffer.concat([rx, chunk]);
      if (!handshakeDone) {
        const hdrEnd = rx.indexOf("\r\n\r\n");
        if (hdrEnd === -1) return;
        const keyMatch = rx.toString("latin1", 0, hdrEnd).match(/Sec-WebSocket-Key:\s*([^\r\n]+)/i);
        if (!keyMatch) return;
        const accept = crypto.createHash("sha1").update(keyMatch[1].trim() + WS_GUID).digest("base64");
        socket.write(
          `HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`,
        );
        handshakeDone = true;
        rx = rx.subarray(hdrEnd + 4);
      }

      while (true) {
        const frame = tryParseClientWsFrame(rx);
        if (!frame) break;
        rx = rx.subarray(frame.consumed);
        if (frame.opcode === 0x08) {
          socket.write(makeServerWsFrame(0x08, Buffer.alloc(0)));
          socket.end();
          return;
        }
        if (frame.opcode !== 0x02) continue;
        const zdb = decodeFrame(frame.payload);
        if (zdb.header.msgType === MsgType.SUBSCRIBE_REQ) {
          const subId = nextSubId++;
          const ackFrame = makeServerWsFrame(
            0x02,
            encodeFrame(
              MsgType.SUBSCRIBE_ACK,
              zdb.header.requestId,
              buildSubscribeAckPayload(subId, [
                {
                  partitionId: "default",
                  path: "/items/a",
                  revision: 10n,
                  generation: 1n,
                  payload: { status: "open", v: 1 },
                },
              ]),
            ),
          );
          const deltaFrame = makeServerWsFrame(
            0x02,
            encodeFrame(
              MsgType.SUBSCRIBE_DELTA,
              0,
              buildSubscribeDeltaPayload(subId, "/items/b", 11n, { status: "open", v: 2 }),
            ),
          );
          // Write BOTH SUBSCRIBE_ACK and SUBSCRIBE_DELTA in ONE single TCP write!
          socket.write(Buffer.concat([ackFrame, deltaFrame]));
        } else if (zdb.header.msgType === MsgType.UNSUBSCRIBE_REQ) {
          socket.write(makeServerWsFrame(0x02, encodeFrame(MsgType.PONG, zdb.header.requestId, new Uint8Array(0))));
        }
      }
    });
  });

  await new Promise<void>((resolve) => srv.listen(0, "127.0.0.1", () => resolve()));
  const { port } = srv.address() as net.AddressInfo;

  const client = new ZdbClient({ url: `ws://127.0.0.1:${port}/ws`, transport: "node" });
  try {
    await client.connect();

    // 1a. Direct client.subscribe()
    const directEvents: WatchEvent<ZdbValue>[] = [];
    const { ack, unsubscribe: unsub1 } = await client.subscribe(
      "/items",
      SubscriptionKind.DIRECT_COLLECTION,
      (ev) => directEvents.push(ev),
    );
    assert.equal(ack.snapshot.length, 1);
    assert.equal(directEvents.length, 1, "Coalesced SUBSCRIBE_DELTA must NOT be dropped");
    assert.equal(directEvents[0].type, "delta");
    assert.equal(directEvents[0].deltas?.[0].recordPath, "/items/b");
    await unsub1();

    // 1b. Unfiltered builder.watch(): snapshot MUST precede coalesced delta!
    const watchEvents: WatchEvent<ZdbValue>[] = [];
    const unsub2 = await client.at("/items").watch((ev) => watchEvents.push(ev));
    assert.equal(watchEvents.length, 2, "Unfiltered watch must receive snapshot + coalesced delta");
    assert.equal(watchEvents[0].type, "snapshot");
    assert.equal(watchEvents[1].type, "delta");
    assert.equal(watchEvents[1].deltas?.[0].recordPath, "/items/b");
    await unsub2();

    // 1c. Filtered collection.where().watch(): snapshot MUST precede coalesced delta and preserve both records!
    const filteredEvents: WatchEvent<Record<string, ZdbValue>>[] = [];
    const unsub3 = await client
      .collection("/items")
      .where("status", "==", "open")
      .watch((ev) => filteredEvents.push(ev));
    assert.equal(filteredEvents.length, 2, "Filtered watch must receive snapshot + coalesced delta");
    assert.equal(filteredEvents[0].type, "snapshot");
    assert.equal(filteredEvents[0].snapshot?.length, 1);
    assert.equal(filteredEvents[1].type, "delta");
    assert.equal(filteredEvents[1].deltas?.[0].recordPath, "/items/b");
    assert.equal(filteredEvents[1].snapshot?.length, 2);
    await unsub3();
  } finally {
    await client.close();
    for (const s of sockets) s.destroy();
    await new Promise<void>((resolve) => srv.close(() => resolve()));
  }
});

// --- 2. Coalesced HTTP 101 + 24 KiB binary frame in ONE TCP write (and oversized header rejection) ---

test("NodeWebSocket accepts HTTP 101 coalesced with 24 KiB binary frame and rejects >16 KiB headers", async () => {
  const sockets = new Set<net.Socket>();
  const payload24k = crypto.randomBytes(24 * 1024);
  let mode: "coalesced-24k" | "oversized-hdr" = "coalesced-24k";

  const srv = net.createServer((socket) => {
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
    socket.once("data", (chunk) => {
      const keyMatch = chunk.toString("latin1").match(/Sec-WebSocket-Key:\s*([^\r\n]+)/i);
      if (!keyMatch) return;
      const accept = crypto.createHash("sha1").update(keyMatch[1].trim() + WS_GUID).digest("base64");
      if (mode === "coalesced-24k") {
        const hdr = Buffer.from(
          `HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`,
          "latin1",
        );
        const frame = makeServerWsFrame(0x02, payload24k);
        socket.write(Buffer.concat([hdr, frame]));
      } else {
        const giantHeader = `X-Pad: ${"a".repeat(17 * 1024)}\r\n`;
        socket.write(
          `HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n${giantHeader}Sec-WebSocket-Accept: ${accept}\r\n\r\n`,
        );
      }
    });
  });

  await new Promise<void>((resolve) => srv.listen(0, "127.0.0.1", () => resolve()));
  const { port } = srv.address() as net.AddressInfo;

  try {
    // 2a. Coalesced 24 KiB frame succeeds
    mode = "coalesced-24k";
    const received = await new Promise<Buffer>((resolve, reject) => {
      const ws = new NodeWebSocket(`ws://127.0.0.1:${port}/ws`);
      ws.onmessage = (ev) => {
        const copy = Buffer.from(ev.data as Uint8Array);
        ws.close();
        resolve(copy);
      };
      ws.onerror = (err) => reject(err);
    });
    assert.equal(received.length, payload24k.length);
    assert.deepEqual(received, payload24k);

    // 2b. Actual >16 KiB HTTP headers are still rejected
    mode = "oversized-hdr";
    const err = await new Promise<Error>((resolve) => {
      const ws = new NodeWebSocket(`ws://127.0.0.1:${port}/ws`);
      ws.onerror = (e) => resolve(e as Error);
    });
    assert.match(err.message, /16 KiB/i);
  } finally {
    for (const s of sockets) s.destroy();
    await new Promise<void>((resolve) => srv.close(() => resolve()));
  }
});

// --- 3. Stalled server handshake timeout ---

test("Stalled server without HTTP 101 triggers handshakeTimeoutMs on NodeWebSocket and ZdbClient", async () => {
  const sockets = new Set<net.Socket>();
  const srv = net.createServer((socket) => {
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
    // Intentionally accept TCP and never send HTTP 101
  });

  await new Promise<void>((resolve) => srv.listen(0, "127.0.0.1", () => resolve()));
  const { port } = srv.address() as net.AddressInfo;

  try {
    // 3a. NodeWebSocket handshakeTimeoutMs
    const t0 = Date.now();
    const wsErr = await new Promise<Error>((resolve) => {
      const ws = new NodeWebSocket(`ws://127.0.0.1:${port}/ws`, { handshakeTimeoutMs: 75 });
      ws.onerror = (e) => resolve(e as Error);
    });
    const elapsed = Date.now() - t0;
    assert.match(wsErr.message, /handshake timed out/i);
    assert.ok(elapsed >= 50 && elapsed < 1000, `Expected ~75ms timeout, got ${elapsed}ms`);

    // 3b. ZdbClient handshakeTimeoutMs
    const client = new ZdbClient({
      url: `ws://127.0.0.1:${port}/ws`,
      handshakeTimeoutMs: 75,
      transport: "node",
    });
    await assert.rejects(() => client.connect(), /handshake timed out/i);
    assert.equal(client.connectionState, "disconnected");
  } finally {
    for (const s of sockets) s.destroy();
    await new Promise<void>((resolve) => srv.close(() => resolve()));
  }
});

// --- 4. RFC 6455 Close frame compliance: empty Close echo, blackholed FIN timer, forbidden codes, strict UTF-8, wasClean ---

test("Empty server Close echoes empty Close (never 1005), closes without FIN, validates codes & UTF-8, and honest wasClean", async () => {
  const sockets = new Set<net.Socket>();
  let serverMode:
    | "empty-close-no-fin"
    | "forbidden-code"
    | "bad-close-utf8"
    | "bad-text-utf8"
    | "blackhole-local-close" = "empty-close-no-fin";
  let forbiddenCode = 1005;
  const closeCapture: { echoedPayload: Buffer | null } = { echoedPayload: null };

  const srv = net.createServer({ allowHalfOpen: true }, (socket) => {
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
    let handshakeDone = false;
    let rx = Buffer.alloc(0);

    socket.on("data", (chunk) => {
      rx = Buffer.concat([rx, chunk]);
      if (!handshakeDone) {
        const hdrEnd = rx.indexOf("\r\n\r\n");
        if (hdrEnd === -1) return;
        const keyMatch = rx.toString("latin1", 0, hdrEnd).match(/Sec-WebSocket-Key:\s*([^\r\n]+)/i);
        if (!keyMatch) return;
        const accept = crypto.createHash("sha1").update(keyMatch[1].trim() + WS_GUID).digest("base64");
        socket.write(
          `HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`,
        );
        handshakeDone = true;
        rx = rx.subarray(hdrEnd + 4);

        if (serverMode === "empty-close-no-fin") {
          // Send EMPTY Close frame and NEVER send TCP FIN!
          socket.write(makeServerWsFrame(0x08, Buffer.alloc(0)));
        } else if (serverMode === "forbidden-code") {
          const p = Buffer.alloc(2);
          p.writeUInt16BE(forbiddenCode, 0);
          socket.write(makeServerWsFrame(0x08, p));
        } else if (serverMode === "bad-close-utf8") {
          const p = Buffer.from([0x03, 0xe8, 0xff, 0xfe]); // code 1000 + invalid UTF-8
          socket.write(makeServerWsFrame(0x08, p));
        } else if (serverMode === "bad-text-utf8") {
          socket.write(makeServerWsFrame(0x01, Buffer.from([0x61, 0xff, 0x62])));
        }
      }

      while (true) {
        const frame = tryParseClientWsFrame(rx);
        if (!frame) break;
        rx = rx.subarray(frame.consumed);
        if (frame.opcode === 0x08 && serverMode === "empty-close-no-fin") {
          closeCapture.echoedPayload = Buffer.from(frame.payload);
          // Deliberately do NOT call socket.end() to verify 200ms closeTimer closes cleanly!
        }
      }
    });
  });

  await new Promise<void>((resolve) => srv.listen(0, "127.0.0.1", () => resolve()));
  const { port } = srv.address() as net.AddressInfo;

  try {
    // 4a. Empty peer Close frame -> client MUST echo 0-byte Close (never 1005) and close via 200ms timer even without FIN
    serverMode = "empty-close-no-fin";
    closeCapture.echoedPayload = null;
    const t0 = Date.now();
    const closeEv = await new Promise<WebSocketCloseEvent>((resolve, reject) => {
      const ws = new NodeWebSocket(`ws://127.0.0.1:${port}/ws`);
      ws.onerror = (e) => reject(e);
      ws.onclose = (ev) => resolve(ev);
    });
    const elapsed = Date.now() - t0;
    const echoed = ((): Buffer | null => closeCapture.echoedPayload)();
    assert.ok(echoed !== null, "Server should have received echoed Close frame");
    assert.equal(echoed.length, 0, "Echoed Close frame MUST be empty (never wire code 1005)");
    assert.equal(closeEv.code, 1005);
    assert.equal(closeEv.wasClean, true);
    assert.ok(elapsed < 1500, `Close without peer FIN should complete via 200ms timer, took ${elapsed}ms`);

    // 4b. Forbidden wire Close codes rejected with protocol error 1002
    serverMode = "forbidden-code";
    for (const badCode of [999, 1004, 1005, 1006, 1015, 5000]) {
      forbiddenCode = badCode;
      const err = await new Promise<Error>((resolve) => {
        const ws = new NodeWebSocket(`ws://127.0.0.1:${port}/ws`);
        ws.onerror = (e) => resolve(e as Error);
      });
      assert.match(err.message, /Invalid WebSocket Close status code/i, `Code ${badCode} must be rejected`);
    }

    // 4c. Invalid UTF-8 in Close reason rejected
    serverMode = "bad-close-utf8";
    const errCloseUtf8 = await new Promise<Error>((resolve) => {
      const ws = new NodeWebSocket(`ws://127.0.0.1:${port}/ws`);
      ws.onerror = (e) => resolve(e as Error);
    });
    assert.match(errCloseUtf8.message, /Invalid UTF-8/i);

    // 4d. Invalid UTF-8 in Text frame rejected
    serverMode = "bad-text-utf8";
    const errTextUtf8 = await new Promise<Error>((resolve) => {
      const ws = new NodeWebSocket(`ws://127.0.0.1:${port}/ws`);
      ws.onerror = (e) => resolve(e as Error);
    });
    assert.match(errTextUtf8.message, /Invalid UTF-8/i);

    // 4e. Local ws.close() against blackholed peer (never echoes Close) -> wasClean MUST be false
    serverMode = "blackhole-local-close";
    const blackholeClose = await new Promise<WebSocketCloseEvent>((resolve, reject) => {
      const ws = new NodeWebSocket(`ws://127.0.0.1:${port}/ws`);
      ws.onerror = (e) => reject(e);
      ws.onopen = () => ws.close(1000, "client-bye");
      ws.onclose = (ev) => resolve(ev);
    });
    assert.equal(blackholeClose.wasClean, false, "Local close without peer Close reply must report wasClean=false");
  } finally {
    for (const s of sockets) s.destroy();
    await new Promise<void>((resolve) => srv.close(() => resolve()));
  }
});

// --- 5. Multi-line Connection header, exact token check, CRLF header injection guard, non-minimal extended length ---

test("Multi-line Connection header succeeds, substring spoof fails, CRLF headers throw, non-minimal lengths fail", async () => {
  // 5a. CRLF header injection guard throws synchronously
  assert.throws(
    () => new NodeWebSocket("ws://127.0.0.1:1/ws", { headers: { "X-Auth": "ok\r\nX-Evil: injected" } }),
    /Invalid WebSocket header/i,
  );
  assert.throws(
    () => new NodeWebSocket("ws://127.0.0.1:1/ws", { headers: { "X-Bad\nName": "val" } }),
    /Invalid WebSocket header/i,
  );

  const sockets = new Set<net.Socket>();
  let mode: "multiline-conn" | "fake-conn-substr" | "non-minimal-126" | "non-minimal-127" = "multiline-conn";

  const srv = net.createServer((socket) => {
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
    socket.once("data", (chunk) => {
      const keyMatch = chunk.toString("latin1").match(/Sec-WebSocket-Key:\s*([^\r\n]+)/i);
      if (!keyMatch) return;
      const accept = crypto.createHash("sha1").update(keyMatch[1].trim() + WS_GUID).digest("base64");
      if (mode === "multiline-conn") {
        socket.write(
          `HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nConnection: keep-alive\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`,
        );
        socket.write(makeServerWsFrame(0x02, Buffer.from("multi-ok")));
      } else if (mode === "fake-conn-substr") {
        socket.write(
          `HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: upgrade-insecure-requests\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`,
        );
      } else if (mode === "non-minimal-126") {
        socket.write(
          `HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`,
        );
        // len7=126 with 16-bit length = 10 (< 126 -> non-minimal!)
        const badFrame = Buffer.alloc(4 + 10);
        badFrame[0] = 0x82;
        badFrame[1] = 126;
        badFrame.writeUInt16BE(10, 2);
        socket.write(badFrame);
      } else if (mode === "non-minimal-127") {
        socket.write(
          `HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`,
        );
        // len7=127 with 64-bit length = 200 (< 65536 -> non-minimal!)
        const badFrame = Buffer.alloc(10 + 200);
        badFrame[0] = 0x82;
        badFrame[1] = 127;
        badFrame.writeBigUInt64BE(200n, 2);
        socket.write(badFrame);
      }
    });
  });

  await new Promise<void>((resolve) => srv.listen(0, "127.0.0.1", () => resolve()));
  const { port } = srv.address() as net.AddressInfo;

  try {
    // 5b. Multi-line Connection: Upgrade + Connection: keep-alive succeeds
    mode = "multiline-conn";
    const msg = await new Promise<string>((resolve, reject) => {
      const ws = new NodeWebSocket(`ws://127.0.0.1:${port}/ws`);
      ws.onmessage = (ev) => {
        const s = Buffer.from(ev.data as Uint8Array).toString("utf8");
        ws.close();
        resolve(s);
      };
      ws.onerror = (e) => reject(e);
    });
    assert.equal(msg, "multi-ok");

    // 5c. Substring "upgrade-insecure-requests" MUST fail exact token check
    mode = "fake-conn-substr";
    const fakeErr = await new Promise<Error>((resolve) => {
      const ws = new NodeWebSocket(`ws://127.0.0.1:${port}/ws`);
      ws.onerror = (e) => resolve(e as Error);
    });
    assert.match(fakeErr.message, /Sec-WebSocket-Accept/i);

    // 5d. Non-minimal 16-bit length rejected
    mode = "non-minimal-126";
    const err126 = await new Promise<Error>((resolve) => {
      const ws = new NodeWebSocket(`ws://127.0.0.1:${port}/ws`);
      ws.onerror = (e) => resolve(e as Error);
    });
    assert.match(err126.message, /Non-minimal 16-bit/i);

    // 5e. Non-minimal 64-bit length rejected
    mode = "non-minimal-127";
    const err127 = await new Promise<Error>((resolve) => {
      const ws = new NodeWebSocket(`ws://127.0.0.1:${port}/ws`);
      ws.onerror = (e) => resolve(e as Error);
    });
    assert.match(err127.message, /Non-minimal 64-bit/i);

    // 5f. stashRemainder copies small remainders (<=4096 bytes) instead of pinning multi-MB TCP buffers
    {
      const ws = new NodeWebSocket(`ws://127.0.0.1:${port}/ws`);
      const bigSlab = Buffer.alloc(65_536, 0x7f);
      (ws as unknown as { stashRemainder: (b: Buffer, off: number, needed: number) => void }).stashRemainder(
        bigSlab,
        bigSlab.length - 8,
        16,
      );
      const stashed = (ws as unknown as { pendingChunks: Buffer[] }).pendingChunks[0];
      assert.equal(stashed.length, 8);
      assert.notEqual(stashed.buffer, bigSlab.buffer, "Small remainder must be copied so large TCP slab can be GC'd");
      ws.close();
    }
  } finally {
    for (const s of sockets) s.destroy();
    await new Promise<void>((resolve) => srv.close(() => resolve()));
  }
});

// --- 6. ZdbClient lifecycle: close() during connect(), auth failure cleanup, stale socket onclose, sync send() throw, global WS copy, watcher throw, disconnected Promises ---

test("ZdbClient lifecycle: close() during connect(), auth failure cleanup, stale socket isolation, sync send() throw, global WS frame isolation, watcher catch, disconnected Promises", async () => {
  // 6a. close() during in-flight connect() cancels cleanly & closes underlying socket
  {
    const createdSockets: Array<{ closed: boolean; triggerOpen: () => void }> = [];
    class DeferredWs implements WebSocketLike {
      readyState = 0;
      binaryType = "arraybuffer";
      onopen: ((ev: unknown) => void) | null = null;
      onmessage: ((ev: { data: unknown }) => void) | null = null;
      onerror: ((ev: unknown) => void) | null = null;
      onclose: ((ev: WebSocketCloseEvent) => void) | null = null;
      closed = false;
      constructor(_url: string) {
        createdSockets.push(this);
      }
      triggerOpen(): void {
        this.readyState = 1;
        this.onopen?.({});
      }
      send(): void {}
      close(): void {
        this.closed = true;
        this.readyState = 3;
      }
    }

    const client = new ZdbClient({ url: "ws://fake/ws", WebSocket: DeferredWs });
    const connectP = client.connect();
    // Wait a tick for createSocket()
    await new Promise((r) => setTimeout(r, 5));
    assert.equal(createdSockets.length, 1);
    await client.close();
    await assert.rejects(connectP, /cancelled/i);
    assert.equal(createdSockets[0].closed, true, "In-flight connecting socket must be closed by client.close()");
    assert.equal(client.connectionState, "disconnected");
  }

  // 6b. Auth failure during connect({ token }) closes underlying socket before rethrowing
  {
    let closedAfterAuthFail = false;
    class AuthRejectWs implements WebSocketLike {
      readyState = 0;
      binaryType = "arraybuffer";
      onopen: ((ev: unknown) => void) | null = null;
      onmessage: ((ev: { data: unknown }) => void) | null = null;
      onerror: ((ev: unknown) => void) | null = null;
      onclose: ((ev: WebSocketCloseEvent) => void) | null = null;
      constructor(_url: string) {
        queueMicrotask(() => {
          this.readyState = 1;
          this.onopen?.({});
        });
      }
      send(data: Uint8Array): void {
        const f = decodeFrame(data);
        const errFrame = encodeFrame(
          MsgType.ERROR_RESP,
          f.header.requestId,
          buildErrorRespPayload(ErrorCode.PERMISSION_DENIED, "bad token"),
        );
        queueMicrotask(() => this.onmessage?.({ data: errFrame }));
      }
      close(): void {
        closedAfterAuthFail = true;
        this.readyState = 3;
        queueMicrotask(() => this.onclose?.({ code: 1000, reason: "", wasClean: true }));
      }
    }

    const client = new ZdbClient({ url: "ws://fake/ws", token: "bad", WebSocket: AuthRejectWs });
    await assert.rejects(() => client.connect(), /bad token/i);
    assert.equal(closedAfterAuthFail, true, "Socket must be closed cleanly when initial auth fails");
    assert.equal(client.connectionState, "disconnected");
  }

  // 6c. Stale socket onclose does NOT wipe replacement socket's pending RPCs
  {
    const instances: ControlledWs[] = [];
    class ControlledWs implements WebSocketLike {
      readyState = 0;
      binaryType = "arraybuffer";
      onopen: ((ev: unknown) => void) | null = null;
      onmessage: ((ev: { data: unknown }) => void) | null = null;
      onerror: ((ev: unknown) => void) | null = null;
      onclose: ((ev: WebSocketCloseEvent) => void) | null = null;
      pendingFrames: Uint8Array[] = [];
      constructor(_url: string) {
        instances.push(this);
        queueMicrotask(() => {
          this.readyState = 1;
          this.onopen?.({});
        });
      }
      send(data: Uint8Array): void {
        this.pendingFrames.push(data);
      }
      replyAllPongs(): void {
        for (const raw of this.pendingFrames.splice(0)) {
          const f = decodeFrame(raw);
          this.onmessage?.({ data: encodeFrame(MsgType.PONG, f.header.requestId, f.payload) });
        }
      }
      close(): void {
        this.readyState = 3;
        // Deliberately do NOT fire onclose immediately; test will fire stale onclose AFTER socket 2 opens!
      }
    }

    const client = new ZdbClient({ url: "ws://fake/ws", WebSocket: ControlledWs });
    await client.connect();
    const ws1 = instances[0];
    const rpcOnWs1 = client.ping(new Uint8Array([1]));

    // Simulate reconnect creating ws2 while ws1's onclose hasn't fired yet
    (client as unknown as { ws: WebSocketLike | null }).ws = null;
    await client.connect();
    const ws2 = instances[1];
    const rpcOnWs2 = client.ping(new Uint8Array([2]));

    // Now fire STALE ws1.onclose!
    ws1.onclose?.({ code: 1006, reason: "stale", wasClean: false });

    // RPC on ws1 MUST be rejected, while RPC on ws2 MUST survive and resolve!
    await assert.rejects(rpcOnWs1, /WebSocket connection closed/i);
    ws2.replyAllPongs();
    const pong2 = await rpcOnWs2;
    assert.deepEqual(pong2, new Uint8Array([2]));

    // Clean close
    ws2.close = () => {
      ws2.readyState = 3;
      ws2.onclose?.({ code: 1000, reason: "", wasClean: true });
    };
    await client.close();
  }

  // 6d. Sync ws.send() throw cleans up pending map and rejects cleanly
  {
    let throwNext = true;
    class ThrowingSendWs implements WebSocketLike {
      readyState = 1;
      binaryType = "arraybuffer";
      onopen: ((ev: unknown) => void) | null = null;
      onmessage: ((ev: { data: unknown }) => void) | null = null;
      onerror: ((ev: unknown) => void) | null = null;
      onclose: ((ev: WebSocketCloseEvent) => void) | null = null;
      send(data: Uint8Array): void {
        if (throwNext) {
          throwNext = false;
          throw new Error("socket send failed synchronously");
        }
        const f = decodeFrame(data);
        queueMicrotask(() => this.onmessage?.({ data: encodeFrame(MsgType.PONG, f.header.requestId, f.payload) }));
      }
      close(): void {
        this.readyState = 3;
        this.onclose?.({ code: 1000, reason: "", wasClean: true });
      }
    }

    const client = new ZdbClient({ url: "ws://fake/ws", WebSocket: ThrowingSendWs });
    await client.connect();
    await assert.rejects(() => client.ping(new Uint8Array([9])), /socket send failed synchronously/i);
    const pendingMap = (client as unknown as { pending: Map<number, unknown> }).pending;
    assert.equal(pendingMap.size, 0, "Pending RPC must be cleaned up after sync ws.send() throw");
    // Subsequent RPC still works
    const pong = await client.ping(new Uint8Array([42]));
    assert.deepEqual(pong, new Uint8Array([42]));
    await client.close();
  }

  // 6e. globalThis.WebSocket (transport: "websocket") receives independent copied buffers (no ByteWriter aliasing!)
  {
    const savedGlobalWs = globalThis.WebSocket;
    const capturedBuffers: Uint8Array[] = [];
    class MockGlobalWs implements WebSocketLike {
      readyState = 1;
      binaryType = "arraybuffer";
      onopen: ((ev: unknown) => void) | null = null;
      onmessage: ((ev: { data: unknown }) => void) | null = null;
      onerror: ((ev: unknown) => void) | null = null;
      onclose: ((ev: WebSocketCloseEvent) => void) | null = null;
      send(data: Uint8Array): void {
        // Store reference WITHOUT copying (simulates async browser/Undici send queue!)
        capturedBuffers.push(data);
      }
      flush(): void {
        for (const buf of capturedBuffers) {
          const f = decodeFrame(buf);
          this.onmessage?.({ data: encodeFrame(MsgType.PONG, f.header.requestId, f.payload) });
        }
      }
      close(): void {
        this.readyState = 3;
        this.onclose?.({ code: 1000, reason: "", wasClean: true });
      }
    }

    let inst: MockGlobalWs | null = null;
    (globalThis as unknown as { WebSocket: unknown }).WebSocket = class extends MockGlobalWs {
      constructor(_url: string) {
        super();
        inst = this;
      }
    };

    try {
      const client = new ZdbClient({ url: "ws://global-mock/ws", transport: "websocket" });
      await client.connect();
      // Pipeline 3 concurrent RPCs BEFORE any are flushed!
      const p1 = client.ping(new Uint8Array([1, 1, 1]));
      const p2 = client.ping(new Uint8Array([2, 2, 2]));
      const p3 = client.ping(new Uint8Array([3, 3, 3]));
      assert.equal(capturedBuffers.length, 3);
      // Verify distinct ArrayBuffers (zero aliasing!)
      assert.notEqual(capturedBuffers[0].buffer, capturedBuffers[1].buffer);
      assert.notEqual(capturedBuffers[1].buffer, capturedBuffers[2].buffer);
      inst!.flush();
      assert.deepEqual(await p1, new Uint8Array([1, 1, 1]));
      assert.deepEqual(await p2, new Uint8Array([2, 2, 2]));
      assert.deepEqual(await p3, new Uint8Array([3, 3, 3]));
      await client.close();
    } finally {
      (globalThis as unknown as { WebSocket: unknown }).WebSocket = savedGlobalWs;
    }
  }

  // 6f. Throwing watcher callback + ws.onerror forward to onError without tearing down socket
  {
    const reportedErrors: Error[] = [];
    let activeWs: WatcherTestWs | null = null;
    class WatcherTestWs implements WebSocketLike {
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
          queueMicrotask(() =>
            this.onmessage?.({
              data: encodeFrame(MsgType.SUBSCRIBE_ACK, f.header.requestId, buildSubscribeAckPayload(77n, [])),
            }),
          );
        } else if (f.header.msgType === MsgType.PING) {
          queueMicrotask(() => this.onmessage?.({ data: encodeFrame(MsgType.PONG, f.header.requestId, f.payload) }));
        }
      }
      close(): void {
        this.readyState = 3;
        this.onclose?.({ code: 1000, reason: "", wasClean: true });
      }
    }

    const client = new ZdbClient({
      url: "ws://fake/ws",
      WebSocket: WatcherTestWs,
      onError: (err) => reportedErrors.push(err),
    });
    await client.connect();
    await client.subscribe("/docs", SubscriptionKind.DIRECT_COLLECTION, () => {
      throw new Error("boom in user watcher");
    });

    // Deliver a delta that triggers throwing watcher callback
    activeWs!.onmessage?.({
      data: encodeFrame(MsgType.SUBSCRIBE_DELTA, 0, buildSubscribeDeltaPayload(77n, "/docs/1", 1n, { ok: true })),
    });
    // Also trigger ws.onerror
    activeWs!.onerror?.(new Error("transport glitch"));

    assert.equal(reportedErrors.length, 2);
    assert.match(reportedErrors[0].message, /boom in user watcher/);
    assert.match(reportedErrors[1].message, /transport glitch/);
    // Connection MUST still be open and healthy!
    const pong = await client.ping(new Uint8Array([5, 6]));
    assert.deepEqual(pong, new Uint8Array([5, 6]));
    await client.close();
  }

  // 6g. nextReqId wraps safely from 0xffffffff -> 1 and nextMutationId includes 128-bit mutPrefix + per-mutation entropy <= 64 bytes
  {
    const client = new ZdbClient({ url: "ws://127.0.0.1:1/ws", clientId: "very-long-device-identifier-that-must-not-overflow-64b" });
    const mutId1 = client.nextMutationId();
    const mutId2 = client.nextMutationId();
    // Format: <32 hex chars>-<seq>-<16 hex chars> (<= 64 bytes for server max_mutation_id_bytes)
    assert.match(mutId1, /^[0-9a-f]{32}-1-[0-9a-f]{16}$/i, `Expected 128-bit hex mutPrefix + per-mutation entropy, got: ${mutId1}`);
    assert.match(mutId2, /^[0-9a-f]{32}-2-[0-9a-f]{16}$/i, `Expected 128-bit hex mutPrefix + per-mutation entropy, got: ${mutId2}`);
    assert.ok(mutId1.length <= 64 && mutId2.length <= 64, `mutationId must be <= 64 bytes, got ${mutId1.length}`);
    assert.notEqual(mutId1.slice(-16), mutId2.slice(-16), "Consecutive mutation IDs must have distinct random entropy");

    (client as unknown as { nextReqId: number }).nextReqId = 0xffffffff;
    const alloc = (client as unknown as { allocReqId: () => number }).allocReqId.bind(client);
    assert.equal(alloc(), 0xffffffff);
    assert.equal(alloc(), 1);
    assert.equal(alloc(), 2);
  }

  // 6h. ZdbClient & ZdbDocRef query/mutation methods return rejected Promises (never sync throws) when disconnected
  {
    const client = new ZdbClient({ url: "ws://127.0.0.1:1/ws" });
    const doc = client.doc<{ count: number }>("/users/disconnected");
    const calls: Array<() => Promise<unknown>> = [
      () => client.ping(),
      () => client.executeQuery({ path: "/users" }),
      () => client.executeExactGet("/users/u1"),
      () => client.executeExplain({ path: "/users" }),
      () => client.pullChanges("default", 0n),
      () => client.listIndexes(),
      () => doc.get(),
      () => doc.getEnvelope(),
      () => doc.set({ count: 1 }),
      () => doc.patch({ count: 2 }),
      () => doc.update({ count: 3 }),
      () => doc.increment(1),
      () => doc.compareAndSet(1n, 1n, { count: 4 }),
      () => doc.delete(),
    ];
    for (const invoke of calls) {
      let p: Promise<unknown>;
      assert.doesNotThrow(() => {
        p = invoke();
      }, "Disconnected SDK call must return rejected Promise, never throw synchronously");
      await assert.rejects(p!, /not connected/i);
    }
  }
});

function buildSubscribeDeltaWithOpPayload(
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

test("RPC rejection: decode, onDecoded, ERROR_RESP, and SUBSCRIBE_RESYNC exceptions reject pending RPC Promise immediately", async () => {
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

test("Stale socket onmessage/onerror are ignored after replacement socket is active; allocReqId skips occupied IDs", async () => {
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

test("Throwing watch() snapshot callback cleans up subscription (unfiltered & filtered) and caps earlyEvents", async () => {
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
                buildSubscribeDeltaWithOpPayload(subId, "/items/b", 11n, ChangeOp.INSERT, { status: "open" }),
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
        buildSubscribeDeltaWithOpPayload(200n, "/items/c", 12n, ChangeOp.INSERT, { status: "open" }),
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
        planKind: 0,
        indexId: null,
        indexName: "",
        recordsScanned: 0n,
        resultsReturned: 0n,
        rlsFiltered: 0n,
        elapsedUs: 0n,
        estimatedCost: 0n,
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

test("Throwing inside onInvalidate callback (refreshed & fallback paths) produces zero unhandledRejections", async () => {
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
        buildSubscribeDeltaWithOpPayload(300n, "/items", 11n, ChangeOp.VIEW_INVALIDATE, ABSENT),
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
        buildSubscribeDeltaWithOpPayload(300n, "/items", 12n, ChangeOp.VIEW_INVALIDATE, ABSENT),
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

test("NormalizedRecordCache.putRecords never overwrites a higher-revision cached record in the same epoch", async () => {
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

test("resync retires before delivery and a stale unsubscribe cannot detach a replacement", async () => {
  const sockets: WatchSocket[] = [];
  const errors: Error[] = [];
  class WatchSocket implements WebSocketLike {
    readyState = 1;
    onmessage: ((ev: { data: unknown }) => void) | null = null;
    onclose: ((ev: WebSocketCloseEvent) => void) | null = null;
    retired = 0;
    pendingSub = 0;
    hold = false;
    constructor() { sockets.push(this); }
    send(bytes: Uint8Array | string): void {
      if (typeof bytes === "string") throw new Error("binary frame expected");
      const { header } = decodeFrame(bytes);
      if (header.msgType === MsgType.SUBSCRIBE_REQ) {
        this.pendingSub = header.requestId;
        if (!this.hold) this.ack();
      } else if (header.msgType === MsgType.UNSUBSCRIBE_REQ) {
        this.retired++;
        this.emit(MsgType.PONG, header.requestId, new Uint8Array());
      } else if (header.msgType === MsgType.AUTH_REQ) {
        const w = new ByteWriter(32);
        w.writeU8(1);
        w.writeString("new-user");
        w.writeU64Le(1n);
        this.emit(MsgType.AUTH_RESP, header.requestId, w.finish());
      }
    }
    emit(type: MsgType, id: number, payload: Uint8Array): void {
      this.onmessage?.({ data: encodeFrame(type, id, payload) });
    }
    ack(): void {
      this.emit(MsgType.SUBSCRIBE_ACK, this.pendingSub, buildSubscribeAckPayload(7n, []));
    }
    resync(): void {
      const w = new ByteWriter(64);
      w.writeU64Le(7n);
      w.writeU16Le(ErrorCode.FORCE_RESYNC);
      w.writeU8(3);
      w.writeString("refresh");
      this.emit(MsgType.SUBSCRIBE_RESYNC, 0, w.finish());
    }
    delta(): void {
      this.emit(MsgType.SUBSCRIBE_DELTA, 0, buildSubscribeDeltaPayload(7n, "/items/a", 11n, { age: 7 }));
    }
    close(): void {
      this.readyState = 3;
      this.onclose?.({ code: 1000, reason: "", wasClean: true });
    }
  }

  const client = new ZdbClient({ url: "ws://fake/ws", WebSocket: WatchSocket, onError: e => errors.push(e) });
  await client.connect();
  // Exercise the timeout sweep deterministically without scheduling a real delay.
  const expire = () => {
    const internal = client as unknown as { pending: Map<number, {deadlineMs: number}>; sweepTimeouts(): void };
    for (const entry of internal.pending.values()) entry.deadlineMs = 0;
    internal.sweepTimeouts();
  };
  const events: string[] = [];
  const watch = await client.subscribe("/items", SubscriptionKind.DIRECT_COLLECTION, (e) => {
    events.push(e.type);
    if (e.type === "resync") {
      assert.equal(sockets[0].retired, 1);
      sockets[0].delta();
      throw new Error("user callback");
    }
  });
  sockets[0].resync();
  sockets[0].resync();
  sockets[0].delta();
  assert.deepEqual(events, ["resync"]);
  assert.deepEqual(errors.map(e => e.message), ["user callback"]);
  const second = await client.subscribe("/items", SubscriptionKind.DIRECT_COLLECTION, e => events.push(e.type));
  await watch.unsubscribe();
  sockets[0].delta();
  assert.deepEqual(events, ["resync", "delta"]);
  assert.equal(sockets[0].retired, 1);
  await client.close();
  await client.connect();
  const third = await client.subscribe("/items", SubscriptionKind.DIRECT_COLLECTION, e => events.push(e.type));
  await second.unsubscribe();
  assert.equal(sockets[1].retired, 0);
  sockets[1].delta();
  assert.deepEqual(events, ["resync", "delta", "delta"]);
  await Promise.all([third.unsubscribe(), third.unsubscribe()]);
  assert.equal(sockets[1].retired, 1);

  sockets[1].hold = true;
  const waiting = client.subscribe("/items", SubscriptionKind.DIRECT_COLLECTION, e => events.push(e.type));
  await client.authenticate("fresh-token");
  sockets[1].ack();
  await assert.rejects(waiting, (e: unknown) => e instanceof ZdbError && e.code === ErrorCode.PERMISSION_DENIED);
  assert.equal(sockets[1].retired, 2);
  sockets[1].delta();
  assert.deepEqual(events, ["resync", "delta", "delta"]);
  const abandoned = client.subscribe("/items", SubscriptionKind.DIRECT_COLLECTION, e => events.push(e.type));
  expire();
  await assert.rejects(abandoned, /RPC timeout/);
  sockets[1].ack();
  sockets[1].ack();
  sockets[1].delta();
  assert.equal(sockets[1].retired, 3);
  assert.deepEqual(events, ["resync", "delta", "delta"]);

  const isUncertain = (err: unknown) => err instanceof ZdbError && err.code === ErrorCode.OUTCOME_UNKNOWN;
  const createdAt = Date.now();
  const definition = { name: "items_age", collectionPattern: "/items/*", fields: [{ name: "age", direction: "asc" as const }] };
  const change = client.ensureIndex(definition);
  const catalog = client.listIndexes();
  const pending = (client as unknown as { pending: Map<number, {deadlineMs: number}> }).pending;
  assert.equal(pending.size, 2);
  for (const entry of pending.values()) assert.ok(entry.deadlineMs >= createdAt + 75_000);
  expire();
  await assert.rejects(change, (error) => isUncertain(error) && /listIndexes/.test(String(error)));
  await assert.rejects(catalog, (error) => !isUncertain(error) && /RPC timeout/.test(String(error)));
  const slowWrite = client.at("/items/one").set({ x: 1 });
  expire();
  await assert.rejects(slowWrite, isUncertain);
  const lost = client.at("/items/two").set({ x: 2 });
  const check = assert.rejects(lost, isUncertain);
  const abandonedIndex = assert.rejects(client.ensureIndex(definition), isUncertain);
  await client.close();
  await Promise.all([check, abandonedIndex]);
});
