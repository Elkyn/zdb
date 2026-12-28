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
  type WatchEvent,
  type WebSocketCloseEvent,
  type WebSocketLike,
  type ZdbValue,
} from "../src/client.ts";
import { NodeWebSocket, WS_CLOSED, WS_OPEN } from "../src/node_ws.ts";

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

test("Wave 17 K8: coalesced SUBSCRIBE_ACK + SUBSCRIBE_DELTA in one TCP write is delivered (direct subscribe, watch, filtered watch)", async () => {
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

test("Wave 17 K8: NodeWebSocket accepts HTTP 101 coalesced with 24 KiB binary frame and rejects >16 KiB headers", async () => {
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

test("Wave 17 K8: stalled server without HTTP 101 triggers handshakeTimeoutMs on NodeWebSocket and ZdbClient", async () => {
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

test("Wave 17 K8: empty server Close echoes empty Close (never 1005), closes without FIN, validates codes & UTF-8, and honest wasClean", async () => {
  const sockets = new Set<net.Socket>();
  let serverMode:
    | "empty-close-no-fin"
    | "forbidden-code"
    | "bad-close-utf8"
    | "bad-text-utf8"
    | "blackhole-local-close" = "empty-close-no-fin";
  let forbiddenCode = 1005;
  let echoedClosePayload: Buffer | null = null;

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
          echoedClosePayload = Buffer.from(frame.payload);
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
    echoedClosePayload = null;
    const t0 = Date.now();
    const closeEv = await new Promise<WebSocketCloseEvent>((resolve, reject) => {
      const ws = new NodeWebSocket(`ws://127.0.0.1:${port}/ws`);
      ws.onerror = (e) => reject(e);
      ws.onclose = (ev) => resolve(ev);
    });
    const elapsed = Date.now() - t0;
    assert.ok(echoedClosePayload !== null, "Server should have received echoed Close frame");
    assert.equal(echoedClosePayload!.length, 0, "Echoed Close frame MUST be empty (never wire code 1005)");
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

test("Wave 17 K8: multi-line Connection header succeeds, substring spoof fails, CRLF headers throw, non-minimal lengths fail", async () => {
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

test("Wave 17 K8: close() during connect(), auth failure cleanup, stale socket isolation, sync send() throw, global WS frame isolation, watcher catch, disconnected Promises", async () => {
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
          buildErrorRespPayload(ErrorCode.UNAUTHENTICATED, "bad token"),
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
      constructor(url: string) {
        super(url);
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

  // 6g. nextReqId wraps safely from 0xffffffff -> 1 and mutPrefix has full 128-bit hex token
  {
    const client = new ZdbClient({ url: "ws://127.0.0.1:1/ws", clientId: "dev1" });
    const mutId = client.nextMutationId();
    // Format: dev1-<32 hex chars>-1
    assert.match(mutId, /^dev1-[0-9a-f]{32}-1$/i, `Expected 128-bit hex mutPrefix, got: ${mutId}`);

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
