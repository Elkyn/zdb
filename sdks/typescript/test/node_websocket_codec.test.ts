import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import net from "node:net";

import {
  ABSENT,
  ByteWriter,
  ErrorCode,
  FilterOp,
  HEADER_SIZE,
  MAGIC_BYTES,
  MutationOp,
  PROTOCOL_VERSION,
  SortDirection,
  ValueTag,
  ZdbClient,
  ZdbError,
  decodeExactGetPayload,
  decodeFrame,
  decodeFrameHeader,
  decodeMutationReceipt,
  decodeQueryResp,
  decodeValue,
  encodeAuthReq,
  encodeExactGetReqInto,
  encodeFrame,
  encodeMutateReq,
  encodeMutateReqInto,
  encodeQueryReq,
  encodeQueryReqInto,
  encodeValue,
  MsgType,
  zdbFloat64,
  zdbInt64,
  zdbRef,
  zdbTimestamp,
  type QueryRequest,
  type WebSocketLike,
  type ZdbValue,
} from "../src/client.ts";
import { NodeWebSocket, WS_CLOSED, WS_OPEN } from "../src/node_ws.ts";

const WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

// --- Helper: Reference RFC 6455 server framing ---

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

function buildQueryRespPayload(records: Array<{ partitionId: string; path: string; payload: ZdbValue }>): Uint8Array {
  const w = new ByteWriter(512);
  w.writeU64Le(100n); // snapshotRevision
  w.writeU64Le(7n); // databaseEpoch
  w.writeU64Le(BigInt(records.length)); // count
  w.writeU32Le(records.length);
  for (let i = 0; i < records.length; i++) {
    const r = records[i];
    w.writeString(r.partitionId);
    w.writeString(r.path);
    w.writeU64Le(BigInt(i + 1)); // revision
    w.writeU64Le(1n); // generation
    w.writeU8(0); // deleted = false
    w.writeRaw(encodeValue(r.payload));
  }
  w.writeU8(0); // no nextPageCursor
  w.writeU32Le(0); // 0 includedRefs
  return w.finish();
}

// --- 1. Wire codec equivalence, Value types, Int64 boundaries, UTF-8 & prototype safety ---

test("Wire codec: all Value types, Int64 boundaries, UTF-8 multibyte/emojis, and __proto__ safety", () => {
  // Safe & unsafe INT64 boundaries
  const int64Cases: Array<{ input: number | bigint; expectType: "number" | "bigint"; expected: number | bigint }> = [
    { input: 0, expectType: "number", expected: 0 },
    { input: 1, expectType: "number", expected: 1 },
    { input: -1, expectType: "number", expected: -1 },
    { input: 0x7fffffff, expectType: "number", expected: 0x7fffffff },
    { input: -0x80000000, expectType: "number", expected: -0x80000000 },
    { input: 0xffffffff, expectType: "number", expected: 0xffffffff },
    { input: 0x100000000, expectType: "number", expected: 0x100000000 },
    { input: -0x100000000, expectType: "number", expected: -0x100000000 },
    { input: Number.MAX_SAFE_INTEGER, expectType: "number", expected: Number.MAX_SAFE_INTEGER },
    { input: Number.MIN_SAFE_INTEGER, expectType: "number", expected: Number.MIN_SAFE_INTEGER },
    { input: 9007199254740992n, expectType: "bigint", expected: 9007199254740992n },
    { input: -9007199254740992n, expectType: "bigint", expected: -9007199254740992n },
    { input: 9223372036854775807n, expectType: "bigint", expected: 9223372036854775807n },
    { input: -9223372036854775808n, expectType: "bigint", expected: -9223372036854775808n },
  ];

  for (const tc of int64Cases) {
    const encoded = encodeValue(tc.input);
    assert.equal(encoded[0], ValueTag.INT64);
    assert.equal(encoded.length, 9);
    // Verify exact little-endian two's complement bytes against DataView
    const expectedBytes = new Uint8Array(9);
    expectedBytes[0] = ValueTag.INT64;
    new DataView(expectedBytes.buffer).setBigInt64(1, BigInt(tc.input), true);
    assert.deepEqual(encoded, expectedBytes, `INT64 byte mismatch for ${tc.input}`);

    const decoded = decodeValue(encoded);
    assert.equal(typeof decoded, tc.expectType, `INT64 type mismatch for ${tc.input}`);
    assert.equal(decoded, tc.expected);
  }

  // Strings: empty, short ASCII (<=48), long ASCII (>48), multibyte UTF-8, emojis,
  // leading U+FEFF (BOM), combining marks, supplementary plane, ASCII prefix + UTF-8 suffix
  const strings = [
    "",
    "a",
    "status",
    "a".repeat(48),
    "b".repeat(49),
    "c".repeat(200),
    "café",
    "日本語テスト",
    "🚀🔥👨‍👩‍👧‍👦",
    "\uFEFF",
    "\uFEFFleading-bom",
    "\uFEFF🚀bom-emoji",
    "e\u0301",
    "a\u0300\u0323",
    "𝄞-supplementary",
    "prefix_ascii_12345_héllo_🌍_end",
  ];
  for (const s of strings) {
    const enc = encodeValue(s);
    const refUtf8 = new TextEncoder().encode(s);
    assert.equal(enc[0], ValueTag.STRING);
    assert.equal(new DataView(enc.buffer, enc.byteOffset, enc.byteLength).getUint32(1, true), refUtf8.length);
    assert.deepEqual(enc.subarray(5), refUtf8);
    // Decode from both plain Uint8Array and Node Buffer
    assert.equal(decodeValue(enc), s);
    assert.equal(decodeValue(Buffer.from(enc)), s);
  }

  // Leading U+FEFF in object keys and values MUST round-trip byte-for-byte
  const bomDoc = { "\uFEFFkey": "\uFEFFval", emoji: "👩🏽‍💻", combining: "e\u0301" };
  assert.deepEqual(decodeValue(encodeValue(bomDoc)), bomDoc);

  // Invalid UTF-8 MUST throw (strict fatal: true preserved on ASCII fast-path fallback)
  const badUtf8Short = new Uint8Array([ValueTag.STRING, 3, 0, 0, 0, 0x61, 0xff, 0x62]);
  assert.throws(() => decodeValue(badUtf8Short), TypeError);
  const badUtf8Trunc = new Uint8Array([ValueTag.STRING, 2, 0, 0, 0, 0xc3, 0x28]);
  assert.throws(() => decodeValue(badUtf8Trunc), TypeError);
  const badUtf8Overlong = new Uint8Array([ValueTag.STRING, 2, 0, 0, 0, 0xc0, 0xaf]);
  assert.throws(() => decodeValue(badUtf8Overlong), TypeError);
  const badUtf8Surrogate = new Uint8Array([ValueTag.STRING, 3, 0, 0, 0, 0xed, 0xa0, 0x80]);
  assert.throws(() => decodeValue(badUtf8Surrogate), TypeError);

  // Complex document covering all Value types + UTF-8 vs UTF-16 key ordering
  const rawBuf = new Uint8Array([10, 20, 30, 40, 50]);
  const complexDoc: Record<string, ZdbValue> = {
    absent: ABSENT,
    nil: null,
    t: true,
    f: false,
    safeInt: 42,
    negSafeInt: -9999999999,
    bigInt: zdbInt64(9007199254740999n),
    flt: zdbFloat64(3.14159),
    negZero: -0,
    bytes: rawBuf.subarray(1, 4),
    ref: zdbRef("/users/u1"),
    ts: zdbTimestamp(1735399200000000n),
    arr: [1, "two", { nested: "🚀" }, [null, false]],
    "\u{1F600}": "emoji-key",
    "\uE000": "pua-key",
    a: "ascii-key",
  };
  const encComplex = encodeValue(complexDoc, { preserveAbsent: true });
  const decComplex = decodeValue(encComplex) as Record<string, ZdbValue>;
  assert.equal(decComplex.absent, ABSENT);
  assert.equal(decComplex.nil, null);
  assert.equal(decComplex.t, true);
  assert.equal(decComplex.f, false);
  assert.equal(decComplex.safeInt, 42);
  assert.equal(decComplex.negSafeInt, -9999999999);
  assert.equal(decComplex.bigInt, 9007199254740999n);
  assert.equal(decComplex.flt, 3.14159);
  assert.equal(Object.is(decComplex.negZero, -0), true);
  assert.deepEqual(decComplex.bytes, new Uint8Array([20, 30, 40]));
  // Verify decoding ValueTag.BYTES from a Node Buffer returns an independent plain Uint8Array
  const bufEnc = Buffer.from(encodeValue(new Uint8Array([1, 2, 3])));
  const decBytesFromBuf = decodeValue(bufEnc) as Uint8Array;
  assert.equal(Object.getPrototypeOf(decBytesFromBuf), Uint8Array.prototype);
  assert.deepEqual(decBytesFromBuf, new Uint8Array([1, 2, 3]));
  bufEnc.fill(0);
  assert.deepEqual(decBytesFromBuf, new Uint8Array([1, 2, 3]));
  assert.deepEqual(decComplex.ref, zdbRef("/users/u1"));
  assert.deepEqual(decComplex.ts, zdbTimestamp(1735399200000000n));
  assert.deepEqual(decComplex.arr, [1, "two", { nested: "🚀" }, [null, false]]);
  // Verify UTF-8 canonical key order: "a" (0x61) < "\uE000" (0xEE...) < "\u{1F600}" (0xF0...)
  const keys = Object.keys(decComplex);
  assert.ok(keys.indexOf("a") < keys.indexOf("\uE000"));
  assert.ok(keys.indexOf("\uE000") < keys.indexOf("\u{1F600}"));

  // Prototype-pollution safety: __proto__, constructor, toString, valueOf, prototype
  const hostile: Record<string, ZdbValue> = { constructor: "ctor-val", toString: "str-val", normal: 1 };
  Object.defineProperty(hostile, "__proto__", {
    value: { polluted: true },
    writable: true,
    enumerable: true,
    configurable: true,
  });
  const decHostile = decodeValue(encodeValue(hostile)) as Record<string, ZdbValue>;
  assert.equal(Object.getPrototypeOf(decHostile), Object.prototype);
  assert.equal(({} as { polluted?: unknown }).polluted, undefined);
  assert.equal("polluted" in decHostile, false);
  assert.equal(Object.prototype.hasOwnProperty.call(decHostile, "__proto__"), true);
  assert.equal(Object.prototype.hasOwnProperty.call(decHostile, "constructor"), true);
  assert.equal(Object.prototype.hasOwnProperty.call(decHostile, "toString"), true);
  assert.deepEqual(decHostile["__proto__"], { polluted: true });
  assert.equal(decHostile["constructor"], "ctor-val");
  assert.equal(decHostile["toString"], "str-val");
  assert.equal(decHostile.normal, 1);
});

test("Zero-copy ByteWriter frame encoders match reference frame layout byte-for-byte", () => {
  const writer = new ByteWriter(64);

  // 1. encodeExactGetReqInto === encodeQueryReq({ path, exactGet: true })
  const exactViaObj = encodeQueryReq(42, { path: "/orgs/acme/posts/p1", exactGet: true });
  const exactViaFast = encodeExactGetReqInto(writer, 42, "/orgs/acme/posts/p1");
  assert.deepEqual(exactViaFast, exactViaObj);
  const hdr = decodeFrameHeader(exactViaFast);
  assert.equal(hdr.magic, MAGIC_BYTES);
  assert.equal(hdr.version, PROTOCOL_VERSION);
  assert.equal(hdr.msgType, MsgType.QUERY_REQ);
  assert.equal(hdr.requestId, 42);
  assert.equal(hdr.payloadLen, exactViaFast.length - HEADER_SIZE);

  // 2. encodeQueryReqInto === encodeQueryReq with filters, orderBy, limit, orGroups, fulltext
  const complexQuery: QueryRequest = {
    path: "/orgs/acme/posts",
    filters: [{ field: "status", op: FilterOp.EQ, value: "published" }],
    orGroups: [[{ field: "score", op: FilterOp.GE, value: 100 }]],
    orderBy: [{ field: "score", direction: SortDirection.DESC }],
    limit: 20,
    projection: ["title", "score"],
    includeRefs: ["authorRef"],
    fulltext: { field: "body", query: "zig database" },
  };
  const q1 = encodeQueryReq(99, complexQuery);
  const q2 = encodeQueryReqInto(writer, 99, complexQuery);
  assert.deepEqual(q2, q1);

  // 3. encodeMutateReqInto === encodeMutateReq (and reusable writer resets cleanly after large frame)
  const bigStr = "x".repeat(80_000);
  const bigMut = encodeMutateReq(100, {
    clientId: "c1",
    mutationId: "m1",
    op: MutationOp.SET,
    path: "/big/doc",
    payload: { blob: bigStr },
  });
  const bigMutInto = encodeMutateReqInto(writer, 100, {
    clientId: "c1",
    mutationId: "m1",
    op: MutationOp.SET,
    path: "/big/doc",
    payload: { blob: bigStr },
  });
  assert.deepEqual(bigMutInto, bigMut);

  // Next small frame after >64KB shrinks reusable buffer and still encodes accurately
  const smallAuth = encodeAuthReq(101, "tok-123");
  const decodedAuth = decodeFrame(smallAuth);
  assert.equal(decodedAuth.header.msgType, MsgType.AUTH_REQ);
  assert.equal(decodedAuth.header.requestId, 101);
});

test("decodeQueryResp interning cache & decodeExactGetPayload parity", () => {
  // Build 25 records with repeated partitionId & keys, plus >64 distinct keys to exercise interner cap
  const records = Array.from({ length: 25 }, (_, i) => {
    const payload: Record<string, ZdbValue> = {
      doc_id: `doc-${i}`,
      status: "active",
      score: i * 10,
      étiquette: `tag-${i % 3}`,
    };
    // Add 3 unique keys per record (75 unique keys > 64 cap)
    payload[`unique_a_${i}`] = i;
    payload[`unique_b_${i}`] = i + 1;
    payload[`unique_c_${i}`] = i + 2;
    return {
      partitionId: "default",
      path: `/items/doc-${i}`,
      payload,
    };
  });

  const wirePayload = buildQueryRespPayload(records);
  // Decode from both plain Uint8Array and Node Buffer
  for (const buf of [wirePayload, Buffer.from(wirePayload)]) {
    const resp = decodeQueryResp(buf);
    assert.equal(resp.snapshotRevision, 100n);
    assert.equal(resp.databaseEpoch, 7n);
    assert.equal(resp.count, 25n);
    assert.equal(resp.items.length, 25);
    for (let i = 0; i < 25; i++) {
      assert.equal(resp.items[i].partitionId, "default");
      assert.equal(resp.items[i].path, `/items/doc-${i}`);
      const p = resp.items[i].payload as Record<string, ZdbValue>;
      assert.equal(p.doc_id, `doc-${i}`);
      assert.equal(p.status, "active");
      assert.equal(p.score, i * 10);
      assert.equal(p["étiquette"], `tag-${i % 3}`);
      assert.equal(p[`unique_a_${i}`], i);
      assert.equal(p[`unique_b_${i}`], i + 1);
      assert.equal(p[`unique_c_${i}`], i + 2);
    }
  }

  // decodeExactGetPayload parity for 1-item and 0-item responses
  const singlePayload = buildQueryRespPayload([
    { partitionId: "p0", path: "/users/u1", payload: { name: "Ada", age: 36 } },
  ]);
  assert.deepEqual(decodeExactGetPayload(singlePayload), { name: "Ada", age: 36 });

  const emptyPayload = buildQueryRespPayload([]);
  assert.equal(decodeExactGetPayload(emptyPayload), ABSENT);
});

// --- 2. Shared coarse timeout sweep & fast nextMutationId ---

test("ZdbClient: shared timeout sweep times out pending RPCs and fast nextMutationId is unique", async () => {
  // Fast nextMutationId uniqueness across calls and across restarts with identical clientId,
  // plus unpredictable per-mutation random entropy (observing one ID cannot predict the next)
  const cA = new ZdbClient({ url: "ws://127.0.0.1:1/ws", clientId: "same-device" });
  const cB = new ZdbClient({ url: "ws://127.0.0.1:1/ws", clientId: "same-device" });
  const seen = new Set<string>();
  const entropySuffixes = new Set<string>();
  for (let i = 0; i < 600; i++) {
    const idA = cA.nextMutationId();
    const idB = cB.nextMutationId();
    seen.add(idA);
    seen.add(idB);
    const partsA = idA.split("-");
    const suffixA = partsA[partsA.length - 1];
    assert.match(suffixA, /^[0-9a-f]{16}$/);
    entropySuffixes.add(suffixA);
  }
  assert.equal(seen.size, 1200);
  assert.equal(entropySuffixes.size, 600);

  // Local RFC 6455 server that drops requests when `silent = true` and echoes PONG when `silent = false`
  let silent = true;
  const sockets = new Set<net.Socket>();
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
        const reqText = rx.toString("latin1", 0, hdrEnd);
        const keyMatch = reqText.match(/Sec-WebSocket-Key:\s*([^\r\n]+)/i);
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
        if (frame.opcode === 0x02 && !silent) {
          const zdb = decodeFrame(frame.payload);
          if (zdb.header.msgType === MsgType.PING) {
            socket.write(makeServerWsFrame(0x02, encodeFrame(MsgType.PONG, zdb.header.requestId, zdb.payload)));
          }
        }
      }
    });
  });

  await new Promise<void>((resolve) => srv.listen(0, "127.0.0.1", () => resolve()));
  const { port } = srv.address() as net.AddressInfo;

  const client = new ZdbClient({
    url: `ws://127.0.0.1:${port}/ws`,
    requestTimeoutMs: 80,
  });

  try {
    await client.connect();

    // Fire 3 concurrent RPCs while server is silent -> all 3 MUST time out via shared sweep!
    const t0 = Date.now();
    const results = await Promise.allSettled([
      client.ping(new Uint8Array([1])),
      client.doc("/users/1").get(),
      client.doc("/users/1").set({ name: "Bob" }),
    ]);
    const elapsed = Date.now() - t0;
    assert.ok(elapsed >= 60 && elapsed < 1000, `Unexpected timeout duration: ${elapsed}ms`);
    for (const r of results) {
      assert.equal(r.status, "rejected");
      assert.ok(r.reason instanceof ZdbError);
      assert.match(r.reason.message, /RPC timeout for request/i);
    }

    // Re-enable server replies -> subsequent RPC succeeds and sweep cleanly restarts & stops!
    silent = false;
    const pong = await client.ping(new Uint8Array([7, 8, 9]));
    assert.deepEqual(pong, new Uint8Array([7, 8, 9]));
  } finally {
    await client.close();
    for (const s of sockets) s.destroy();
    await new Promise<void>((resolve) => srv.close(() => resolve()));
  }
});

// --- 3. NodeWebSocket RFC 6455 transport compliance ---

test("NodeWebSocket: handshake, small/medium/large binary roundtrip, Ping/Pong, fragmented & coalesced frames, and Close", async () => {
  const receivedPongs: Buffer[] = [];
  let serverSawClientMasked = true;
  const sockets = new Set<net.Socket>();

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
        const reqText = rx.toString("latin1", 0, hdrEnd);
        const keyMatch = reqText.match(/Sec-WebSocket-Key:\s*([^\r\n]+)/i);
        if (!keyMatch) return;
        const accept = crypto.createHash("sha1").update(keyMatch[1].trim() + WS_GUID).digest("base64");
        // Coalesce an initial greeting binary frame RIGHT after HTTP 101 headers!
        const respHdr = Buffer.from(
          `HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`,
          "latin1",
        );
        const coalescedGreeting = makeServerWsFrame(0x02, Buffer.from("hello-coalesced"));
        socket.write(Buffer.concat([respHdr, coalescedGreeting]));
        handshakeDone = true;
        rx = rx.subarray(hdrEnd + 4);
      }

      while (true) {
        const frame = tryParseClientWsFrame(rx);
        if (!frame) break;
        rx = rx.subarray(frame.consumed);
        if (!frame.masked) serverSawClientMasked = false;

        if (frame.opcode === 0x0a) {
          receivedPongs.push(frame.payload);
          continue;
        }
        if (frame.opcode === 0x08) {
          socket.write(makeServerWsFrame(0x08, frame.payload));
          socket.end();
          return;
        }
        if (frame.opcode === 0x02) {
          const tag = frame.payload.toString("utf8", 0, Math.min(8, frame.payload.length));
          if (tag === "FRAGTEST") {
            // Send fragmented binary message with an interleaved Ping in the middle!
            const part1 = makeServerWsFrame(0x02, Buffer.from("chunk-1-"), false);
            const ping = makeServerWsFrame(0x09, Buffer.from("ping-mid-frag"), true);
            const part2 = makeServerWsFrame(0x00, Buffer.from("chunk-2-"), false);
            const part3 = makeServerWsFrame(0x00, Buffer.from("chunk-3"), true);
            socket.write(Buffer.concat([part1, ping, part2, part3]));
          } else if (tag === "TRICKLE!") {
            // Send a frame split 1 byte at a time to exercise incremental chunk reassembly
            const full = makeServerWsFrame(0x02, Buffer.from("trickle-reconstructed-ok"));
            let idx = 0;
            const drip = () => {
              if (idx < full.length && !socket.destroyed) {
                socket.write(full.subarray(idx, idx + 1));
                idx++;
                setTimeout(drip, 1);
              }
            };
            drip();
          } else if (tag === "SRVCLOSE") {
            const closePayload = Buffer.alloc(2 + 4);
            closePayload.writeUInt16BE(1000, 0);
            closePayload.write("done", 2, "utf8");
            socket.write(makeServerWsFrame(0x08, closePayload));
          } else {
            // Echo binary payload directly back
            socket.write(makeServerWsFrame(0x02, frame.payload));
          }
        }
      }
    });
  });

  await new Promise<void>((resolve) => srv.listen(0, "127.0.0.1", () => resolve()));
  const { port } = srv.address() as net.AddressInfo;

  try {
    const ws = new NodeWebSocket(`ws://127.0.0.1:${port}/v1/ws`);
    const inbox: Uint8Array[] = [];
    let waiter: ((buf: Uint8Array) => void) | null = null;
    const nextMsg = (): Promise<Uint8Array> => {
      if (inbox.length > 0) return Promise.resolve(inbox.shift()!);
      return new Promise((resolve) => {
        waiter = resolve;
      });
    };

    ws.onmessage = (ev) => {
      const data = ev.data as Uint8Array;
      const copy = Buffer.from(data);
      if (waiter) {
        const w = waiter;
        waiter = null;
        w(copy);
      } else {
        inbox.push(copy);
      }
    };

    await new Promise<void>((resolve, reject) => {
      ws.onopen = () => resolve();
      ws.onerror = (err) => reject(err);
    });
    assert.equal(ws.readyState, WS_OPEN);

    // 1. Coalesced greeting delivered right after HTTP 101
    const greeting = await nextMsg();
    assert.equal(Buffer.from(greeting).toString("utf8"), "hello-coalesced");

    // 2. Small (<126), medium (2000), and large (70_000) binary roundtrips
    for (const size of [17, 125, 126, 2000, 70_000]) {
      const payload = crypto.randomBytes(size);
      ws.send(payload);
      const echoed = await nextMsg();
      assert.equal(echoed.length, size);
      assert.deepEqual(echoed, payload);
    }

    // 3. Fragmented binary frame + interleaved server Ping auto-Pong
    ws.send(Buffer.from("FRAGTEST"));
    const fragMsg = await nextMsg();
    assert.equal(Buffer.from(fragMsg).toString("utf8"), "chunk-1-chunk-2-chunk-3");
    // Give server a moment to process the Pong frame
    for (let i = 0; i < 20 && receivedPongs.length === 0; i++) {
      await new Promise((r) => setTimeout(r, 5));
    }
    assert.equal(receivedPongs.length, 1);
    assert.equal(receivedPongs[0].toString("utf8"), "ping-mid-frag");

    // 4. 1-byte trickle frame reassembly
    ws.send(Buffer.from("TRICKLE!"));
    const trickled = await nextMsg();
    assert.equal(Buffer.from(trickled).toString("utf8"), "trickle-reconstructed-ok");

    // 5. Server-initiated Close frame
    const closePromise = new Promise<{ code: number; reason: string; wasClean: boolean }>((resolve) => {
      ws.onclose = (ev) => resolve(ev);
    });
    ws.send(Buffer.from("SRVCLOSE"));
    const closeEv = await closePromise;
    assert.equal(closeEv.code, 1000);
    assert.equal(closeEv.reason, "done");
    assert.equal(closeEv.wasClean, true);
    assert.equal(ws.readyState, WS_CLOSED);
    assert.equal(serverSawClientMasked, true, "All client-to-server RFC 6455 frames must be masked");
  } finally {
    for (const s of sockets) s.destroy();
    await new Promise<void>((resolve) => srv.close(() => resolve()));
  }
});

test("NodeWebSocket: rejects bad Sec-WebSocket-Accept and oversized frames", async () => {
  const sockets = new Set<net.Socket>();
  let mode: "bad-accept" | "oversized" = "bad-accept";

  const srv = net.createServer((socket) => {
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
    socket.once("data", (chunk) => {
      const reqText = chunk.toString("latin1");
      const keyMatch = reqText.match(/Sec-WebSocket-Key:\s*([^\r\n]+)/i);
      if (!keyMatch) return;
      if (mode === "bad-accept") {
        socket.write(
          "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: INVALID===\r\n\r\n",
        );
      } else {
        const accept = crypto.createHash("sha1").update(keyMatch[1].trim() + WS_GUID).digest("base64");
        socket.write(
          `HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`,
        );
        // Send a 2048-byte frame against a client with maxFrameBytes = 1024
        socket.write(makeServerWsFrame(0x02, Buffer.alloc(2048, 0x41)));
      }
    });
  });

  await new Promise<void>((resolve) => srv.listen(0, "127.0.0.1", () => resolve()));
  const { port } = srv.address() as net.AddressInfo;

  try {
    // 1. Bad Sec-WebSocket-Accept must reject
    mode = "bad-accept";
    const err1 = await new Promise<Error>((resolve) => {
      const ws = new NodeWebSocket(`ws://127.0.0.1:${port}/ws`);
      ws.onerror = (e) => resolve(e as Error);
    });
    assert.match(err1.message, /Sec-WebSocket-Accept/i);

    // 2. Oversized frame exceeding maxFrameBytes must fail with error
    mode = "oversized";
    const err2 = await new Promise<Error>((resolve) => {
      const ws = new NodeWebSocket(`ws://127.0.0.1:${port}/ws`, { maxFrameBytes: 1024 });
      ws.onerror = (e) => resolve(e as Error);
    });
    assert.match(err2.message, /maxFrameBytes/i);
  } finally {
    for (const s of sockets) s.destroy();
    await new Promise<void>((resolve) => srv.close(() => resolve()));
  }
});

// --- 4. End-to-end ZdbClient transport modes + lean ZdbDocRef.get() fast-path ---

test("ZdbClient: auto/node/websocket/custom transports + ZdbDocRef.get() fast-path", async () => {
  const sockets = new Set<net.Socket>();
  const store = new Map<string, ZdbValue>([["/users/ada", { name: "Ada", role: "admin", score: 99 }]]);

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
        const reqText = rx.toString("latin1", 0, hdrEnd);
        const keyMatch = reqText.match(/Sec-WebSocket-Key:\s*([^\r\n]+)/i);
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
        const reqId = zdb.header.requestId;
        if (zdb.header.msgType === MsgType.QUERY_REQ) {
          // Read path from query payload
          const dv = new DataView(zdb.payload.buffer, zdb.payload.byteOffset, zdb.payload.byteLength);
          const pathLen = dv.getUint32(0, true);
          const reqPath = new TextDecoder().decode(zdb.payload.subarray(4, 4 + pathLen));
          const val = store.get(reqPath);
          const respPayload = buildQueryRespPayload(
            val !== undefined ? [{ partitionId: "default", path: reqPath, payload: val }] : [],
          );
          socket.write(makeServerWsFrame(0x02, encodeFrame(MsgType.QUERY_RESP, reqId, respPayload)));
        } else if (zdb.header.msgType === MsgType.MUTATE_REQ) {
          const w = new ByteWriter(32);
          w.writeU64Le(5n); // revision
          w.writeU64Le(1n); // generation
          w.writeU16Le(ErrorCode.OK);
          w.writeU8(ValueTag.ABSENT);
          socket.write(makeServerWsFrame(0x02, encodeFrame(MsgType.MUTATE_RESP, reqId, w.finish())));
        } else if (zdb.header.msgType === MsgType.PING) {
          socket.write(makeServerWsFrame(0x02, encodeFrame(MsgType.PONG, reqId, zdb.payload)));
        }
      }
    });
  });

  await new Promise<void>((resolve) => srv.listen(0, "127.0.0.1", () => resolve()));
  const { port } = srv.address() as net.AddressInfo;

  try {
    // Test both native Node transport ("auto") and standard WebSocket transport ("websocket")
    for (const mode of ["auto", "websocket"] as const) {
      const client = new ZdbClient({ url: `ws://127.0.0.1:${port}/ws`, transport: mode });
      await client.connect();

      const found = await client.doc<{ name: string; role: string; score: number }>("/users/ada").get();
      assert.deepEqual(found, { name: "Ada", role: "admin", score: 99 });

      const missing = await client.doc("/users/missing").get();
      assert.equal(missing, ABSENT);

      const env = await client.doc("/users/ada").getEnvelope();
      assert.deepEqual(env.data, { name: "Ada", role: "admin", score: 99 });
      assert.equal(env.revision, 100n);

      const receipt = await client.doc("/users/ada").set({ name: "Ada", role: "owner", score: 100 });
      assert.equal(receipt.revision, 5n);
      assert.equal(receipt.status, ErrorCode.OK);

      await client.close();
    }

    // Test custom WebSocket constructor override (verifies custom transport bypasses NodeWebSocket & owns copied frames)
    const sentByCustom: Uint8Array[] = [];
    class FakeCustomWs implements WebSocketLike {
      readyState = 0;
      binaryType = "arraybuffer";
      onopen: ((ev: unknown) => void) | null = null;
      onmessage: ((ev: { data: unknown }) => void) | null = null;
      onerror: ((ev: unknown) => void) | null = null;
      onclose: ((ev: { code: number; reason: string; wasClean: boolean }) => void) | null = null;
      constructor(_url: string) {
        queueMicrotask(() => {
          this.readyState = 1;
          this.onopen?.({});
        });
      }
      send(data: Uint8Array): void {
        sentByCustom.push(data);
        const f = decodeFrame(data);
        const pong = encodeFrame(MsgType.PONG, f.header.requestId, f.payload);
        queueMicrotask(() => this.onmessage?.({ data: pong }));
      }
      close(): void {
        this.readyState = 3;
        queueMicrotask(() => this.onclose?.({ code: 1000, reason: "", wasClean: true }));
      }
    }

    const customClient = new ZdbClient({ url: "ws://fake/ws", WebSocket: FakeCustomWs });
    await customClient.connect();
    const p1 = await customClient.ping(new Uint8Array([1, 2]));
    const p2 = await customClient.ping(new Uint8Array([3, 4]));
    assert.deepEqual(p1, new Uint8Array([1, 2]));
    assert.deepEqual(p2, new Uint8Array([3, 4]));
    // Verify the first stored frame was NOT mutated by the second send!
    assert.equal(sentByCustom.length, 2);
    assert.deepEqual(decodeFrame(sentByCustom[0]).payload, new Uint8Array([1, 2]));
    assert.deepEqual(decodeFrame(sentByCustom[1]).payload, new Uint8Array([3, 4]));
    await customClient.close();
  } finally {
    for (const s of sockets) s.destroy();
    await new Promise<void>((resolve) => srv.close(() => resolve()));
  }
});
