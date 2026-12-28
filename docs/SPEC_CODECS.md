# ZDB Binary Codecs Specification (`SPEC_CODECS.md`)

**Status**: Canonical (Jalon 0)
**Modules**: `core/codec/storage_codec.zig`, `core/codec/wire_codec.zig`, `core/codec/ffi_codec.zig`

---

## 1. Storage Codec (`storage_codec.zig`)

All keys are big-endian and strictly lexicographically order-preserving (`std.mem.order(u8, encode(a), encode(b)) == Value.compare(a, b)`).

### 1.1 Key Families
| Prefix | Key Layout | Value |
| :---: | :--- | :--- |
| `0x01` | `0x01 \| enc_bytes(partition_id) \| enc_bytes(path)` | `RecordEnvelope(rev: u64 BE, gen: u64 BE, deleted: u8, payload)` |
| `0x02` | `0x02 \| enc_bytes(partition_id) \| index_id (u32 BE) \| enc_tuple(...) \| enc_bytes(path)` | `∅` (0 bytes) |
| `0x03` | `0x03 \| enc_bytes(partition_id) \| revision (u64 BE) \| ordinal (u32 BE)` | `ChangeEvent` |
| `0x04` | `0x04 \| enc_bytes(partition_id) \| enc_bytes(client_id) \| enc_bytes(mutation_id)` | `MutationReceipt` |
| `0x05` | `0x05 \| enc_bytes(partition_id) \| enc_bytes(meta_key)` | Metadata value (`database_epoch`, `security_version`, `next_revision`, `gc_floor_revision`, `index_state`, `raft_applied_index`) |

### 1.2 Byte Escaping & Prefix Bounds
- `enc_bytes_no_term(b)`: replaces every `0x00` byte with `0x00 0xFF`.
- `enc_bytes(b)`: `enc_bytes_no_term(b) || 0x00 0x00`.
- Child prefix scan (`encodeRecordPrefixRange` in `core/codec/storage_codec.zig`) strictly enumerates descendants under path `P` while excluding `P` itself:
  - **Non-root `P` (`P != "/"`)**:
    `[0x01 | enc_bytes(partition_id) | enc_bytes_no_term(P ++ "/"), 0x01 | enc_bytes(partition_id) | enc_bytes_no_term(P ++ "/") | 0xFF)`.
  - **Root `P == "/"` edge case**:
    Do **not** append a second `'/'`. Because the exact record key for `"/"` ends with the `0x00 0x00` byte-string terminator (`0x01 | enc_bytes(partition_id) | "/" | 0x00 0x00`), the lower bound appends `0x00 0x01` to exclude `"/"` itself while matching every child path `"/..."`:
    `[0x01 | enc_bytes(partition_id) | "/" | 0x00 0x01, 0x01 | enc_bytes(partition_id) | "/" | 0xFF)`.

### 1.3 Unified Order-Preserving Index Key Value Encoding
| Tag | Type | Encoding |
| :---: | :--- | :--- |
| `0x01` | `null` | `0x01` |
| `0x02` | `boolean` | `0x02 \| (0x00 if false else 0x01)` |
| `0x03` | `number` (`int64` / `float64`) | See Section 1.4 |
| `0x04` | `timestamp` | `0x04 \| u64_be(@bitCast(ts) ^ (1 << 63))` |
| `0x05` | `string` | `0x05 \| enc_bytes(s)` |
| `0x06` | `bytes` | `0x06 \| enc_bytes(b)` |
| `0x07` | `reference` | `0x07 \| enc_bytes(path.bytes)` |
| `0x08` | `array` | `0x08 \| (0x01 \| enc(elem_i))* \| 0x00` |
| `0x09` | `object` | `0x09 \| (0x01 \| enc_bytes(key_i) \| enc(val_i))* \| 0x00` |

**`DESC` Direction**: Every byte of the `ASC` key value encoding is XORed with `0xFF`. Because all encodings are strictly prefix-free, bitwise inversion strictly reverses lexicographical order.

### 1.4 Unified Numeric Encoding (`0x03`)
Both `int64` and `float64` encode with tag `0x03` using exponent bias **`32768`** (`biased: u16 = unbiased_exp + 32768`) and 64-bit normalized mantissa `mantissa_norm` (leading `1` bit aligned at bit 63):

- `0x03 0x00`: `-Inf`
- `0x03 0x01 | ~u16_be(biased) | ~u64_be(mantissa_norm)`: negative finite (`< 0`)
- `0x03 0x02`: `0`, `-0.0`, `+0.0`
- `0x03 0x03 | u16_be(biased) | u64_be(mantissa_norm)`: positive finite (`> 0`)
- `0x03 0x04`: `+Inf`
- `0x03 0x05`: `NaN`

This ensures `encode(int64(5)) == encode(float64(5.0))`, lossless `2^53 < 2^53 + 1` byte ordering, and exact subnormal `f64` coverage (`-1074 + 32768 = 31694`).

---

## 2. Wire Codec (`wire_codec.zig`)

### 2.1 16-Byte Little-Endian Frame Header
```text
Offset  Size  Field
0       2     magic       (u16 LE = 0x5A44)
2       1     version     (u8 = 1)
3       1     msg_type    (MsgType u8)
4       2     flags       (u16 LE)
6       2     reserved    (u16 LE)
8       4     request_id  (u32 LE)
12      4     payload_len (u32 LE)
```

### 2.2 Message Types
`auth_req (1)`, `auth_resp (2)`, `query_req (3)`, `query_resp (4)`, `mutate_req (5)`, `mutate_resp (6)`, `tx_req (7)`, `tx_resp (8)`, `subscribe_req (9)`, `subscribe_ack (10)`, `subscribe_delta (11)`, `subscribe_resync (12)`, `unsubscribe_req (13)`, `sync_pull_req (14)`, `sync_pull_resp (15)`, `explain_req (16)`, `explain_resp (17)`, `admin_index_req (18)`, `admin_index_resp (19)`, `admin_backup_req (20)`, `admin_backup_resp (21)`, `ping (22)`, `pong (23)`, `error_resp (255)`.

### 2.3 Split Cursors
- **`Cursor` (Sync / Subscription)**:
  `{ database_epoch: u64, partition_id: bytes, revision: u64, query_hash: u64, security_version: u64, partition_cursors: []PartitionRevision }`.
- **`PageCursor` (Query Pagination)**:
  `{ database_epoch: u64, query_hash: u64, security_version: u64, snapshot_revision: u64, last_sort_tuple: []Value, last_path: Path }`.

---

## 3. FFI ABI Codec (`ffi_codec.zig`)

- **Native C-ABI / N-API Buffer**:
  `ZdbBuffer { uint8_t* ptr; size_t len; size_t cap; void* arena_handle; }`
- **`wasm32` Packed Result**:
  `u64 = (@as(u64, out_ptr) << 32) | @as(u64, out_len)` pointing to `[u32_le status_code | canonical_payload]`.
- Canonical Value and `RecordEnvelope` batch framing reuses little-endian Wire value encoding for zero ambiguity across Zig, WASM, Node N-API, Swift, and Kotlin.
