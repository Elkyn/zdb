# ZDB Binary Codecs Specification (`SPEC_CODECS.md`)

**Status**: Canonical (v0.1)
**Modules**: `core/codec/storage_codec.zig`, `core/codec/wire_codec.zig`, `core/codec/wire_payloads.zig`, `core/codec/ffi_codec.zig`

---

## 1. Storage Codec (`storage_codec.zig`)

All keys are big-endian and strictly lexicographically order-preserving (`std.mem.order(u8, encode(a), encode(b)) == Value.compare(a, b)`).

### 1.1 Key Families
| Prefix | Key Layout | Value |
| :---: | :--- | :--- |
| `0x01` | `0x01 \| enc_bytes(partition_id) \| enc_bytes(path)` | `RecordEnvelope(rev: u64 BE, gen: u64 BE, deleted: u8, payload)` |
| `0x02` | `0x02 \| enc_bytes(partition_id) \| index_id (u32 BE) \| enc_tuple(...) \| enc_bytes(path)`; Geo index key: `0x02 \| enc_bytes(partition_id) \| index_id (u32 BE) \| [prefix_comps...] \| 0x0A \| hilbert_u64_be \| enc_bytes(path)` | `∅` (0 bytes) |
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
| `0x0A` | `geo_cell` | `0x0A \| hilbert_u64_be` (64-bit big-endian Hilbert curve cell key for `IndexKind.geo = 5`, `GeoCurve.hilbert64 = 0`) |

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

### 1.5 Index Catalog Metadata (`IndexKind`, `GeoCurve`, Persistence v1/v2/v3)

- **`IndexKind` (`u8`)**: `scalar = 0`, `composite = 1`, `array_contains = 2`, `fulltext = 3`, `vector = 4`, `geo = 5`.
- **`GeoCurve` (`u8`)**: `hilbert64 = 0` (`geo_min_level` default `4`, `geo_max_level` default `20`; valid range `1..30` with `geo_min_level <= geo_max_level`).
- **`IndexDef` Catalog Record (`0x05 | enc_bytes("__catalog__") | enc_bytes("index_def:<10-digit-id>")`)**:
  - **Base payload (all versions)**:
    `version (u8: 1 | 2 | 3) | id (u32 LE) | kind (u8) | state (u8) | max_array_index_elements (u32 LE) | name (bytes) | collection_pattern (bytes) | field_count (u32 LE) | (field_name (bytes) | direction (u8))*`.
  - **v1 (`version = 1`)**: Base payload only (non-vector, non-geo, non-collection-group indexes).
  - **v2 (`version = 2`)**: Appends a 9-byte vector trailer: `vector_dims (u32 LE) | vector_metric (u8: 0=cosine, 1=l2, 2=dot) | vector_m (u16 LE) | vector_ef_construction (u16 LE)`.
  - **v3 (`version = 3`, emitted whenever `kind == .geo` or `collection_group == true`)**: Appends `meta_flags (u8)` followed by flagged trailers in ascending bit order:
    - `0x01`: Vector metadata present — 9 bytes (`vector_dims: u32 LE | vector_metric: u8 | vector_m: u16 LE | vector_ef_construction: u16 LE`).
    - `0x02`: Geo metadata present — 3 bytes (`geo_curve: u8 | geo_min_level: u8 | geo_max_level: u8`).
    - `0x04`: `collection_group = true` (boolean flag only; no extra trailing bytes).

---

## 2. Wire Codec (`wire_codec.zig`, `wire_payloads.zig`)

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

### 2.4 Filter Operators (`FilterOp`)
| Code | Name | Operand Type & Wire Validation |
| :---: | :--- | :--- |
| `0` | `eq` | Any `Value` |
| `1` | `ne` | Any `Value` |
| `2` | `lt` | Any `Value` |
| `3` | `le` | Any `Value` |
| `4` | `gt` | Any `Value` |
| `5` | `ge` | Any `Value` |
| `6` | `in` | `array` |
| `7` | `array_contains` | Any scalar `Value` |
| `8` | `starts_with` | Valid UTF-8 `string` |
| `9` | `array_contains_any` | `array` (capped at `32` elements in subscriptions; `max_or_branches` in queries) |
| `10` | `not_in` | `array` (capped at `32` elements in subscriptions; `max_or_branches` in queries) |
| `11` | `exists` | `boolean` (`true` = field non-`absent`, `false` = field `absent`) |

### 2.5 `QueryReq` (`msg_type = 3`) Trailing `ext_flags`
After the base fields (`collection_path`, `flags`, optional `depth`, `filters`, `order_by`, optional `limit`, optional `page_cursor`, `projection`, `include_refs`) and optional legacy `or_groups` (`flags & 0x40`) and `fulltext` (`flags & 0x80`) blocks, `QueryReq` supports a backwards-compatible trailing extension block beginning with `ext_flags (u8)`. Flagged sections are encoded and decoded strictly in ascending bit order:

| Bit | Extension | Wire Layout (Little-Endian) |
| :---: | :--- | :--- |
| `0x01` | **VectorQuery** | `field (bytes, 1..256) \| metric (u8: 0=cosine, 1=l2, 2=dot) \| ef_search (u16) \| has_max_distance (u8) \| [max_distance (f32)] \| dims (u32, 1..4096) \| values (f32[dims])` — all floats must be finite |
| `0x02` | **HybridRrfConfig** | `cfg_flags (u8: 0x01 = bm25_only; bits 0xFC must be 0) \| rrf_k (u32) \| bm25_weight (f32) \| vector_weight (f32) \| bm25_k1 (f32) \| bm25_b (f32) \| bm25_k (u32) \| vector_k (u32) \| candidate_multiplier (u16) \| fulltext_match_mode (u8: 0=all_terms, 1=any_term)` — all floats must be finite |
| `0x04` | **AggregateSpec** | `group_by_count (u32, <=4) \| group_by (bytes[group_by_count]) \| agg_count (u32, 1..8) \| (alias (bytes, 1..64 UTF-8) \| op (u8: 0=count, 1=sum, 2=avg, 3=min, 4=max) \| has_field (u8) \| [field (bytes)])* \| has_group_limit (u8) \| [group_limit (u32)] \| group_order_by_count (u32, <=16) \| (field (bytes) \| direction (u8))*` |
| `0x08` | **GeoQuery** | `field (bytes, 1..256 UTF-8) \| kind (u8: 0=near, 1=within_box) \| payload` — `near (0)`: `lat (f64) \| lng (f64) \| radius_meters (f64)`; `within_box (1)`: `min_lat (f64) \| min_lng (f64) \| max_lat (f64) \| max_lng (f64)` (all finite) |
| `0x10` | **CollectionGroupSpec** | `collection_id (bytes) \| has_scope_prefix (u8) \| [scope_prefix (bytes)] \| has_depth (u8) \| [min_depth (u16) \| max_depth (u16)]` (`0` = unset) |

### 2.6 `QueryResp` (`msg_type = 4`) Trailing `resp_ext_flags`
After the base fields (`snapshot_revision`, `database_epoch`, `count`, `items`, `next_page_cursor`, `included_refs`), `QueryResp` omits any trailing byte when no extension is present (`resp_ext_flags == 0`). When non-zero, `resp_ext_flags (u8)` is appended followed by flagged sections in ascending bit order:

| Bit | Extension | Wire Layout (Little-Endian) |
| :---: | :--- | :--- |
| `0x01` | **Vector Distances** | `count (u32) \| distances (f32[count])` |
| `0x02` | **Hybrid RRF / BM25 Scores** | `score_flags (u8: 0x01 = bm25_score interleaved; 0x00 = omitted, e.g., under residual RLS) \| count (u32) \| (score (f32) \| [bm25_score (f32)])*` |
| `0x04` | **Self-Describing `AggregateResult`** | `group_count (u32) \| alias_count (u32) \| aliases (bytes[alias_count]) \| group_by_count (u32) \| group_by (bytes[group_by_count]) \| groups[group_count]: (key_values (Value[group_by_count]) \| agg_values (Value[alias_count]))` |
| `0x08` | **Geo Distances (meters)** | `count (u32) \| geo_distances_m (f32[count])` |

### 2.7 `SubscribeQuerySpec` Trailing Extension Gate
Inside `SUBSCRIBE_REQ` (`msg_type = 9`), the optional trailing Class B/C `SubscribeQuerySpec` (`has_spec`, `filters`, `order_by`, `limit`, `or_groups`, `fulltext`, optional `count_only`) may be followed by an optional `sub_ext_flags (u8)`. Decoders strictly reject any non-zero `sub_ext_flags` with `InvalidEncoding`: live subscriptions support extended filter operators (`starts_with`, `array_contains_any`, `not_in`, `exists`), while Hybrid Search, Server-Side Aggregations, Geo / Spatial Search, and Collection Group Queries are one-shot query operations.

### 2.8 `AdminIndexReq` (`msg_type = 18`) v3 Trailer
Base layout: `action (u8: 0=create, 1=mark_ready, 2=drop, 3=list) | id (u32 LE) | name (bytes) | collection_pattern (bytes) | kind (u8) | state (u8) | max_array_index_elements (u32 LE) | field_count (u32 LE) | (field_name (bytes) | direction (u8))*`.

- When `kind == vector (4)` and bytes remain: `vector_dims (u32 LE) | vector_metric (u8) | [vector_m (u16 LE) | vector_ef_construction (u16 LE)]`.
- Optional **v3 trailer** when bytes remain after base (and vector) fields: `v3_flags (u8)`:
  - `0x04`: sets `collection_group = true` (pattern must match `**/collectionId` or `**/collectionId/$docId`).
  - `0x02`: followed by 3-byte geo metadata: `geo_curve (u8) | geo_min_level (u8) | geo_max_level (u8)`.

### 2.9 Query Execution `PlanKind` (`explain_resp`, `msg_type = 17`)
| Code | `PlanKind` | Description |
| :---: | :--- | :--- |
| `0` | `primary_scan` | Primary record-key range scan |
| `1` | `index_scan` | Single-range secondary index scan |
| `2` | `multi_range_index_scan` | Multi-range (`IN` / `OR` / `array_contains_any`) index scan |
| `3` | `array_index_scan` | `array_contains` index scan |
| `4` | `short_circuit_denied` | Statically denied by RLS (zero storage scans) |
| `5` | `fulltext_index_scan` | Inverted full-text token index scan |
| `6` | `vector_index_scan` | HNSW vector similarity index scan |
| `7` | `hybrid_rrf_scan` | Hybrid Search (Okapi BM25 + HNSW Reciprocal Rank Fusion or pure BM25) |
| `8` | `aggregate_scan` | Server-Side Aggregation scan (hash or streaming ordered) |
| `9` | `geo_index_scan` | 64-bit Hilbert Geo / Spatial index scan |
| `10` | `collection_group_scan` | Cross-partition Collection Group fan-out scan |

---

## 3. FFI ABI Codec (`ffi_codec.zig`)

- **Native C-ABI / N-API Buffer**:
  `ZdbBuffer { uint8_t* ptr; size_t len; size_t cap; void* arena_handle; }`
- **`wasm32` Packed Result**:
  `u64 = (@as(u64, out_ptr) << 32) | @as(u64, out_len)` pointing to `[u32_le status_code | canonical_payload]`.
- Canonical Value and `RecordEnvelope` batch framing reuses little-endian Wire value encoding for zero ambiguity across Zig, WASM, Node N-API, Swift, and Kotlin.
