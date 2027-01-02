# Hemefox binary formats

Storage keys and records use big-endian numbers. Network frames use little-endian numbers. Within each format, `bytes` means a `u32` length followed by exactly that many bytes. Text uses UTF-8. Square brackets mark optional fields. The layout tables list fields in encoding order.

## Storage

### Keys

Each key starts with a family byte and an escaped partition ID. Escape an embedded `00` byte as `00 ff` and terminate the result with `00 00`. In this table `E(s)` means the complete escaped string, including that terminator.

| Family | After the partition ID | Stored value |
| --- | --- | --- |
| `01` | `E(path)` | Record |
| `02` | `index_id u32`, ordered components, `E(path)` | Secondary entry |
| `03` | `revision u64`, `ordinal u32` | Journal event |
| `04` | `E(client_id)`, `E(mutation_id)` | Mutation receipt |
| `05` | `E(meta_key)` | Metadata |

For descendants of a non-root path, form a prefix from the record family, escaped partition, and the escaped path followed by `/` without a terminator. Scan from the prefix inclusive to the prefix plus `ff` exclusive. For the root, use one slash. Append `00 01` to the lower bound to skip the exact root record. The upper bound still ends in `ff`.

A geographic index inserts an ordered Hilbert cell after its equality fields and before the path. All record and index keys end in a canonical path. The decoder checks the path and its final terminator.

### Ordered components

| Tag | Type | Encoding |
| :---: | :--- | :--- |
| `0x01` | `null` | `0x01` |
| `0x02` | `boolean` | `0x02 \| (0x00 if false else 0x01)` |
| `0x03` | `number` (`int64` / `float64`) | [Numeric encoding](#numeric-encoding) |
| `0x04` | `timestamp` | `0x04 \| u64_be(bits(ts) ^ (1 << 63))` |
| `0x05` | `string` | `0x05 \| enc_bytes(s)` |
| `0x06` | `bytes` | `0x06 \| enc_bytes(b)` |
| `0x07` | `reference` | `0x07 \| enc_bytes(path.bytes)` |
| `0x08` | `array` | `0x08 \| (0x01 \| enc(elem_i))* \| 0x00` |
| `0x09` | `object` | `0x09 \| (0x01 \| enc_bytes(key_i) \| enc(val_i))* \| 0x00` |
| `0x0A` | `geo_cell` | `0x0A \| hilbert_u64_be` (Hilbert cell in a geographic index) |

Descending components complement each byte of the ascending encoding. The path remains ascending and breaks ties.

#### Numeric encoding

Integers and floating-point numbers share the tag `03`. The next byte selects the numeric class. For a nonzero finite number, bias the binary exponent by 32,768 and store it in a `u16`. Shift the unsigned significand so the leading one occupies bit 63 of a `u64`. Both fields are big-endian.

| Class byte | Value | Following bytes |
| --- | --- | --- |
| `00` | Negative infinity | None |
| `01` | Negative finite | Complemented exponent and significand |
| `02` | Zero, including signed zero | None |
| `03` | Positive finite | Exponent and significand |
| `04` | Positive infinity | None |
| `05` | NaN | None |

The keys for integer 5 and floating-point 5.0 compare equal. The keys for the integers 2⁵³ and 2⁵³ + 1 remain distinct. The smallest positive subnormal has a biased exponent of 31,694.

### Records and journal events

A record stores `revision u64`, `generation u64`, `deleted u8` and the payload. The payload tag is one byte. The network value codec uses the same tags with little-endian lengths and numbers.

| Tag | Value | Following data |
| --- | --- | --- |
| 0, 1 | Absent, null | None |
| 2 | Boolean | One byte, 0 or 1 |
| 3, 4, 5 | Signed integer, double, timestamp | Eight bytes |
| 6, 7, 8 | String, bytes, reference | `bytes`, with a canonical path for a reference |
| 9 | Array | `count u32` and that many values |
| 10 | Object | `count u32` and that many field-name and value pairs |

The journal key supplies the partition, revision and ordinal. The value contains `tx_id u64`, mutation ID and path as `bytes`, `op u8`, a `u32` field count and those field names, then two values for the prior indexed fields and the new state or delta. A known generation adds `01` and a nonzero `u64`. An event without the suffix has unknown generation. A partial or invalid suffix makes the entry unreadable.

### Index catalog

Index definitions use metadata keys of the form `idx_def:42` with the decimal ID in the catalog partition `__catalog__`. Writers emit format 3. Readers accept formats 1 through 3. The following rows are cumulative.

| First version | Fields |
| --- | --- |
| 1 | `version u8`, `id u32`, name and collection pattern as `bytes`, `kind u8`, `state u8`, `field_count u16`, then the name as `bytes` and direction as `u8` for each field |
| 2 | `max_array_index_elements u64`, `vector_dims u32`, `vector_metric u8`, `vector_m u16`, `vector_ef_construction u16`, `geo_curve u8`, `geo_min_level u8`, `geo_max_level u8` |
| 3 | `collection_group u8` |

Kinds 0 through 5 mean scalar, composite, array membership, full-text, vector and geographic. States 0 through 2 mean building, ready and dropping. Directions 0 and 1 mean ascending and descending. Metrics 0 through 2 mean cosine, squared L2 and negative dot product. Curve 0 is Hilbert64.

## Network frames

### Header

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

A frame has 16 header bytes followed by `payload_len` bytes. A response repeats the request ID. Set the reserved field to zero.

### Message numbers

`auth_req (1)`, `auth_resp (2)`, `query_req (3)`, `query_resp (4)`, `mutate_req (5)`, `mutate_resp (6)`, `tx_req (7)`, `tx_resp (8)`, `subscribe_req (9)`, `subscribe_ack (10)`, `subscribe_delta (11)`, `subscribe_resync (12)`, `unsubscribe_req (13)`, `sync_pull_req (14)`, `sync_pull_resp (15)`, `explain_req (16)`, `explain_resp (17)`, `admin_index_req (18)`, `admin_index_resp (19)`, `admin_backup_req (20)`, `admin_backup_resp (21)`, `ping (22)`, `pong (23)`, `error_resp (255)`.

### Cursors

A subscription cursor contains the database epoch, partition ID, revision, query hash, security version and partition revisions. A query page cursor contains the database epoch, query hash, security version, snapshot revision, last sort tuple and last path. The two cursors have different layouts. A change pull uses a revision and an optional ordinal.

### Change pulls

For request 14, write a partition ID as `bytes`, `after_revision u64`, `has_epoch u8`, and an optional `expected_epoch u64`. A cursor within a revision adds byte `01` and `after_ordinal u32`. Set header flag `0x0001` to request generations. A starting revision of `UINT64_MAX` means revision zero with no ordinal.

Response 15 begins with four `u64` fields in order, the database epoch, current revision, retention floor and security version. A `u32` count precedes the events. Each event starts with partition ID as `bytes`, `revision u64` and `ordinal u32`. The remaining fields follow the journal value order through the two values, using little-endian lengths and numbers. Operations 0 through 4 mean insert, update, delete, view exit and view invalidation.

Hemefox then writes `has_more u8` and `last_ordinal u32`. The ordinal `UINT32_MAX` marks a completed revision. A decoder can also read pages without either pagination field. Exactly one of the following endings applies after the ordinal.

| Suffix | Meaning |
| --- | --- |
| Empty | Base response |
| `01` | Refresh the authorized snapshot. The event count, retention floor and `has_more` are zero. |
| `02` and one `u64` per event | Generations in event order, only on a nonempty opted-in page. Zero means unknown. |

Authenticated empty pages have the same layout regardless of flags. See [resuming a change pull](STORAGE.md#resuming-a-change-pull) for checkpoint rules.

### Filter operators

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
| `9` | `array_contains_any` | Array, up to 32 elements in subscriptions |
| `10` | `not_in` | Array, up to 32 elements in subscriptions |
| `11` | `exists` | `boolean` (`true` = field non-`absent`, `false` = field `absent`) |

### Query request

Request 3 starts with the collection path and a flags byte. The flags identify shallow reads (`01`), count (`02`), depth (`04`), limit (`08`), page cursor (`10`), exact read (`20`), OR groups (`40`) and text search (`80`). The remaining base fields are optional depth, filters, order, optional limit, optional page cursor, projection and included references. OR groups and text search follow when selected.

An optional extension byte selects the following blocks. Write them in ascending bit order. Floating-point parameters must be finite. All lengths and numbers in these blocks are little-endian.

| Bit | Extension | Wire Layout (Little-Endian) |
| :---: | :--- | :--- |
| `0x01` | **VectorQuery** | `field (bytes, 1..256) \| metric (u8: 0=cosine, 1=l2, 2=dot) \| ef_search (u16) \| has_max_distance (u8) \| [max_distance (f32)] \| dims (u32, 1..4096) \| values (f32[dims])` |
| `0x02` | **HybridRrfConfig** | `cfg_flags (u8: 0x01 = bm25_only, bits 0xFC must be 0) \| rrf_k (u32) \| bm25_weight (f32) \| vector_weight (f32) \| bm25_k1 (f32) \| bm25_b (f32) \| bm25_k (u32) \| vector_k (u32) \| candidate_multiplier (u16) \| fulltext_match_mode (u8: 0=all_terms, 1=any_term)` |
| `0x04` | **AggregateSpec** | `group_by_count (u32, <=4) \| group_by (bytes[group_by_count]) \| agg_count (u32, 1..8) \| (alias (bytes, 1..64 UTF-8) \| op (u8: 0=count, 1=sum, 2=avg, 3=min, 4=max) \| has_field (u8) \| [field (bytes)])* \| has_group_limit (u8) \| [group_limit (u32)] \| group_order_by_count (u32, <=16) \| (field (bytes) \| direction (u8))*` |
| `0x08` | **GeoQuery** | `field (bytes, 1..256 UTF-8) \| kind (u8: 0=near, 1=within_box) \| payload`. Near uses `lat (f64) \| lng (f64) \| radius_meters (f64)`. Box uses `min_lat (f64) \| min_lng (f64) \| max_lat (f64) \| max_lng (f64)` (all finite) |
| `0x10` | **CollectionGroupSpec** | `collection_id (bytes) \| has_scope_prefix (u8) \| [scope_prefix (bytes)] \| has_depth (u8) \| [min_depth (u16) \| max_depth (u16)]` (`0` = unset) |

### Query response

Response 4 contains the snapshot revision, database epoch, count, items, next-page cursor and included references. If any extensions are present, the server appends a flags byte followed by the selected blocks in ascending bit order.

| Bit | Extension | Wire Layout (Little-Endian) |
| :---: | :--- | :--- |
| `0x01` | **Vector Distances** | `count (u32) \| distances (f32[count])` |
| `0x02` | **Hybrid RRF / BM25 Scores** | `score_flags (u8: 0x01 = bm25_score interleaved, 0x00 = omitted, e.g., under residual RLS) \| count (u32) \| (score (f32) \| [bm25_score (f32)])*` |
| `0x04` | **Aggregate result** | `group_count (u32) \| alias_count (u32) \| aliases (bytes[alias_count]) \| group_by_count (u32) \| group_by (bytes[group_by_count]) \| groups[group_count]: (key_values (Value[group_by_count]) \| agg_values (Value[alias_count]))` |
| `0x08` | **Geo Distances (meters)** | `count (u32) \| geo_distances_m (f32[count])` |

### Subscription filters

Request 9 can carry a query specification with filters, order, limit, OR groups, text search and an optional count flag. If an extension byte follows the count flag it must be zero. Use ordinary queries for hybrid, aggregate, vector, geographic and collection-group reads.

### Index administration

Request 18 starts with `action u8`, `id u32`, name and collection pattern as `bytes`, `kind u8`, `state u8`, `max_array_index_elements u32` and `field_count u32`. Each field has a name as `bytes` and a direction as `u8`.

| Action | Operation |
| --- | --- |
| 0 | Create an index |
| 1 | Change its state |
| 2 | Drop an index |
| 3 | List definitions |

An index has at most 16 fields. A geographic index accepts one to nine fields with the last in ascending order. Its minimum and maximum levels must be in 1–30 and in increasing or equal order.

A vector create request supplies `vector_dims u32` (1–4,096) and `vector_metric u8`. The optional pair `vector_m u16` (4–64) and `vector_ef_construction u16` (16–512) defaults to 16 and 100. End the payload at the metric to use both defaults. A partial pair is invalid.

An optional trailing flags byte uses `04` for a collection group and `02` for geographic metadata. Only geographic definitions accept `02`. When set, write the curve, minimum level and maximum level as three single bytes.

### Explain plans

The plan code in response 17 identifies the access method. A ranked or aggregate query can use more than one operation.

| Code | Plan |
| --- | --- |
| 0 | `primary_scan` |
| 1 | `index_eq` |
| 2 | `index_range` |
| 3 | `index_geo` |
| 4 | `index_fulltext` |
| 5 | `index_vector` |
| 6 | `composite_scan` |
| 7 | `or_union` |
| 8 | `fallback_scan` |
| 9 | `short_circuit_denied` |
| 10 | `collection_group_scan` |

## Native and WebAssembly results

C calls return a status and write a `ZdbBuffer` with a pointer, length, capacity and arena handle. Read only the first `len` bytes. Release the result once with `zdb_buffer_free`. The Node addon returns an owned Buffer.

A packed WebAssembly result uses the high 32 bits for the pointer and the low 32 bits for the length. The addressed memory contains a little-endian `u32` status followed by the payload. Copy the result before calling `zdb_wasm_free(ptr, len)`.

The [storage codec](../core/codec/storage_codec.blood), [wire payloads](../core/codec/wire_payloads.blood), [index catalog](../core/partition/index_manager.blood) and [C header](../ffi/include/zdb.h) define the field layouts.
