# ZDB Semantic Contract (`SPEC_SEMANTIC_CONTRACT.md`)

**Status**: Canonical (v0.1)
**Scope**: Data model, total ordering, path/record boundaries, mutation primitives, idempotency, OCC transactions, schemas, and RLS evaluation rules.

---

## 1. Canonical `Value` Type System

Every value in ZDB (storage, wire, WASM, N-API, C-ABI, and SDKs) conforms to the 11-variant `Value` union:

| Tag | Name | Payload | Notes |
| :---: | :--- | :--- | :--- |
| `0` | `absent` | `void` | Missing field or `deleteField` sentinel in `patch`; never persisted inside `object`. |
| `1` | `null` | `void` | Explicit JSON/ZDB `null`. |
| `2` | `boolean` | `bool` | `false < true`. |
| `3` | `int64` | `i64` | Exact 64-bit signed integer. In the TypeScript SDK (`sdks/typescript/src/wire.ts`), decodes as JS `number` when within `Number.MIN_SAFE_INTEGER..Number.MAX_SAFE_INTEGER` (`-(2^53 - 1)`..`2^53 - 1`), otherwise as `bigint`. |
| `4` | `float64` | `f64` | IEEE-754 binary64. |
| `5` | `timestamp` | `i64` | UTC microseconds since Unix epoch (`1970-01-01T00:00:00Z`). |
| `6` | `string` | `[]const u8` | Valid UTF-8, binary collation. |
| `7` | `bytes` | `[]const u8` | Arbitrary byte slice. |
| `8` | `reference` | `Path` | Validated canonical `Path`. |
| `9` | `array` | `[]const Value` | Ordered sequence of `Value`. |
| `10` | `object` | `[]const Field` | Keys strictly sorted ascending by UTF-8 byte order, unique keys, no persisted `absent`. |

---

## 2. Strict Total Ordering (`Value.compare`)

1. **Type Rank**:
   `absent (0) < null (1) < boolean (2) < number{int64, float64} (3) < timestamp (4) < string (5) < bytes (6) < reference (7) < array (8) < object (9)`.
2. **`boolean`**: `false < true`.
3. **`number` (`int64` and `float64` unified)**:
   - Special values: `-Inf < all finite numbers < +Inf < NaN`.
   - All `NaN` bit patterns compare equal (`.eq`) in total index order.
   - `-0.0 == +0.0 == int64(0)`.
   - Exact cross-type finite comparison (`i: i64` vs `f: f64`):
     - If `f < -9223372036854775808.0` (`-2^63`) => `i > f`.
     - If `f >= 9223372036854775808.0` (`+2^63`) => `i < f`.
     - Otherwise `trunc_f = @trunc(f)` fits losslessly in `i64`. Compare `i` against `@as(i64, @intFromFloat(trunc_f))`, breaking ties by the sign of `f - trunc_f`.
4. **`timestamp`**: Signed `i64` numeric order.
5. **`string`, `bytes`, `reference`**: Bytewise lexicographical (`std.mem.order(u8, a, b)`).
6. **`array`**: Lexicographical element-by-element `Value.compare`; shorter prefix `<` longer array.
7. **`object`**: Lexicographical `(key, Value.compare(val))` over canonically sorted keys; shorter prefix `<` longer object.

---

## 3. `absent` vs `null` Semantics

- Persisted `object` payloads **never** store `absent` fields.
- Every value-comparison filter (`==`, `!=`, `<`, `<=`, `>`, `>=`, `IN`, `array_contains`, `starts_with`, `array_contains_any`, `not_in`) on field `f` evaluates to **`false`** when `f` is `absent`:
  - `where("age", "!=", 18)` and `not_in` match documents with `age: null` (unless `null` is in the `not_in` list) or `age: 20`, and do **not** match documents lacking `age`.
  - `where("age", "==", null)` matches documents with `age: null` only.
  - **`exists` is the sole operator that inspects field presence**: `exists(f, true)` matches any non-`absent` value (including explicit `null`), while `exists(f, false)` matches only when `f` is `absent` (never matching `f: null`).
- Secondary index entries omit records where any indexed scalar field is `absent` (sparse indexing).
- Filter equality `a == b` uses `Value.compare(a, b) == .eq` (so `int64(5) == float64(5.0)` is `true`).
- In `patch(path, fields)`, a field value of `absent` deletes that key (`deleteField`), while `null` sets the key to `Value.null`.

---

## 4. Canonical `Path`, `RECORD` Boundaries & Partition Bucketing

- **Path Grammar**:
  - Must start with `/`.
  - No trailing `/` (except root `/`).
  - No empty segments (`//`), no `.` or `..` segments.
  - Valid UTF-8 without `\0`.
  - Max depth: `32` segments (root `/` is depth `0`).
  - Max segment length: `512` bytes.
- **Boundary Resolution**:
  - **Zero-Config Auto-Boundary (Default)**: When no explicit boundary rule matches, `BoundaryRegistry` resolves paths uniformly using alternating collection/document depth — even depths (`2, 4, 6, ...`, e.g. `/tasks/t1`, `/orgs/acme/posts/p1`) are `RECORD` boundaries and odd depths (`>= 3`, e.g. `/orgs/acme/posts/p1/likes`) are field subpaths of their parent document, partitioned by the root segment.
  - **Opt-In Explicit Boundaries**: Users can register explicit rules via `zdb.json` or `POST /admin/boundaries` for custom per-tenant partitioning or hotspot bucketing. Explicit rules take priority by longest/most-specific match (most segments, breaking ties by literal segment count). Examples:
    - `/orgs/$orgId/posts/$postId` -> `partition_id = orgId`
    - `/orgs/$orgId/messages/$messageId` -> `partition_id = "{orgId}#b{bucket(messageId, N)}"`
- **Deterministic `bucket(id, N)`**:
  - **FNV-1a 64-bit** (`offset_basis = 0xcbf29ce484222325`, `prime = 0x100000001b3`) over UTF-8 bytes of `id`, modulo `N` (`u32`). Identical across Zig, TypeScript, Swift, and Kotlin.
- **Record Envelope**:
  - `{ partition_id, path, revision: u64, generation: u64, deleted: bool, payload: Value.object }`.
  - Payload size limit: configurable default `256 KiB`, hard ceiling `1 MiB` (`RECORD_TOO_LARGE`).
  - `generation` starts at `1` on initial creation; `delete` at boundary writes a tombstone preserving `generation`; subsequent recreation increments `generation` to `prev_gen + 1`.

---

## 5. Mutation Primitives, Idempotency & OCC Transactions

Every write submits `MutationEnvelope { client_id, mutation_id, base_revision, record_generation, op, path, payload }`:

- **`set(path, val)`**:
  - At boundary: replaces record payload (must be `.object`). Enforces `record_generation` (`null` = blind; `0` = create-only; `>= 1` = must match live generation).
  - At subpath: creates parent record if missing (`gen = 1` or `prev_gen + 1` if tombstone and blind) and missing intermediate `.object` containers; returns `TYPE_MISMATCH` if any intermediate segment is non-object.
- **`patch(path, fields)`**:
  - Shallow top-level field replacement (`absent` = `deleteField`, `null` = `Value.null`). Rejects missing (`NOT_FOUND`) or tombstoned (`RECORD_DELETED`) records and generation mismatches (`GENERATION_MISMATCH`).
- **`increment(path, delta)`**:
  - Atomic `i64`/`f64` addition (`i64 + i64` checked overflow -> `NUMERIC_OVERFLOW`; mixed `i64`/`f64` -> `f64`). Initializes from `0` if field is `absent`; rejects non-numeric existing values with `TYPE_MISMATCH`.
- **`compareAndSet(path, expected_rev, expected_gen, val)`**:
  - Succeeds iff `(revision, generation) == (expected_rev, expected_gen)` on a live record (or `(0, 0)` when creating absent record); else `CAS_CONFLICT`.
- **`delete(path, expected_gen?)`**:
  - At boundary: writes tombstone preserving `generation`, clears payload, bumps `revision`.
  - At subpath: deletes only the target field, bumps `revision`, preserves record and `generation`.
- **`transaction(partition_id, read_set, range_reads, ops)`**:
  - Strictly single-partition OCC; cross-partition ops/reads fail with `CROSS_PARTITION_TX_NOT_SUPPORTED`.
  - Validates every `(path, expected_rev, expected_gen)` in `read_set` and every `(index_id, start_key, end_key, snapshot_rev)` in `range_reads` against `ChangeJournal` (`snapshot_rev + 1 .. current_rev`), aborting with `TX_CONFLICT` on point or phantom conflict.
- **Idempotency, Receipts & GC Floor**:
  - **Principal-Scoped Receipt Keys**: Post-upgrade mutation receipts are keyed by `(partition_id, principal_key, client_id, mutation_id)` — where `principal_key` is derived from the authenticated caller's `sub` (or the shared anonymous namespace in anonymous `--dev` mode) — preventing cross-principal replay, cache poisoning, or receipt squatting. Matching receipts return the stored `MutationReceipt` without re-execution.
  - **Safe Legacy Fallback**: If no principal-scoped receipt exists, lookup falls back to the legacy raw key `(partition_id, client_id, mutation_id)` **strictly** for pre-upgrade entries with `request_hash == null`. Post-upgrade entries with a non-null `request_hash` never match across principals.
  - **SHA-256 Request Fingerprint Validation**: Post-upgrade receipts store a SHA-256 `request_hash` over the canonical operation, path, and payload. Reusing an existing `(partition_id, principal_key, client_id, mutation_id)` with a different payload or operation fails with `IDEMPOTENCY_CONFLICT`.
  - **Authorization-Before-Expiry Ordering**: Write RLS (`can_create`, `can_update`, `can_delete`) is evaluated **before** checking `base_revision != 0 && base_revision < gc_floor_revision` (`RECEIPT_EXPIRED`) across single-op mutations, transactions (`tx`), and subtree deletions (`deleteSubtree`). Unauthorized callers always receive `PERMISSION_DENIED` rather than `RECEIPT_EXPIRED`, preventing unauthorized probing of `gc_floor_revision` retention watermarks. Unseen authorized mutations with `base_revision != 0 && base_revision < gc_floor_revision` fail with `RECEIPT_EXPIRED`.

---

## 6. Optional Schemas & Explicit Indexes

- Schemaless by default; optional `CollectionSchema` per path pattern enforces field types (including `FieldType.geo` for `{lat, lng}` / `{lat, lon}` or GeoJSON `Point`) and required fields (`SCHEMA_VALIDATION_FAILED`).
- Explicit indexes (`scalar`, `composite`, `array_contains`, `fulltext`, `vector`, `geo`), plus `collection_group: true` index definitions using `**/collectionId` or `**/collectionId/$docId` patterns.
- Bounded `array_contains` indexes extract deduplicated scalar elements capped at `max_array_index_elements` (default `64`; exceeded -> `ARRAY_INDEX_LIMIT_EXCEEDED`).
- Only `READY` indexes may be selected by query planners (`BUILDING` and `DROPPING` are excluded).

---

## 7. Compiled V1 RLS Evaluation Contract

Row-Level Security policies (`core/security/rls_parser.zig`, `core/security/rls_compiler.zig`) attach boolean expressions to path patterns (e.g., `/orgs/$orgId/posts/$postId`) across five operations: `can_get`, `can_list`, `can_create`, `can_update`, and `can_delete`.

- **Allowed Expression Roots & Values**:
  - `auth`: `auth.uid` (JWT `sub` when authenticated, else `absent`), `auth.authenticated` (`bool`), and `auth.claims.<path...>` (nested JWT claim lookup; `absent` when unauthenticated).
  - `record` / `record.<field...>`: existing persisted document payload.
  - `newRecord` / `newRecord.<field...>`: incoming post-mutation document payload.
  - `$var`: bound path segment variable extracted from the matching policy pattern (e.g., `$orgId`, `$postId`).
  - Literals: strings (`'...'` or `"..."`), `int64`, `float64`, `true`, `false`, `null`, and list literals `[...]`.
- **Supported Operators & Built-Ins**:
  - Comparisons (`core/security/rls_compiler.zig:932-965`):
    - Equality (`==`, `!=`): uses canonical `Value.compare` (so `int64(5) == float64(5.0)` is `true`). Any comparison involving `absent` evaluates to `false` (except explicit root nullity checks on `auth`, `auth.uid`, `record`, and `newRecord`).
    - Ordering (`<`, `<=`, `>`, `>=`): **not** unrestricted canonical total ordering — comparing values with incompatible type ranks (note `int64` and `float64` share type rank `3` and remain mutually comparable) or comparing `null`, `boolean`, `array`, or `object` values always returns **`false`**.
  - Set/array membership: `<lhs> in [...]` or `<lhs> in <array_field>`.
  - Organization membership helper: `isMember(org_expr)` (any role), `isMember(org_expr, 'role')`, or `isMember(org_expr, ['role1', 'role2'])`, where `org_expr` is a single-step value (`$var`, literal, `auth.claims.*`, `record.*`, or `newRecord.*`).
  - Logical operators: `&&`, `||`, `!`, and grouping parentheses `(...)`.
- **Explicitly Rejected Constructs & Reserved Keywords (Compile-Time Error)**:
  - Arbitrary roots (`request`, `resource`, `existing`, unbound identifiers), method calls (`.contains(...)`, `.matches(...)`, `.exists(...)`), dynamic bracket indexing (`record[k]`), cross-record arrow dereference (`->`), user functions, and expressions exceeding `max_ast_depth = 32` or `max_ast_nodes = 256`.
  - Reserved keywords rejected by `core/security/rls_parser.zig:384-409,662` **even as field/member names** (e.g., `record.get`, `record.ref`, `record.all` fail to compile): `get`, `getAfter`, `ref`, `deref`, `map`, `filter`, `all`, `exists`, `existsAfter`, `for`, `while`, `loop`, `fn`, `function`, `return`, `let`, `var`, `const`.
- **Fail-Closed Default**:
  - For authenticated non-admin requests, any path without a matching policy or any policy omitting the rule for the requested operation (`can_* == null`) evaluates to **`false`** (deny).
- **Pre-`LIMIT` Query Enforcement**:
  - `can_list` constraints are extracted and evaluated **before** `LIMIT`, `PageCursor` pagination, and aggregations so denied records never leak via result-count oracles. `PreparedListPolicy` resolves a collection-level policy once per query while falling back to per-row `canList` if a more-specific literal child policy exists.
- **Record Bindings by Operation**:
  - `can_get` / `can_list`: `record = stored`, `newRecord = absent`.
  - `can_create`: `old_record` is `null` (`record == null` evaluates to **`true`** via explicit root nullity check; `record != null` is `false`), while any field access `record.<field>` evaluates to **`absent`** so field checks like `record.x == null` evaluate to **`false`** — check `newRecord.*` for incoming fields. `newRecord = incoming`.
  - `can_update`: `record = existing`, `newRecord = incoming`.
  - `can_delete`: `record = existing`, `newRecord = absent`.

---

## 8. Query & Realtime Resource Budgets

To ensure predictable tail latency and prevent memory exhaustion or side-channel scan-budget oracles, ZDB enforces concrete server-side limits across query execution, reference resolution, fulltext search, and live-query views:

- **Query Complexity Limits**: `max_query_filters = 64`, `max_query_order_by = 16`, `max_query_or_groups = 16`, `max_query_includes = 16`, `max_query_projections = 64`, and `max_query_projection_bytes = 4096`.
- **`include_refs` Resolution Caps**: Depth-1 reference batch resolution (`core/query/ref_resolver.zig`) caps each query at **`256` distinct canonical targets** and **`4 MiB` cumulative decoded bytes** (returning `QUERY_TOO_EXPENSIVE` when exceeded). Subpath aliases (references that do not address a canonical `RECORD` boundary) and unauthorized targets are rejected as `.not_found` without loading or disclosing parent record existence.
- **Fulltext Search Limits**: Fulltext queries enforce a maximum **`4096`-byte** query text, **`256`-byte** field name, and **`64` unique query tokens** (`QUERY_TOO_EXPENSIVE` / `INVALID_ARGUMENT`; wire decoders also reject oversized text/field payloads).
- **Residual-RLS Scan-Budget Isolation**: Query scan-budget accounting isolates per-branch `rls_filtered` records from `authorized_scanned` so OR-branch padding cannot be used as a scan-budget oracle to probe unauthorized records in sibling branches.
- **Class B Live-Query View Memory Budgets & Revocation**: `ViewMaintainer` (`core/realtime/view_maintainer.zig`) enforces retained view memory ceilings of **`4 MiB` per view**, **`16 MiB` per tenant/principal**, and **`128 MiB` global**:
  - Exceeding any view memory ceiling emits `FORCE_RESYNC` with `QUERY_TOO_EXPENSIVE` / `backpressure`.
  - If an RLS policy/membership refresh exceeds view memory budgets, the engine **fails closed** by purging cached view state and keeping `security_version` un-advanced until the client performs a full resync.
  - Outright RLS revocation immediately detaches stale view state and emits `FORCE_RESYNC` with `security_revoked`.

---

## 9. Advanced Query Semantics & Security Invariants

### 9.1 Extended Filter Operators
ZDB extends standard scalar comparisons with four additional filter operators (`FilterOp` codes `8..11`), all enforcing strict `absent`-vs-`null` rules and pre-`LIMIT` RLS:

- **`startsWith` (`starts_with`, code `8`)**: Requires a valid UTF-8 string operand (`INVALID_ARGUMENT` otherwise). Matches string fields whose UTF-8 bytes begin with the prefix (`std.mem.startsWith`). On compatible `scalar` or `composite` indexes, the planner compiles `startsWith` into a tight byte range `[0x05 | enc_bytes_no_term(prefix), 0x05 | enc_bytes_no_term(prefix) | 0xFF)` (bitwise-inverted for `DESC` indexes) and intersects it with any explicit range bounds (`<`, `<=`, `>`, `>=`) on the same field.
- **`array-contains-any` (`array_contains_any`, code `9`)**: Requires an `array` operand (`INVALID_ARGUMENT` otherwise), capped at `max_or_branches` (`32` by default; `QUERY_TOO_EXPENSIVE` when exceeded, and capped at `32` elements in subscriptions). Matches documents where the target field is an array containing at least one element equal (`Value.compare == .eq`) to any candidate in the operand. Empty operand arrays match zero documents. Multi-key index scans over `array_contains` indexes deduplicate document paths so each document is emitted at most once.
- **`not-in` (`not_in`, code `10`)**: Requires an `array` operand capped at `max_or_branches` (`32` by default; `32` in subscriptions). Evaluates to **`false`** when the field is `absent` (consistent with `!=`), and **`true`** when the field is present (including explicit `null`, unless `null` appears in the exclusion list) and compares unequal to every element in the operand.
- **`exists` (`exists`, code `11`)**: Requires a `boolean` operand (`INVALID_ARGUMENT` otherwise). Strictly separates `absent` from explicit `null`:
  - `exists(field, true)` matches any document where `field != .absent` (including `field: null`) and can be served by a sparse `scalar` or `composite` index on `field`.
  - `exists(field, false)` matches **only** documents where `field == .absent` (excluding `field: null`). Because ZDB secondary indexes are sparse and omit `absent` fields, the planner **never** selects or suggests a sparse index on `field` to answer `exists(field, false)`; pair it with another indexed predicate/sort or dev-mode `unindexed_scan_threshold`.

### 9.2 Server-Side Aggregations
Server-side aggregations (`core/query/aggregate.zig`, `PlanKind.aggregate_scan`) compute `count`, `sum`, `avg`, `min`, and `max` (`1..8` expressions per query with unique 1..64-byte UTF-8 aliases) over an optional `group_by` tuple (`0..4` unique fields), with optional `group_order_by` (referencing `group_by` fields or aggregate aliases, deterministically tie-broken by canonical `group_by` values ascending) and `group_limit` (`1..4096`):

- **Exact Integer & Compensated Floating-Point Precision**:
  - `count`: `field == null` counts all authorized matching rows (`COUNT(*)`); with `field`, counts rows where `field` is neither `absent` nor `null`. Always returns `int64` (`0` for an empty set; checked overflow -> `NUMERIC_OVERFLOW`).
  - `sum`: Accumulates integer-only inputs in exact signed **`i128`** (order-independent across e.g. `[i64::MAX, 1, -1]`, returning `int64` if within `i64` bounds else `NUMERIC_OVERFLOW`). When any `float64` is encountered, transitions to **Neumaier compensated `f64`** summation (`sum_f64 + comp_f64`), rejecting non-finite inputs or results (`NaN`/`Inf`) with `NUMERIC_OVERFLOW` and non-numeric values with `TYPE_MISMATCH`. Returns `null` when zero non-null values exist.
  - `avg`: Accumulates numeric values with **Neumaier compensated `f64`** summation and divides by `non_null_count` (`float64`, or `null` when zero non-null values exist). Cross-partition scatter-gather merges exact partial accumulators `(sum_f64, comp_f64, non_null_count)` rather than averaging per-partition averages.
  - `min` / `max`: Evaluates canonical `Value.compare` over non-`absent`, non-`null` values; returns `null` when zero non-null values exist.
- **`absent` vs `null` Group Keys**: Group keys encode `absent` (`0x00`) distinctly from `null` (`0x01`) so missing fields and explicit `null` values never coalesce into the same bucket. JSON responses omit `absent` properties from group `key` objects so `{}` and `{"f": null}` remain distinct.
- **Strict Pre-Aggregation RLS & Redaction**: Row-level `can_list` is evaluated on every scanned record **strictly before** filters, deduplication, group creation, accumulation, `TYPE_MISMATCH`, or `NUMERIC_OVERFLOW` checks — unauthorized documents can never leak via type errors, numeric overflows, or group cardinality. When zero authorized rows match (or on static RLS short-circuit), aggregations return `groups: []` and redact `snapshot_revision = 0` for authenticated callers.
- **Budgets & Streaming Optimization**: Enforces hard ceilings of `max_agg_groups = 1_000` default (`hard_max_agg_groups = 4_096`), `max_agg_memory_bytes = 4 MiB`, `max_agg_scan_records = 100_000`, and `max_agg_rls_filtered_per_branch = 32_768` (`QUERY_TOO_EXPENSIVE` when exceeded). When an eligible `READY` composite index covers the equality prefix followed by `group_by` fields (with non-`absent` guarantees), execution streams groups in index order using `O(1)` active group memory.
- **Composability**: Composable with secondary filters, `fulltext`, **Geo / Spatial Search**, and **Collection Group Queries**; incompatible with `count_only`, `vector`, `hybrid`, `include_refs`, and `projection` (`INVALID_ARGUMENT`).

### 9.3 Hybrid Search (BM25 + Vector RRF)
Hybrid Search (`PlanKind.hybrid_rrf_scan`) fuses lexical **Okapi BM25** (`fulltext` leg, `all_terms` or `any_term`) and **HNSW Vector Similarity** (`vector` leg) using weighted **Reciprocal Rank Fusion (RRF)**:

```text
score(d) = bm25_weight / (rrf_k + rank_bm25(d)) + vector_weight / (rrf_k + rank_vector(d))
```

- **Parameters & Pure BM25 Mode**: `rrf_k` defaults to `60` (`1..10_000`), `bm25_weight` and `vector_weight` are finite `>= 0` with `bm25_weight + vector_weight > 0`, `bm25_k1` defaults to `1.2` (`0.0..10.0`), `bm25_b` defaults to `0.75` (`0.0..1.0`), `candidate_multiplier` defaults to `4` (`1..16`), and per-leg candidate caps `bm25_k` / `vector_k` are bounded by `max_hybrid_k = 1_000`. Setting `bm25_only: true` (or `fulltext_score: true`) runs pure Okapi BM25 lexical ranking without a vector leg (`vector == null`, `vector_weight == 0.0`).
- **Strict Post-RLS IDF, Dense Ranking & `bm25_score` Omission**: Under active residual RLS (`strict_rls_bm25_idf`), candidate retrieval avoids pre-RLS truncation oracles, enforces `can_list` on every candidate **before** computing corpus document frequency (`df`), average document length (`avgdl`), and BM25 scores strictly over the authorized candidate set, assigns dense post-RLS 1-based ranks (`1, 2, ...`) in each leg before RRF fusion, and **omits raw `bm25_score`** from both binary (`score_flags = 0x00`) and JSON responses so corpus-wide term statistics cannot leak unauthorized documents.
- **Deterministic Ordering & Redaction**: Results sort deterministically by `(score DESC, path ASC)` (unless an explicit `order_by` is requested), support `PageCursor` pagination and `include_refs`, and redact `snapshot_revision = 0` when zero authorized documents match. Cannot be combined with `count_only`, `aggregate`, or `collection_group` in v1.

### 9.4 Geo / Spatial Search
Geo / Spatial Search (`core/partition/geo.zig`, `PlanKind.geo_index_scan`) indexes geographic points using a deterministic 64-bit 2D **Hilbert space-filling curve** (`IndexKind.geo = 5`, `GeoCurve.hilbert64 = 0`, `KeyValueTag.geo_cell = 0x0A`, default quadtree levels `4..20`, valid `1..30`) with optional leading scalar equality prefix fields (`1..9` total index fields, geo field last):

- **Coordinate Formats & Validation**: Accepts canonical `{ "lat": <num>, "lng": <num> }` (plus read-only `lon` alias) and GeoJSON `{ "type": "Point", "coordinates": [lng, lat] }` with finite WGS-84 bounds `lat ∈ [-90, 90]`, `lng ∈ [-180, 180]`.
- **Predicates & Spherical Geometry**:
  - `near`: `(lat, lng, radius_meters >= 0)` evaluated with exact WGS-84 spherical Haversine distance (`R = 6_371_000 m`), bounded by `default_max_geo_radius_meters = 200_000 m` and `hard_max_geo_radius_meters = 20_015_086 m` (`QUERY_TOO_EXPENSIVE` when exceeded). Defaults to `(distance_m ASC, path ASC)` ordering and returns per-item `geo_distances_m` (`distance_m` in JSON).
  - `within_box`: `(min_lat, min_lng, max_lat, max_lng)` with `min_lat <= max_lat`.
- **Anti-Meridian & Polar Correctness**: Boxes crossing the `±180°` anti-meridian (`min_lng > max_lng`) split cleanly into two non-wrapping longitude boxes; polar caps (`|lat| + Δlat >= 90°`) and hemisphere radii expand cleanly to full longitude `[-180°, 180°]` with epsilon safety margins so boundary points are never dropped. Covering Hilbert intervals are bounded (`max_geo_ranges = 32` per branch, `max_geo_total_ranges = 64`, `max_geo_cover_nodes = 1024`).
- **Strict Pre-Haversine RLS & Composability**: Row-level `can_list` is evaluated **before** distance evaluation, Top-K sorting, and `LIMIT`. All Hilbert sub-ranges generated for a single logical OR branch share one logical-branch RLS scan budget (`max_rls_filtered_per_branch`), paired with `max_total_rls_filtered` and zero-revision redaction on empty authenticated results. Fully composable with scalar filters, `count_only`, **Server-Side Aggregations**, and **Collection Group Queries**.

### 9.5 Collection Group Queries
Collection Group Queries (`PlanKind.collection_group_scan`) query every sub-collection matching `collection_id` across arbitrary parent paths and partitions, optionally constrained by `scope_prefix` and document path depth bounds `min_depth`/`max_depth` (`2..32`, `min_depth <= max_depth`):

- **Fail-Closed Static RLS Feasibility Gate**: Before scanning any partition, `RlsEngine.isCollectionGroupListFeasible` statically checks whether at least one registered policy matching `collection_id` (and compatible with `scope_prefix`) can feasibly grant `can_list` for the caller. If not, the planner immediately short-circuits to `.short_circuit_denied` with zero storage scans and `snapshot_revision = 0`.
- **Mandatory Per-Document `can_list` (No Single-Parent Policy Reuse)**: Collection group execution **never** reuses a single-parent `PreparedListPolicy` across records. Every candidate document evaluates full `canList(rec.path, auth, rec.payload, membership)` against its own concrete path and bound `$pathVar`s so sibling tenants or nested parent scopes can never cross-authorize.
- **Collection Group Indexes (`collection_group: true`)**: Declared with pattern `**/collectionId` or `**/collectionId/$docId` across `scalar`, `composite`, `array_contains`, and `geo` index kinds. Under strict production mode (`unindexed_scan_threshold == 0`), queries fail fast with `INDEX_REQUIRED` and a ready-to-apply `collection_group: true` `SuggestedIndex` unless a matching `READY` collection-group index exists.
- **Cross-Partition Scatter-Gather Budgets & Composability**: Bounded cross-partition fan-out defaults to `default_collection_group_max_partitions = 32` (`TOO_MANY_PARTITIONS` when exceeded), `max_total_scan_records = 16_000`, and `max_total_rls_filtered = 16_384` (`65_536` for `count_only`), with deterministic K-way merge (`path ASC` tie-breaker), multi-partition `PageCursor`, and exact scatter-gather partial merging for **Server-Side Aggregations** and **Geo / Spatial Search**. Cannot be combined with `vector` or `hybrid` search in v1.
