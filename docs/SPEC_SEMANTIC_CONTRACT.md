# Hemefox data and query semantics

A record is an object at a canonical path. Its partition owns the revision counter, mutation receipts and change journal. A revision orders commits within one partition. Two partitions can both have revision 42 without having committed at the same time.

## Values and order

| Tag | Value | Representation |
| --- | --- | --- |
| 0 | `absent` | Missing field or patch deletion marker |
| 1 | `null` | An explicit value |
| 2 | `boolean` | `false` or `true` |
| 3 | `int64` | Signed 64-bit integer |
| 4 | `float64` | IEEE 754 binary64 |
| 5 | `timestamp` | Signed microseconds since the Unix epoch |
| 6 | `string` | UTF-8 |
| 7 | `bytes` | Arbitrary bytes |
| 8 | `reference` | Canonical path |
| 9 | `array` | Ordered list of values |
| 10 | `object` | Unique field names sorted by UTF-8 bytes |

The JSON `$ts` wrapper carries an integer microsecond count. A decimal string preserves values outside JavaScript’s safe integer range. The codec never infers a unit from the number of digits.

The index order follows the table, with both numeric types in one rank. Booleans order false first. Integers and floats compare by value without rounding an integer to a float first. The zeros compare equal. Negative infinity precedes finite numbers, positive infinity follows them, and all NaNs compare equal at the end of the numeric rank. Timestamps compare as signed integers.

Strings, bytes and reference paths compare lexicographically by byte. Arrays compare by element, objects by sorted name and value. When the common prefix is equal, the shorter sequence sorts first.

### Missing fields

Stored objects omit `absent`. A patch with that marker removes the field. A patch with `null` stores a null. Only `exists` tests presence. Other field comparisons, including `!=` and `not_in`, return false for a missing field. The range operators `<`, `<=`, `>` and `>=` also skip explicit nulls.

| Document | `age == null` | `age != 18` | `exists(age, false)` |
| --- | --- | --- | --- |
| `{}` | false | false | true |
| `{"age":null}` | true | true | false |
| `{"age":18}` | false | false | false |
| `{"age":20}` | false | true | false |

Scalar and composite indexes are sparse. A document that lacks an indexed field has no entry for that index. Each branch of a query must establish the presence of every field in the chosen index. For example, an index on `(owner, priority)` cannot list all posts by owner because it would omit posts without a priority. To query `exists(age, false)`, use another indexed predicate or enable a bounded primary scan.

## Paths and partitioning

Paths start with `/`. The root is `/`. A non-root path has up to 32 UTF-8 segments of at most 512 bytes each. Empty segments, trailing slashes, NUL, `.` and `..` are invalid. Record paths decoded from secondary keys pass the same validation.

With automatic boundaries, even depths identify records. Under `/tasks/t1`, `/tasks/t1/title` addresses a field and `/tasks/t1/notes/n1` addresses another record. The first segment supplies the automatic partition ID. Explicit rules take priority. The longest matching rule wins, with more literal segments taking precedence at the same depth.

Repeating the same `POST /admin/boundaries` registration is safe. Changing the partition assignment for an existing pattern returns HTTP 409 with `boundary_conflict` and leaves the original rule in place.

For example, a rule for `/orgs/$orgId/messages/$messageId` can partition by `orgId` and bucket by `messageId`. With `N` buckets the suffix is `#b` followed by the 64-bit FNV-1a hash of the UTF-8 message ID modulo `N`. Transaction planning must account for the resulting partition ID.

A live record carries its path, partition ID, revision, generation and object payload. The default payload limit is 256 KiB. The hard limit is 1 MiB. A new record starts at generation 1. Deletion preserves its generation in a tombstone. Recreation increments the generation, even after physical cleanup has replaced the tombstone with a generation watermark.

The SDKs request the record generation on change pulls. An old event or a view control can have no generation. An offline record with generation zero has no confirmed value. Read the current record before using its generation in a conditional write. A cached tombstone retains the last known generation in the same database epoch. A new epoch invalidates it.

## Writes

| Operation | Result |
| --- | --- |
| `set` | Replaces a record or assigns a field. Missing intermediate objects can be created. Descending through a scalar fails with `TYPE_MISMATCH`. |
| `patch` | Recursively merges object fields into a live record. Arrays and scalars replace their old values. Omitted fields stay unchanged. Missing and deleted records reject the operation. |
| `increment` | Adds to a number, starting at zero for an absent field. Integer overflow returns `NUMERIC_OVERFLOW`. A mixed numeric operation uses floating point. |
| `compareAndSet` | Requires the expected revision and generation. The pair `(0, 0)` requests creation. A mismatch returns `CAS_CONFLICT`. |
| `delete` | At a record boundary, writes a tombstone. At a subpath, removes the field and keeps the record generation. |
| `deleteSubtree` | Authorizes the affected records and stages their changes in one partition. The synchronous limit defaults to 256 records. |

For operations with an optional generation, omission permits a blind write. Zero requests creation. A positive value requires a matching live generation.

A transaction validates point versions and checks journal changes after the supplied range revisions for conflicts. Point or phantom conflicts return `TX_CONFLICT`. Reads and writes must resolve to one partition. The engine accepts at most 500 operations, 512 point reads, 64 range reads and 8 MiB of staged transaction data.

### Receipts and retries

Use the same client and mutation IDs when retrying a write with an unknown outcome. The receipt identity is `(partition_id, principal_key, client_id, mutation_id)`. An authenticated subject has its own namespace. Anonymous clients share a namespace. The server compares a SHA-256 request fingerprint on replay. A different request for the same identity returns `IDEMPOTENCY_CONFLICT`. A raw client-ID receipt can match during fallback only when `request_hash == null`.

The receipt and retention floor are read at the same visible storage sequence. A retained receipt at or below a positive floor is expired. An unseen mutation with a nonzero base revision at or below the floor is also expired. A zero base revision omits this age check and cannot prove that a collected receipt never existed.

#### Authorization-before-expiry ordering

For an expired authenticated write, the engine evaluates the applicable write rules before returning `RECEIPT_EXPIRED`. This applies to single writes, transactions and subtree deletion. An unauthorized caller gets `PERMISSION_DENIED`. See [journal cursor rules](REALTIME.md) for the distinct boundary when continuing a completed revision.

## Authorization

A policy binds operations to a path pattern. Missing policies and omitted operations deny access for callers subject to row-level security (RLS). A caller with no authenticated identity can still have an anonymous policy context. Embedded code that passes no policy context is trusted code.

| Rule | `record` | `newRecord` |
| --- | --- | --- |
| `can_get` or `can_list` | Stored value | Absent |
| `can_create` | Null at the root | Proposed value |
| `can_update` | Stored value | Proposed value |
| `can_delete` | Stored value | Absent |

Expressions can inspect `auth.uid`, `auth.authenticated`, nested `auth.claims`, bound path variables, the two record bindings and literals. Supported operations include comparisons, `in`, `isMember`, `&&`, `||`, `!` and parentheses. A comparison against a missing field cannot grant access. Numeric types compare by value. Ordering incompatible types fails closed. Arbitrary function calls and unbound names are rejected.

For example, `isMember($orgId) && record.visibility == 'public'` permits a list result only when both terms hold. An organization mismatch can be decided from the path and membership alone. For a matching membership the engine still evaluates the document field.

Collection-group scans check whether a policy could grant access in the requested scope. They can reuse a prepared decision for a direct child of its exact parent. The query retains up to 64 parent policies. A literal child override, an unpreparable parent or a cache miss after that limit requires exact per-document evaluation. A static denial on an index entry still checks that the primary record exists and is live before charging a denial.

## Queries and pages

List queries accept an integer `depth` from 0 to 32 inclusive. An exact get takes a path and no depth option. For a collection group, `min_depth` and `max_depth` range from 2 to 32 inclusive. The minimum cannot exceed the maximum. Use only one spelling for each field, such as `minDepth` or `min_depth`.

The server runs a query on one engine. A collection-group scan visits partitions in sequence. It pins one MVCC snapshot for discovery, rows and included references. The embedded `ScatterGatherExecutor` can instead target several engines. Each target reads its own snapshot. If the merged page includes references, the executor keeps those snapshots pinned until it resolves the references. A cross-engine response carries partition revisions. There is no global transaction timestamp.

Supply disjoint targets to `execute_targets`. Each target applies its own list policy. For a collection group, the scan uses the narrower of the supplied target prefix and the query scope. A disjoint target contributes no rows. The executor rejects overlapping prefixes of the same storage partition and directory. Independent stores must have disjoint document paths. The executor cannot check for copies in other engines without scanning those engines. Counts and aggregates add the per-target results. They assume that each document belongs to exactly one target.

Each page starts a new read. Keep the full cursor with its query and principal. Concurrent edits can move a row across the cursor position. Restart from the first page if the cursor expires or no longer matches.

- **Single partition.** Resume strictly after the saved sort tuple and path. The snapshot revision belongs to that partition. An epoch or policy change can invalidate the cursor.
- **Multiple partitions.** Each partition resumes after the same tuple and path. The cursor records the revision of the partition that supplied the last row. Only that partition checks the revision against its retention floor.
- **Independent stores and Raft groups.** The cursor binds the query to the participating directories or group IDs, partition IDs, effective prefixes and security versions. It distinguishes producers even when partition names repeat. Target order can change. A different set of targets, a route or prefix change, or a new epoch or policy version can require a fresh first page.

Explicit sort fields take priority. A document must contain each named sort field. Explicit nulls qualify. Ties break by ascending path. With no sort fields, ordinary results use path order, near and vector queries use increasing distance, and text and hybrid queries use decreasing score. The executor returns near distances even with a field order.

For large result sets, declare an index in the requested sort direction. A matching scan can stop after one extra match. With the opposite direction, the first page scans the matching range and sorts the best rows in memory. Later pages can skip values ahead of the cursor but still scan the entire tied group and remaining range. The scan budget applies even to a one-row page. Unordered scalar and geographic scans keep a heap of up to `limit + 1` rows per target. The merge retains per-target pages and reads their sorted heads. Ranked searches also retain bounded candidate lists, paths, sort values and scores. Large documents, large sort fields and many partitions can increase memory use.

For a caller under RLS, an empty result reports `snapshot_revision = 0`. This includes empty counts, aggregates with no matching rows, static denial and explain-only requests. Administrative work counters can reveal query activity. Restrict administrative access accordingly.

### Work limits

The server defaults below apply when no scan threshold is configured. An explicit `max_scan_records` applies to all three modes, including zero. For an aggregate the smaller of that limit and `max_agg_scan_records` applies. The embedded `QueryBudget` defaults to one partition. Server collection-group queries allow up to 32. A count or aggregate over a collection group retains the collection group's total scan limit.

| Query | Authorized rows per partition | Authorized rows per request | Denials per logical branch | Denials per request |
| --- | ---: | ---: | ---: | ---: |
| Ordinary page | 1,000 | 16,000 | 4,096 | 16,384 |
| Count or aggregate | 100,000 | 100,000 | 32,768 | 65,536 |
| Collection-group page | 1,000 | 16,000 | 4,096 | 16,384 |
| Collection-group count or aggregate | 100,000 | 16,000 | 32,768 | 65,536 |

- `authorized_scanned` counts permitted candidates **before** residual filters, cursor checks and the page limit. A highly selective filter can still return `QUERY_TOO_EXPENSIVE`. Narrow its index range. Ordered scans can inspect one extra row at the partition limit, subject to the request limit.
- `rls_filtered` counts live documents rejected by policy. All Hilbert intervals for one logical branch share its allowance.
- `skipped_hidden` counts excluded paths, missing index targets and soft deletes. This has independent branch and request allowances of the same sizes as the denial limits.
- Repeated index hits for a path already selected by a branch spend a separate duplicate allowance equal to the authorized request limit. A rejected candidate can be evaluated again and charged to its original category. Explicit request ceilings, including zero, apply across partitions.

In parallel mode the embedded scatter-gather executor can run four ordinary or geographic scans at once, including near queries. They share all four request counters. Each partition keeps its own branch limits. Text, vector and hybrid searches and aggregate partials run in target order. A failed budget check aborts the query.

Choose a page size that leaves room for lookahead across every partition. For example, 16 partitions with at least 1,001 matches each can require 16,016 authorized reads for a page of 1,000. A page of 999 fits the default 16,000 total for ordered scans when every candidate matches. Residual filters or a different sort order can require more work.

A query can contain 64 filters, 16 order fields, 16 OR groups, 16 includes and 64 projections with 4,096 projection bytes. A filter tree has at most 128 nodes and eight levels, counting the root as level one. Expansion defaults to at most 32 branches. Use one spelling per JSON option, including nested vector, geo and aggregate options. Supplying two aliases for the same option returns HTTP 400. This includes `collection` and `path`, `page_cursor` and `cursor`, `includes` and `include_refs`, and any pair of `projection`, `projections` and `select`. A supplied collection path must be a string. JSON null selects the default for the optional vector metric, aggregate field and group limit. A non-null metric or field must be a string, and a non-null group limit must be a positive integer. Only count accepts an omitted aggregate field.

#### Included references

`include_refs` resolves one level. A request can include at most 256 distinct canonical targets. Distinct input paths consume slots, including aliases and references to records already on the page. Repeated paths cost one slot in total. The executor estimates the memory needed for all targets and allows up to 4 MiB cumulative decoded bytes. Each record includes its fixed storage, partition ID, path and owned payload. Arrays reserve a value slot for every element, including nulls. Objects count each field slot, key and nested allocation. A missing, deleted, noncanonical or unauthorized target appears as missing. A reference to a row already on the page also appears as missing on the wire. The embedded resolver marks it `CycleSkipped`. Storage and decoding failures fail the query. For a JSON request with `include_refs`, the response includes an `included_refs` array. An authorized target has `path`, `status` set to `ok`, `revision`, `generation` and `value`. Other entries contain only the path and `status` set to `not_found`. Internal read or decoding failures return HTTP 500.

Hybrid cursors bind the effective full-text and vector candidate counts. Changing the embedded result limit or text candidate budget invalidates a cursor if it changes one of those counts. Start a new query to change the ranking window.

### Indexes and filters

Only ready indexes participate in planning. A bare list can use the primary key even when a policy checks a field such as `owner`. For a page in path order, the planner uses an optional policy index only if it preserves that order. An equality on `owner` can use a single-field index. A range on `owner` or an unbound `created` field in an `(owner, created)` index would require sorting the full result, so a bare list keeps the primary scan. Counts and aggregates can use ranges and short membership lists that fit the branch budget. The engine still checks the policy on each row. A policy field can supply the leading equality in a composite index. An index on the policy field alone cannot satisfy an unrelated user filter. User filters keep their normal branch limits. Index suggestions use the requested filters and order fields. Scalar, composite, array, geo, full-text and vector definitions serve different predicates. A collection-group index uses a pattern such as `**/comments/$id` and `collection_group: true`. Production queries without a necessary index return `INDEX_REQUIRED` with a suggested definition. A positive `--unindexed-scan-threshold` permits fallback and sets the authorized scan limit per partition. A fallback that needs another authorized row returns `INDEX_REQUIRED`. Independent request and denial limits still apply. A zero threshold disables fallback.

- `starts_with` accepts a UTF-8 string prefix. Compatible ordered indexes narrow the scan to that prefix.
- `array_contains_any` matches at least one common element. An empty candidate list matches nothing. Multiple matching index entries produce one document.
- `not_in` excludes listed values and always skips absent fields.
- `exists` accepts a boolean. Explicit null counts as present.

The default array index permits 64 distinct scalar elements. Optional collection schemas can enforce required fields, types and nullability.

### Aggregation

One query supports up to four grouping fields and eight expressions with unique aliases of 1–64 UTF-8 bytes. Absent and null group keys remain distinct. Authorization precedes grouping and arithmetic. No matching rows yields an empty group list.

`count` counts rows. Numeric aggregates ignore null and absent inputs. Integer sums check for overflow. Floating sums and averages use compensated addition. Overflow or a non-finite numeric input to a sum or average returns `NUMERIC_OVERFLOW`. Mixing integer and floating inputs can lose low-order integer bits when values exceed the exact range of a 64-bit float. A distributed average merges sums, corrections and counts before division. Minima and maxima use the value order. Groups sort by the requested fields or aliases, with a canonical key tie-breaker.

By default the executor allows 1,000 distinct groups, with a hard ceiling of 4,096. Exceeding the group budget fails the query. The separate `group_limit` applies to the ordered result after all groups have been finalized and partition results combined. The default accumulator budget is 4 MiB per table. Group keys and retained minima and maxima use the same decoded value estimates as included records. Peak memory can be higher because partial tables, the merged table and sorted results can coexist. Aggregation can combine with full-text, geographic and collection-group predicates. It excludes `count_only`, vector and hybrid ranking, projections and included references.

### Full-text, vector and hybrid search

Full-text filtering has a 4096-byte text limit, a 256-byte field-name limit and a cap of 64 unique query tokens. The analyzer considers up to 256 query tokens before deduplication and retains up to 128 bytes per token. Each document contributes at most 4,096 tokens to an index. A field query applies that limit to the requested field. If a broader index filled its token allowance, the executor also checks the field in the original record. These additional candidates count toward the same limits. For authenticated requests the engine computes BM25 statistics on permitted matching candidates. Indexed queries enforce a default limit of 16,384 raw candidates before field checks, authorization and pagination, including trusted queries, counts and aggregates. The index limits traversal to 1,000,000 posting comparisons and 65,536 candidates. The smaller authorized-row limit still applies after policy checks. Exceeding either limit fails the query.

A standalone `fulltext_score` request returns BM25 scores. Scores, ordering and the page cursor use the same units. An explicit `hybrid` request uses reciprocal rank fusion, including a BM25-only hybrid request.

Full-text, vector and hybrid search require a concrete collection. The embedded scatter-gather API can apply such a query to a collection on each target. Scores are local to each target. These search modes cannot be combined with `collection_group`.

Vector indexes support up to 4,096 dimensions. Search is exact through 256 active vectors. Larger indexes use approximate HNSW. The default graph degree parameter is 16 and the construction search width is 100. Increasing either raises indexing work. Graph search returns at most 1,000 neighbors and caps its search width at 1,024. Exact search breaks distance ties by path. The approximate search uses slot order when retaining equally distant candidates in its beam, then orders the surviving ties by path. The index must match the field, dimensions and distance metric. Smaller distances rank first.

| Metric | Returned distance |
| --- | --- |
| Cosine | One minus the dot product of the unit vectors, clamped to [0, 2] |
| L2 | Sum of squared coordinate differences |
| Dot | Negative dot product |

Cosine queries require a finite nonzero vector. Normalization uses single precision with a double-precision fallback when the squared norm would overflow or lose precision near zero. The normalized components are stored in single precision. If an L2 or dot product overflows a single-precision accumulator, the engine recomputes it in double precision and clamps the result to the finite single-precision range. Values beyond that range tie at the corresponding endpoint. Index traversal, filters and cursors use the same distance as the response. `max_distance` is an inclusive, finite, nonnegative bound in these units. For example, an L2 radius of 3 uses a bound of 9. For Dot, a bound of zero selects nonnegative dot products. A strictly positive minimum dot product cannot be expressed through this option.

A vector count or explicit field sort scans matching primary records at the pinned snapshot. The plan reports `primary_scan` when a suitable index exists and `fallback_scan` for a permitted unindexed scan. The scan must fit the work limits even when only one row is requested.

Distance-ranked index pages cover a candidate window. `has_more` describes that window. A final page cannot certify the absence of more distant rows outside the 1,000-neighbor window. Use a count to get the number of matching rows within the scan budget.

Full-text and vector indexes keep a current image per partition. When an embedded reader pins an older snapshot and an index advances, the executor can return `QueryError.IndexError`. A definition change during journal replay or between catch-up and search can return the same error. Retry the whole query with a fresh snapshot. A single query never substitutes a newer candidate list for the pinned revision.

Hybrid search ranks each leg starting at 1 after authorization. Each leg contributes `weight / (rrf_k + rank)` for a document in that leg. The final score is the sum of its contributions. The default `rrf_k` is 60. BM25 defaults to `k1 = 1.2` and `b = 0.75`. All authenticated hybrid responses omit the raw BM25 score. Anonymous queries omit it when `strict_rls_bm25_idf` is enabled. BM25-only responses have no vector distances. The executor reads and authorizes a shared candidate once for both legs. It counts a reused index hit against the duplicate allowance.

Each leg keeps its top `k` matches. By default `k` is four times the page size, with a minimum of 64 and maximum of 1,000. `bm25_k` and `vector_k` can set the two window sizes explicitly. The vector leg initially requests up to four times its target. If filtering leaves too few eligible hits, it quadruples the request up to 1,000 neighbors. Repeated probes of the same path share one admission decision. A short index result, the candidate ceiling or approximate search can leave the leg underfilled. Exceeding a policy or work allowance fails the query. A final hybrid page exhausts the union of the retained windows. Increasing the page size or a window can change ranks, so start with a fresh cursor after changing either.

### Geographic search

A point uses latitude and longitude in degrees. The object forms `{"lat":48.86,"lng":2.34}` and `{"lat":48.86,"lon":2.34}` are equivalent. GeoJSON `Point` coordinates use longitude first. The index maps points to a 64-bit Hilbert key. Box coverings may include extra cells, so the executor checks the exact box or great-circle distance after authorization. The distance calculation uses a spherical radius of 6,371,000 metres.

A radius query defaults to a maximum of 200,000 metres, with a hard cap of 20,015,086 metres. Covering uses at most 32 intervals per branch and 64 across the plan. A box whose west longitude exceeds its east longitude crosses the antimeridian. Near queries sort by increasing distance unless an order is supplied.

## Live queries

Retained view limits default to 4 MiB per view, 16 MiB per tenant/principal and 128 MiB global. A policy refresh that cannot retain the authorized view discards stale state and requires resynchronization. Revocation can produce `security_revoked`. See [subscriptions and recovery](REALTIME.md) for client behavior.
