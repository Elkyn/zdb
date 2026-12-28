# ZDB Benchmarks & Observability Guide

> **Reference Specifications**: [`SPEC_SEMANTIC_CONTRACT.md`](SPEC_SEMANTIC_CONTRACT.md) · [`SPEC_CODECS.md`](SPEC_CODECS.md) · [`ARCHITECTURE_PLAN.md`](ARCHITECTURE_PLAN.md) §10.2

The ZDB benchmark suite (`bench/` / `zig build bench`) exercises both:

1. **Embedded Core Suite (default)**: exercises the real `zdb_core` storage (`LsmEngine`), partition/OCC (`PartitionEngine`, `GcManager`), query (`Planner`, `Executor`), security (`RlsEngine`), and real-time (`RealtimeEngine`, `SubscriptionIndex`, `ViewMaintainer`, `BackpressureManager`) engines across **12 application workloads** and **15 mandatory observability metrics**.
2. **Live-Server E2E Suite (`--e2e` / `--all`)**: connects over real TCP + RFC 6455 Binary WebSocket + ZDB v1 wire frames (`0x5A44`) to a live `zdb-server` — running **E1–E7** against an auto-spawned `--dev` server (or an external server via `--server-url`), plus **E8** against its own dedicated local authenticated JWT+RLS server (`bench/e2e_server_bench.zig:1339-1372`) — to measure true end-to-end client→server→WAL/LSM→network latencies (`p50`, `p95`, `p99`, `max`) and concurrent throughput.

---

## 1. Equivalent-Durability & Equivalent-Security Methodology

Benchmarking databases without specifying durability and security guarantees produces misleading numbers (e.g., comparing an in-memory optimistic read against a quorum-replicated disk write). Every ZDB benchmark workload explicitly tags its `durability_tier` and `security_tier`:

| Tier | Guarantees | Latency Profile | Representative Workloads |
| :--- | :--- | :--- | :--- |
| **Optimistic UI / RAM Mirror (`ram_mirror_0ms`)** | Client-side normalized RAM cache + optimistic overlay. Zero FFI/disk/network calls on cache hit; `5%` cache-miss fallback to local `PartitionEngine`. | Sub-microsecond (`< 0.1 ms`) | Workload 1 (Phase A) |
| **Local Durable WAL + LSM (`local_durable_wal_lsm`)** | Single-node `PosixStorageIO` with `sync_wal = true` (`fsync` per commit), CRC32C WAL framing, atomic `WriteBatch` across `0x01..0x05`, MemTable + SSTable flush + leveled compaction. | Sub-millisecond to few ms (disk `fsync`-bound) | Workloads 2, 3, 12 |
| **Group-Commit Durable (`group_commit_idempotent_occ`)** | Batched WAL `fsync` at group-commit boundary with per-mutation idempotency receipts (`0x04`) and OCC `read_set` conflict validation. | Tens of microseconds/op amortized | Workload 10 |
| **Local Indexed Query (`local_indexed_query`)** | MVCC snapshot read over MemTable + SSTables with Bloom filters; `none` vs compiled `rls_compiled_v1` predicate injection **before** `LIMIT`. | Sub-millisecond (`< 1–2 ms`) | Workloads 1 (Phase B), 4, 5 |
| **Real-Time Dispatch (`realtime_engine_local`)** | Inverted candidate index lookup (`SubscriptionIndex`), Class B view mutualization (`ViewMaintainer`), coalescing, outbound RLS check, and bounded `BackpressureManager` queuing. | Microseconds to low ms depending on fan-out | Workloads 6, 7, 8, 9 |
| **Raft Quorum (`raft_quorum`, cluster mode)** | Leader WAL + `AppendEntries` majority quorum `fsync` + deterministic `apply()` across 3–5 replicas (`zdb-server --mode=core` / `cluster_*`). | Network RTT + quorum `fsync` | Cluster benchmarks (`server/cluster_*`) |

**Golden Rule**: Never compare a `ram_mirror_0ms` latency against a `local_durable_wal_lsm` or `raft_quorum` commit, and never compare an unauthenticated query (`security_tier=none`) against a selective RLS query (`rls_compiled_v1`) that must filter denied records before applying `LIMIT`.

---

## 2. CLI Usage

Run via Zig's `bench` step (pass `--` before benchmark flags):

```bash
# Fast deterministic CI smoke run (all 12 workloads, completes in ~1–3s)
zig build bench -- --smoke

# Smoke run emitting both human-readable tables and structured JSON summary block
zig build bench -- --smoke --json

# ReleaseFast production-scale run (all 12 workloads)
zig build bench -Doptimize=ReleaseFast -- --duration=30s --connections=100000 --subscribers=10000 --records=5000

# 24-hour continuous compaction + GC stability soak (Workload 12)
zig build bench -Doptimize=ReleaseFast -- --workload=12 --duration=24h

# Single workload with deterministic SimStorageIO (zero disk variance)
zig build bench -- --workload=5 --io=sim --records=2000 --json

# Live-server E2E benchmark suite (auto-spawns ./zig-out/bin/zdb-server --dev on a free port)
zig build -Doptimize=ReleaseFast server
zig build -Doptimize=ReleaseFast bench -- --e2e

# Fast CI smoke run of the live-server E2E suite
zig build bench -- --e2e --smoke --json

# Live-server E2E benchmark against an already-running zdb-server instance
# (targets external server for E1-E7; E8 always spawns its own dedicated authenticated server)
zig build -Doptimize=ReleaseFast bench -- --e2e --server-url=ws://127.0.0.1:7654/ws

# Run BOTH the 12 embedded workloads AND the live-server E2E suite in one pass
zig build -Doptimize=ReleaseFast bench -- --all --json
```

### Supported CLI Flags

| Flag | Default (Full) | Default (`--smoke`) | Description |
| :--- | :--- | :--- | :--- |
| `--smoke` | `false` | `true` | Fast deterministic CI mode running all 12 workloads (and scaled E2E workloads) in seconds. |
| `--e2e` | `false` | `false` | Run the real live-server TCP + WebSocket E2E benchmark suite (`bench/e2e_server_bench.zig`) instead of the embedded suite. |
| `--all` | `false` | `false` | Run both the 12 embedded workloads and the live-server E2E benchmark suite. |
| `--server-url=<ws://...>` | *(auto-spawn)* | *(auto-spawn)* | Target an existing live `zdb-server` WebSocket endpoint (e.g. `ws://127.0.0.1:7654/ws`) for **E1–E7**; when omitted, `--e2e` auto-spawns `./zig-out/bin/zdb-server --dev` on an ephemeral loopback port with a temporary data directory. **E8 always spawns its own dedicated local authenticated server** (no `--dev`, with HS256 JWT + RLS; `bench/e2e_server_bench.zig:1339-1372`). |
| `--server-bin=<path>` | `./zig-out/bin/zdb-server` | `./zig-out/bin/zdb-server` | Path to the `zdb-server` binary used when `--e2e` auto-spawns a server. |
| `--e2e-clients=<N>` | `8` (read) / `16` (write) | `8` | Concurrent WebSocket client count for E2E point-get and concurrent write benchmarks. |
| `--e2e-subscribers=<N>` | `16` | `8` | Active WebSocket subscriber count for the E2E realtime fan-out benchmark. |
| `--json` | `false` | `false` | Appends a delimited `=== JSON SUMMARY ===` (and/or `=== E2E JSON SUMMARY ===`) block with per-workload stats, index sweep, and all 15 observability metrics. |
| `--duration=<N\|Ns\|Nm\|Nh>` | `5s` | `1s` | Continuous load duration for Workload 12 (supports `s`, `m`, `h` suffixes, e.g. `24h`). |
| `--connections=<N>` | `100000` | `1000` | Idle connection contexts allocated in Workload 6 (reports exact `bytes_per_connection` and 100k projection). |
| `--subscribers=<N>` | `10000` (W7) / `50000` (W8) | `500` (W7) / `1000` (W8) | Active subscriber count for Workloads 7 and 8. |
| `--records=<N>` | `2000` | `200` | Base dataset size for read/query workloads (1, 4, 5, 11). |
| `--offline-mutations=<N>` | `1000` | `1000` | Outbox mutation replay count for Workload 10. |
| `--workload=<all\|1..12>` | `all` | `all` | Run all 12 workloads or isolate a specific workload ID (`1..12`). |
| `--io=<posix\|sim>` | `posix` | `posix` | Storage backend: `posix` (real OS files + `fsync` in `.zig-cache/zdb_bench_*`, cleaned up on exit) or `sim` (`SimStorageIO`). |
| `--seed=<u64>` | `0x5A4442B34C4` | `0x5A4442B34C4` | Deterministic PRNG seed for key selection and simulated workloads. |

---

## 3. The 12 Application Workloads

Every workload reports `ops`, `ops/sec`, and exact nanosecond-measured **p50, p95, p99, p99.9** latencies (displayed in microseconds).

1. **Exact Key Read (RAM Mirror vs Local LSM)**
   - **Measures**: Normalized in-memory RAM mirror lookups (`95%` hit / `5%` LSM fallback -> `cache_hit_ratio`) side-by-side with direct `PartitionEngine.get` lookups hitting `LsmEngine` SSTables + Bloom filters + MemTable.
2. **Insert / Patch Sweep with `0, 5, 20, 30` Explicit Indexes**
   - **Measures**: Durable WAL+LSM insert and multi-field patch commit latency across `0`, `5`, `20`, and `30` explicit `.ready` secondary indexes on `/orgs/$orgId/items/$itemId`.
   - **Key Output**: Explicitly reports `write_amplification` and `index_entries_per_write` at each index count (`0, 5, 20, 30`), proving linear, predictable index maintenance cost with zero surprise auto-indexing.
3. **Single-Field Patch in a 32 KiB Record**
   - **Measures**: Durable `op = .patch` latency updating a single indexed scalar field (`likes`) inside a `32 KiB` `RECORD` payload, along with `write_amplification` and `storage_bytes_per_record`.
4. **Top-20 Sorted Query (No RLS)**
   - **Measures**: `Executor.execute` latency using a composite `.ready` index `(status ASC, score DESC)` with `LIMIT 20` and `auth = null`. Establishes baseline `records_scanned_per_result ≈ 1.0`.
5. **Top-20 Sorted Query (Selective RLS)**
   - **Measures**: Same `ORDER BY score DESC LIMIT 20` query with compiled V1 RLS (`isMember($orgId) && (record.visibility == 'public' || record.owner == auth.uid)`) where only `10%` of records are visible to the caller. Verifies RLS injection happens **before** `LIMIT 20` and reports `records_scanned_per_result` (~10x) and `rls_filtered`.
6. **100k Idle WebSockets / Connection Contexts Memory Footprint**
   - **Measures**: Exact live heap bytes consumed per idle connection in `RealtimeEngine` / `BackpressureManager` via `TrackingAllocator`, computing `bytes_per_connection`, `projected_100k` (MiB), registration latency percentiles, and verifying `0 B` leaked on teardown.
7. **10k Active Class A & B Subscriptions**
   - **Measures**: Mixed `exact_path` (Class A) and `ORDER BY score DESC LIMIT K` (Class B) active subscriptions under live writes. Demonstrates `ViewMaintainer` view mutualization (`shared_views`), `subscription_candidates_per_write`, `subscription_fanout`, and `pending_socket_bytes`.
8. **Fan-Out: 1 Write → 50k Subscribers**
   - **Measures**: Single hot-path write dispatching through `SubscriptionIndex` (with `80%` hot / `20%` cold subscriber split to exercise candidate pruning) and draining outbound queues, reporting dispatch latency percentiles, `subscription_candidates_per_write`, `subscription_fanout`, and peak `pending_socket_bytes`.
9. **Reconnection After Simulated 24h Delta / Retention Gap**
   - **Measures**: Advances `SimClock` by `24h` while server mutations occur, benchmarking both:
     - **Delta Catch-Up**: `subscribeClassA(..., resume_cursor)` replaying `R+1..live` deltas within journal retention.
     - **Retention Expired Fallback**: After `GcManager.sweepAll` advances `gc_floor_revision`, `subscribeClassA` returns `CURSOR_EXPIRED` and cleanly resets via a fresh MVCC snapshot.
10. **Replay of 1,000 Offline Mutations (Idempotency & Conflict Rate)**
    - **Measures**: Replays a mixed offline outbox (`75%` unique writes, `14%` duplicate `mutation_id` idempotency receipt hits, `10%` OCC `tx` with intentional stale `read_set` conflicts), reporting `offline_replay_latency` and `transaction_conflict_rate`.
11. **Large Subtree Deletion (Bounded Logical Delete + Async Cleanup)**
    - **Measures**: Confirms synchronous `deleteSubtree` rejects subtrees exceeding `max_sync_delete_records (256)` with `BATCH_LIMIT_EXCEEDED`, then executes an O(1) logical `RangeDelete` tombstone followed by async `LsmEngine.compactStep()` cleanup while verifying sibling subtrees remain intact.
12. **Continuous Write/Read Load Under Compaction + GC**
    - **Measures**: Sustained `60% write / 30% read / 10% top-20 query` workload over `--duration` (`1s` smoke, up to `24h` soak) with aggressive MemTable flushes, leveled compaction (`compactStep`), and `GcManager.sweepStep`. Reports first-half vs second-half `p99` latency ratio to verify tail-latency stability without write-stall runaway.

---

## 4. Interpreting the 15 Mandatory Observability Metrics ([`ARCHITECTURE_PLAN.md`](ARCHITECTURE_PLAN.md) §10.2)

These 15 metrics are emitted both by the live server (`/metrics` in Prometheus & JSON formats) and at the end of every `zdb-bench` run:

| Metric | Unit | Healthy Target / Interpretation |
| :--- | :--- | :--- |
| `commit_latency_p50` | `us` | Median write commit latency (`WAL + MemTable + Index + ChangeJournal + Receipt`). |
| `commit_latency_p95` | `us` | 95th-percentile commit latency; tracks group-commit / MemTable rotation smoothness. |
| `commit_latency_p99` | `us` | 99th-percentile commit latency; watch for spikes during L0 flushes or compaction. |
| `commit_latency_p999` | `us` | 99.9th-percentile tail latency; detects write stalls (`l0_stall_count`) or `fsync` outliers. |
| `write_amplification` | ratio (`physical / logical`) | Ratio of WAL + SSTable physical bytes written to logical key/value bytes. Increases with index count and compaction depth; should stay bounded under leveled compaction. |
| `index_entries_per_write` | entries/write | Average `0x02` secondary index mutations (`put` + `delete`) per committed write. Scales linearly with explicit index count (0 when unindexed). |
| `records_scanned_per_result` | ratio (`scanned / returned`) | `~1.0` for selective composite index scans; increases proportionally when selective residual RLS filters out records before `LIMIT`. High values indicate a need for an RLS-aligned composite index. |
| `subscription_candidates_per_write` | subs/write | Average candidate subscriptions touched per write via `SubscriptionIndex`. Measures routing selectivity (should stay far below total active subscriptions when predicates/paths differ). |
| `subscription_fanout` | deliveries/write | Average outbound events/deltas actually delivered after RLS and view-delta checks. |
| `changefeed_lag` | revisions | Pending revision lag between latest committed partition revision and changefeed/resync/async-fulltext consumer watermark (`0` when caught up). *(Live server engine gauge currently reports `0` for synchronous in-process dispatch.)* |
| `pending_socket_bytes` | bytes | Total queued outbound bytes across all active connections in `BackpressureManager`. Strictly bounded by `max_pending_bytes` / `max_tenant_pending_bytes` (`FORCE_RESYNC` triggers before OOM). |
| `offline_replay_latency` | `us` | 95th-percentile latency per replayed offline outbox mutation (including idempotency check and OCC validation). |
| `transaction_conflict_rate` | ratio (`conflicts / tx_total`) | Fraction of OCC transactions (`op = .tx`) aborted with `TX_CONFLICT` due to point or range phantom contention. |
| `cache_hit_ratio` | ratio (`hits / total`) | In benchmark Workload 1, measures local client RAM-mirror hits vs LSM fallbacks; on the live server (`/metrics`), reflects **LSM SSTable block-cache counters** (`block_cache_hits` / `block_cache_misses`). |
| `storage_bytes_per_record` | bytes/record | In benchmarks, physical SSTable storage footprint divided by live record count; on the live server (`/metrics`), approximates bytes per commit using **commit count** (`max(1, commit_count)`) as the denominator. |

> **Live telemetry vs. benchmark metrics**: On a live `zdb-server`, `/metrics` populates `cache_hit_ratio` from LSM block-cache hits/misses, computes `storage_bytes_per_record` as `storage_bytes / max(1, commit_count)`, and reports `changefeed_lag = 0` from the live engine gauge.

---

## 5. Live-Server End-to-End (E2E) Benchmark Suite (`--e2e`)

Implemented in `bench/e2e_server_bench.zig`, the `--e2e` suite measures full-stack production latency and throughput over real loopback TCP sockets (`TCP_NODELAY`), RFC 6455 binary WebSocket frames, and ZDB v1 wire protocol framing (`0x5A44`). By default, `zig build bench -- --e2e` runs **E1–E7** against an auto-spawned `--dev` server (or against `--server-url` when supplied) and **always spawns a dedicated local authenticated JWT+RLS server for E8** (`bench/e2e_server_bench.zig:1339-1372`).

| ID | E2E Benchmark | Protocol / Concurrency | What It Measures |
| :--- | :--- | :--- | :--- |
| **E1** | **E2E Point-Get (`exact_get`, 1 client)** | 1 WS client, `query_req` (`exact_get`) | Baseline single-connection round-trip latency (`p50/p95/p99/max` µs) over 5,000 seeded documents (`500` in `--smoke`). |
| **E2** | **E2E Point-Get (`exact_get`, concurrent)** | 8 concurrent WS clients | Multi-client concurrent point-read throughput (`ops/sec`) and tail latency under parallel socket I/O. |
| **E3** | **E2E Writes (`mutate_req`, 1 client)** | 1 WS client, `mutate_req` (`.set`) | End-to-end single-client durable commit latency (wire decode + WAL + LSM + receipt encode). |
| **E4** | **E2E Writes (`mutate_req`, concurrent)** | 16 concurrent WS clients (`8` in `--smoke`) | Concurrent durable write throughput stressing server mutex/group-commit batching (`GroupCommitQueue` + WAL). |
| **E5** | **E2E Indexed Query (top-20)** | 1 WS client, `query_req` | Filtered (`status == "open"`) + sorted (`score DESC`) top-20 query over 5,000 seeded documents using a `.ready` composite index. |
| **E6** | **E2E Deep Cursor Pagination (`PageCursor`)** | 1 WS client, sequential `query_req` + `PageCursor` | Walks every page (`LIMIT 50`, 50 pages) across 2,500 matching documents via physical `PageCursor` seek (`O(log N + page_size)` on single-range index scans without in-memory sorting), comparing page 1 vs final page latency to confirm deep-page stability without offset-scan degradation. |
| **E7** | **E2E Realtime WS Fan-Out (`commit→delta`)** | 1 writer + 16 active WS subscribers (`8` in `--smoke`) | End-to-end commit→`subscribe_delta` delivery latency (`p50/p95/p99/max` µs) and aggregate fan-out deliveries/sec across live WebSocket subscribers. |
| **E8** | **E2E Authenticated HS256 JWT + RLS** | Always spawns its own dedicated local authenticated `zdb-server` (no `--dev`, ignores `--server-url`), concurrent WS clients (`4` in `--smoke`) | Spawns a dedicated local server (`bench/e2e_server_bench.zig:1339-1372`) with `--jwt-hs256-secret`/`--jwt-issuer`/`--jwt-audience`, mints real HS256 JWTs for `admin`, `alice` (`org alpha`), and `bob` (`org beta`), registers compiled RLS policies (`/admin/rls`), org memberships (`/admin/memberships`), and a composite index `(status ASC, score DESC)`, verifies negative cross-org RLS isolation (alice denied writing to `beta`), and measures concurrent `auth_req` + RLS-checked `mutate_req` + RLS-checked indexed `query_req` throughput and latency. |

> [!NOTE]
> All Wave 3–16.1 engine optimizations — pre-zeroed 16 MiB WAL segments with `fdatasync`, 2-phase pipelined WAL Group Commit (`fdatasync` outside `engine_rwlock` + direct `WriteBatch` → `coalesce_buf`), SSTable v2 (`ZDBSST02`) with 16-entry restart points and zero-copy `PinnedBlock` decoding, lock-free `PosixStorageIO`, `PreparedListPolicy` RLS, and O(matching) `dirty_subs` realtime dispatch — are active by default in `zdb-server`.

---

## 6. Recorded Historical Campaign Results — Comparative GCP Benchmarks (Wave 16.1, Commit `1eebb19`)

> [!NOTE]
> **Recorded Historical Campaign Results (Commit `1eebb19`)**: The Track A, B, and C tables below record a dedicated GCP comparative campaign run at commit `1eebb19` (with **Wave 14 Fair baseline** figures explicitly noted for `155,788 ops/s` native WS point-get and `3.93M ops/s` RAM mirror). By contrast, the built-in `zig build bench -- --e2e` command runs **E1–E7 in `--dev` mode** (auto-spawned locally unless `--server-url` is provided) plus **E8** on a dedicated authenticated HS256 JWT+RLS server.

To evaluate ZDB against mature database engines without methodology bias (same VM, clean data directory per engine, explicit durability/security tiers, compiled native clients, same Node.js 22 SDK runtime, and cold-disk larger-than-cache reads), a 3-track comparative campaign was executed on GCP.

### 6.1 Hardware, Build & Methodology

- **VM**: GCP `n2-standard-4` (`europe-west1-b`, 4 vCPU Intel Cascade Lake, 16 GiB RAM, 50 GiB `pd-ssd`, Debian 12). Each engine ran solo on a clean directory.
- **ZDB Build**: Zig `0.17.1`, `-Doptimize=ReleaseFast`, commit `1eebb19` (Wave 16.1; following Wave 15 `f0e3d9b` and Wave 16 `d42ff70`), strict WAL `fdatasync` + Group Commit + compiled V1 RLS + composite index `(status ASC, score ASC)`.
- **Track A (Native Compiled Clients, 10,000 docs ~250 B JSON, `pd-ssd`)**: Each engine driven by its fastest native compiled client — ZDB `zdb-bench` (Binary WS & Embedded LSM/RAM Mirror), PostgreSQL 15.20 (`pgbench -M prepared`, `synchronous_commit=on`, measured both with and without RLS), Redis 7.0.15 (`redis-benchmark`, AOF `appendfsync=always` and volatile RAM), and SQLite 3.40.1 Pure C `-O3` (`sqlite3_stmt` prepared, `synchronous=FULL` and `NORMAL`).
- **Track B (Real App Dev Duel — Same Node.js `22.14.0` Runtime, Official SDKs, 16 concurrent clients, 0 errors)**: `@zdb/sdk` (native `NodeWebSocket` over `node:net`/`node:tls`, Binary WS + RLS + `fdatasync`) vs `pg` (prepared statements + RLS) vs `ioredis` (AOF `always`, 0 RLS, manual ZSET) vs PocketBase 0.40.6 (`undici` Keep-Alive, SQLite WAL `synchronous=NORMAL`) vs SurrealDB 4.0.2 (`undici` Keep-Alive + JWT Bearer, SurrealKV).
- **Track C (Cold-Disk > Cache — 100,000 × ~2 KiB records, 32 MiB engine cache, `drop_caches`)**: Dataset filled with high-entropy incompressible `os.urandom` → base64 payloads (`382 MB` on disk for ZDB vs `32 MB` `BlockCache`, `432 MB` for PostgreSQL, `200 MB` for SQLite) to prevent SSTable compression shortcuts; engine restarted and OS page cache cleared via `sync && echo 3 > /proc/sys/vm/drop_caches` before random reads.

### 6.2 Track A — Native Compiled Clients & Embedded Local Engine (`10k docs`, `pd-ssd`)

| Benchmark (Track A, Native C / Zig) | ZDB Wave 14 | **ZDB Wave 16.1 (`1eebb19`)** | Reference Competitors (Same VM & Track) |
| :--- | ---: | ---: | :--- |
| **Embedded Point-Get (`local_lsm`, 1t)** | 620,165 ops/s (`1.49 µs`) | **647,106 ops/s** (`p50 1.41 µs`, `p99 1.93 µs`) | SQLite Pure C `-O3` `FULL`: `427,106 ops/s` (`2.18 µs`) |
| **Embedded RAM Mirror (1t, offline)** | 3,933,814 ops/s (`0.07 µs`) | **3,933,814 ops/s** *(Wave 14 Fair baseline)* | Local synchronous JS/Zig cache mirror (`0` disk/network) |
| **Embedded Durable Writes (1t, 0 idx)** | 835 ops/s (`1.03 ms`) | **1,273–1,408 ops/s** (`0.49–0.57 ms`) | SQLite Pure C `-O3` `FULL`: `1,112 ops/s` (`1.09 ms`) |
| **Native WS Point-Get (16c, RLS)** | 155,788 ops/s (`30 µs`) | **155,788+ ops/s** *(Wave 14 Fair baseline)* | Redis 7 C: `132,979 ops/s` · PG 15 C (`pgbench`): `80,077` (RLS) / `89,190` (no RLS) |
| **Native WS Durable Writes (1c, `fdatasync`)** | 784 ops/s (`1.26 ms`) | **1,698–1,775 ops/s** (`0.55–0.58 ms`) | Redis 7 C AOF `always`: `824 ops/s` · PG 15 C: `1,892 ops/s` |
| **Native WS Durable Writes (16c, `fdatasync`+RLS)** | 5,384 ops/s (`3.02 ms`) | **9,506 ops/s** (`p50 1.64 ms`, `p99 2.31 ms`) | Redis 7 C AOF `always`: `5,721 ops/s` · PG 15 C: `19,596 ops/s` |
| **Native WS Range+Sort `LIMIT 20` (1c)** | 4,606 ops/s (`209 µs`) | **12,591 ops/s** (`68.3 µs`) | PG 15 C 16c: `707 ops/s` (RLS) / `22,358 ops/s` (superuser no RLS) |
| **Native WS Realtime Fan-Out (17c)** | 10,752 deltas/s (`1.40 ms`) | **17,809–21,721 deltas/s** (`0.63–0.78 ms`) | End-to-end `fdatasync` commit → pushed delta |
| **Native WS Auth HS256 JWT + RLS (E8, 16c)** | 6,816 ops/s | **24,388 ops/s** | `PreparedListPolicy` + pre-zeroed WAL |

### 6.3 Track B — Same Node.js `22.14.0` Runtime & Official SDKs (`16c`, `10k docs`, `0` errors)

| Engine & SDK (Node.js 22.14.0) | Durability & Security | Point-Get (16c) | Writes (1c) | Writes (16c) | Range+Sort `LIMIT 20` (16c) |
| :--- | :--- | ---: | ---: | ---: | ---: |
| **`@zdb/sdk` (Wave 16.1, Binary WS)** | WAL `fdatasync` + Group Commit + **RLS** | **22,902–24,866 ops/s** (`p99 1.81–2.18 ms`) | **1,404–1,714 ops/s** (`0.58–0.70 ms`) | **9,185 ops/s** (`p50 1.70 ms`, `p99 2.93 ms`) | **8,097–8,334 ops/s** (`1.62 ms`) |
| **`pg` (PostgreSQL 15.20 Prepared)** | `synchronous_commit=on` + **RLS** + B-Tree | 16,557 ops/s (`p99 3.69 ms`) | **1,752 ops/s** (`0.55 ms`) | **12,340 ops/s** (`p99 3.65 ms`) | 6,568 ops/s (`1.82 ms`) |
| **`ioredis` (Redis 7.0.15 AOF)** | AOF `always` *(0 RLS, manual ZSET)* | **31,224 ops/s** (`p99 1.96 ms`) | 739 ops/s (`1.33 ms`) | 6,795 ops/s (`p99 9.62 ms`) | **16,072 ops/s** (`0.74 ms`) |
| **PocketBase 0.40.6 (`undici` KA)** | SQLite WAL `synchronous=NORMAL` *(no fsync/tx)* | 3,314 ops/s (`p99 15.26 ms`) | 925 ops/s (`0.92 ms`) | 2,162 ops/s (`p99 22.11 ms`) | 2,253 ops/s (`5.52 ms`) |
| **SurrealDB 4.0.2 (`undici` KA + JWT)** | SurrealKV disk + composite index | 2,574 ops/s (`p99 15.63 ms`) | 453 ops/s (`2.16 ms`) | 1,836 ops/s (`p99 18.89 ms`) | 1,653 ops/s (`8.77 ms`) |

### 6.4 Track C — Cold-Disk > Cache (`100k × ~2 KiB` incompressible `os.urandom`, `32 MiB` cache, `drop_caches`)

| Engine (`32 MiB` cache cap, OS page cache dropped) | On-Disk Size | Cold Point-Get (5,000 reads) | Cold Range+Sort `LIMIT 20` (500 queries) |
| :--- | ---: | ---: | ---: |
| **ZDB Wave 16.1 (16c WS + RLS, `BlockCache=32 MiB`)** | `382 MB` *(12× cache)* | **12,161 ops/s** (`p99 3.42 ms`, down from `27.2 ms` in Wave 14) | **1,099 ops/s** (`p50 8.17 ms`, `p95 38.6 ms`) |
| **PostgreSQL 15.20 (`pgbench -M prepared`, 16c, no RLS)** | `432 MB` | **29,556 ops/s** (`avg 0.541 ms`) | **2,299 ops/s** (`avg 6.96 ms`) |
| **SQLite 3.40.1 Pure C `-O3` (1t embedded, `FULL`)** | `200 MB` | 3,816 ops/s (`p50 0.224 ms`, `p99 0.785 ms`) | 249 ops/s (`p50 3.93 ms`, `p99 5.74 ms`) |

### 6.5 Server Resource Footprint (`10k docs` + composite index, Linux `x86_64`)

- **ZDB Single-Node (Wave 16.1)**: `19.04 MB` `VmRSS` (`5.53 MB` idle), `~27.9 MB` Linux `x86_64` binary (`~13 MB` macOS `arm64`), `12.04 MB` disk — vs PocketBase `106.45 MB` RSS (`32.0 MB` binary), PostgreSQL `35.25 MB` RSS, SurrealDB `185.72 MB` RSS (`287.8 MB` binary), and Redis `19.68 MB` RSS.

### 6.6 Why Waves 14–16.1 Improved Dramatically Over Wave 3 — & Honest Limitations

Key architectural changes driving the jump from Wave 3 to Wave 16.1 (with zero durability or security regressions):
- **Storage & Commit Path**: Pre-zeroed 16 MiB WAL segments with Linux `fdatasync` (eliminating separate metadata `fsync` per commit), direct `WriteBatch` → `coalesce_buf` serialization, 2-phase pipelined Group Commit (`fdatasync` outside `engine_rwlock` with `durable_seq` visibility), lock-free `PosixStorageIO` (`syncDir`/`rename`/`pread` + `POSIX_FADV_RANDOM`), and compaction `fill_cache=false`.
- **Read & Query Path**: Backward-compatible **SSTable v2 (`ZDBSST02`)** with 16-entry restart points, adaptive blocks + `Mode.raw`, 14-bit Bloom + `prefix_bloom`, zero-copy `PinnedBlock` decoding (`getPinnedWithCallback`), lazy chunked active-MemTable + `LevelConcatSource`, arena-backed `QueryResult`, and `PreparedListPolicy` resolving collection RLS once per query.
- **Network & SDK**: `iovec` single-`sendmsg` WebSocket framing + 64-bit in-place unmasking, lock-free atomic `MetricsRegistry`, and `@zdb/sdk` native RFC 6455 `NodeWebSocket` over `node:net`/`node:tls`.

**Where mature C engines still hold an objective advantage (documented methodology & limitations)**:
- **High-concurrency durable writes (16c)**: PostgreSQL 15 (`19.6k ops/s` C / `12.3k` Node `pg`) remains ahead of ZDB (`9.5k` Zig / `9.2k` Node) due to its multi-buffered WAL ring buffer and mature `bgwriter`.
- **Cold-disk random I/O larger than RAM (`drop_caches`)**: PostgreSQL 15 (`29.6k` cold get, `2.3k` cold range, tested without RLS) remains ahead of ZDB (`12.2k` cold get, `1.1k` cold range, with RLS + Python WS Track C harness) thanks to OS page-cache readahead over single-level B-Trees vs multi-SST LSM merges.
- **Single-thread local embedded Range+Sort**: SQLite Pure C `-O3` (`107.7k ops/s`, `9 µs`) remains faster than ZDB Local LSM (`22.2k ops/s`, `42 µs`) on single-threaded local sorted scans.
- **Unindexed / no-RLS RAM workloads**: Redis `ioredis` (`31.2k` point-get / `16.1k` manual ZSET range) outperforms `@zdb/sdk` when RLS, secondary index maintenance, and structured document decoding are not required.

---

## 7. Historical Wave 3 macOS Baseline (`ReleaseFast`)

> **Historical Baseline**: The tables below preserve the earlier **Wave 3** measurement on macOS prior to the Wave 14–16.1 WAL, SSTable v2, zero-copy decode, and `NodeWebSocket` optimizations shown in Section 6.

**Test Environment**: macOS (`Darwin arm64`, Apple M5 Max), Zig `0.17.1`, `-Doptimize=ReleaseFast`, real `PosixStorageIO` with APFS WAL `fsync` enabled (`sync_wal = true`), loopback TCP (`TCP_NODELAY`) + RFC 6455 Binary WebSocket + ZDB v1 wire protocol (`0x5A44`).

### 7.1 Historical Live-Server E2E Benchmark Suite (Wave 3, `./zig-out/bin/zdb-bench --e2e`)

| ID | E2E Benchmark | Clients | Ops | Ops/sec | p50 (µs) | p95 (µs) | p99 (µs) | max (µs) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **E1** | E2E Point-Get (`exact_get`, 1 client) | 1 | 1,000 | **18,078.0** | 46.0 | 87.0 | 93.0 | 134.0 |
| **E2** | E2E Point-Get (`exact_get`, concurrent) | 8 | 3,200 | **69,467.1** | 104.0 | 165.0 | 218.0 | 365.0 |
| **E3** | E2E Writes (`mutate_req`, 1 client, durable WAL `fsync`) | 1 | 200 | **326.5** | 3,033.0 | 3,755.0 | 3,955.0 | 4,262.0 |
| **E4** | E2E Writes (`mutate_req`, concurrent, Group Commit WAL `fsync`) | 16 | 800 | **2,395.9** | 6,068.0 | 8,100.0 | 8,879.0 | 8,989.0 |
| **E5** | E2E Indexed Query (`status=="open" ORDER BY score DESC LIMIT 20`) | 1 | 300 | **2,873.2** | 152.0 | 162.0 | 194.0 | 265.0 |
| **E6** | E2E Deep Cursor Pagination (`PageCursor`, 50 pages × 50 docs) | 1 | 50 | **1,724.2** | 201.0 | 222.0 | 234.0 | 234.0 |
| **E7** | E2E Realtime WS Fan-Out (`commit→delta`, 1 writer → 16 subs) | 17 | 960 | **4,041.2** | 3,918.0 | 4,127.0 | 4,228.0 | 4,258.0 |

**Key E2E Highlights (Before vs. After Wave 3 Server Group Commit)**:
- **E4 Concurrent Durable Writes (16 WS clients)**: jumped from **`307.9 ops/s` (`p99 = 940 ms`)** before server-level Leader-Follower Group Commit to **`2,395.9 ops/s` (`p99 = 8.88 ms`, `max = 8.99 ms`)** — a **7.8× throughput increase** and **106× p99 tail-latency reduction** while preserving strict linearizability and full WAL `fsync` durability before every client ACK.
- **E2 Concurrent Point-Gets (8 WS clients)**: **69,467 – 74,129 ops/s** (`p50 = 96–104 µs`, `p99 = 195–218 µs`) via shared-read `engine_rwlock` + 32 MiB SLRU SSTable `BlockCache`.
- **E6 Deep Pagination Stability**: Page 1 = **`201.0 µs`** vs. Page 50 (final page of 2,500 docs) = **`183.0 µs`**, confirming `O(log N + page_size)` physical `PageCursor` seek stability (for single-range index scans without in-memory sorting) with zero offset-scan degradation.
- **E7 Live Realtime Fan-Out**: **4,041.2 end-to-end WS deliveries/sec** (`p50 = 3.92 ms`, `p99 = 4.23 ms`, including durable WAL `fsync` + O(matching) `dirty_subs` dispatch + RFC 6455 binary push to 16 subscribers).

### 7.2 Historical Embedded 12-Workload Suite (Wave 3, `zig build -Doptimize=ReleaseFast bench`)

| ID | Workload | Durability / Security Tier | Ops | Ops/sec | p50 (µs) | p95 (µs) | p99 (µs) | p99.9 (µs) |
| :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **1** | Exact key read (RAM mirror vs Local LSM) | `ram_mirror_vs_local_lsm` | 10,000 | 48,050.4 | 17.0 | 22.0 | 28.0 | 41.0 |
| **2** | Insert/patch sweep (0, 5, 20, 30 indexes) | `local_durable_wal_lsm` | 960 | 225.2 | 3,761.0 | 6,050.0 | 27,843.0 | 58,833.0 |
| **3** | Single-field patch in 32 KiB record | `local_durable_wal_lsm` | 200 | 132.1 | 4,128.0 | 16,171.0 | 58,142.0 | 60,046.0 |
| **4** | Top-20 sorted query (no RLS) | `local_indexed_query` | 500 | 7,103.0 | 131.0 | 161.0 | 215.0 | 388.0 |
| **5** | Top-20 sorted query (10% selective RLS) | `local_indexed_query` | 250 | 1,027.3 | 960.0 | 1,018.0 | 1,073.0 | 1,336.0 |
| **6** | 100k idle WebSocket/connection contexts | `in_memory_gateway_conn` | 100,000 | 10,924,186.1 | 0.0 | 0.0 | 1.0 | 3.0 |
| **7** | 10k active Class A & B subscriptions | `realtime_engine_local` | 150 | 349.4 | 2,695.0 | 3,051.0 | 14,139.0 | 15,655.0 |
| **8** | Fan-out: 1 write → 50k subscribers | `realtime_fanout_local` | 10 | 7.1 | 140,157.0 | 143,169.0 | 143,169.0 | 143,169.0 |
| **9** | Reconnection after 24h delta/retention gap | `cursor_delta_and_mvcc_snapshot` | 100 | 14,467.6 | 61.0 | 79.0 | 83.0 | 83.0 |
| **10** | Replay of 1,000 offline mutations | `group_commit_idempotent_occ` | 1,000 | 6,128.8 | 41.0 | 69.0 | 178.0 | 24,222.0 |
| **11** | Large subtree deletion (logical + async cleanup) | `range_tombstone_compaction` | 2,000 | 123,869.7 | 16,142.0 | 16,142.0 | 16,142.0 | 16,142.0 |
| **12** | Continuous load under compaction + GC (5s) | `local_durable_compaction_gc` | 1,811 | 362.0 | 2,919.0 | 4,175.0 | 26,144.0 | 31,934.0 |

**Selected Embedded Highlights**:
- **Workload 1**: RAM mirror `p50 = 0.00 µs` (`1,275,836 ops/s`) vs. local LSM `p50 = 17.0 µs` (`48,050 ops/s`, `cache_hit_ratio = 0.952`).
- **Workload 2 Index Sweep**: `0 idx` (`wa=1.91, p50=3,660 µs`), `5 idx` (`wa=2.16, idx/w=5.5, p50=3,716 µs`), `20 idx` (`wa=2.44, idx/w=13.0, p50=3,801 µs`), `30 idx` (`wa=2.70, idx/w=18.0, p50=3,823 µs`).
- **Workload 6 Connection Footprint**: **119.3 B/connection** (`11.37 MiB` for 100,000 live idle connections, `0 B` leaked on teardown).
- **Workload 12 Tail Stability**: `p99` half-1 (`25.9 ms`) → half-2 (`26.9 ms`), **1.04× ratio** across 48 GC sweeps.
