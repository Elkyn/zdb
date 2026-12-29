# ZDB Benchmarks & Observability Guide

> **Reference Specifications**: [`SPEC_SEMANTIC_CONTRACT.md`](SPEC_SEMANTIC_CONTRACT.md) · [`SPEC_CODECS.md`](SPEC_CODECS.md) · [`DEPLOY_TOPOLOGIES.md`](DEPLOY_TOPOLOGIES.md)

The ZDB benchmark suite (`bench/` / `zig build bench`) exercises both:

1. **Embedded Core Suite (default)**: exercises the real `zdb_core` storage (`LsmEngine`), partition/OCC (`PartitionEngine`, `GcManager`), query (`Planner`, `Executor`), security (`RlsEngine`), and real-time (`RealtimeEngine`, `SubscriptionIndex`, `ViewMaintainer`, `BackpressureManager`) engines across **12 application workloads** and **15 mandatory observability metrics**.
2. **Live-Server E2E Suite (`--e2e` / `--all`)**: connects over real TCP + RFC 6455 Binary WebSocket + ZDB v1 wire frames (`0x5A44`) to a live `zdb-server` — running **E1–E7** against an auto-spawned `--dev` server (or an external server via `--server-url`), plus **E8** against its own dedicated local authenticated JWT+RLS server (`runE2eAuthJwtRls` in `bench/e2e_server_bench.zig`) — to measure true end-to-end client→server→WAL/LSM→network latencies (`p50`, `p95`, `p99`, `max`) and concurrent throughput.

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
| **Raft Quorum (`raft_quorum`, cluster mode)** | Leader WAL + `AppendEntries` majority quorum `fsync` + deterministic `apply()` across 3–5 replicas (`zdb-server --mode=core` / `tests/harness/cluster_{single,multi}_raft.zig`). | Network RTT + quorum `fsync` | Cluster harnesses (`tests/harness/cluster_{single,multi}_raft.zig`) |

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

# Operator 24-hour continuous compaction + GC stability soak on dedicated hardware (Workload 12)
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
| `--server-url=<ws://...>` | *(auto-spawn)* | *(auto-spawn)* | Target an existing live `zdb-server` WebSocket endpoint (e.g. `ws://127.0.0.1:7654/ws`) for **E1–E7**; when omitted, `--e2e` auto-spawns `./zig-out/bin/zdb-server --dev` on an ephemeral loopback port with a temporary data directory. **E8 always spawns its own dedicated local authenticated server** (no `--dev`, with HS256 JWT + RLS; `runE2eAuthJwtRls` in `bench/e2e_server_bench.zig`). |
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

> [!TIP]
> **CI qualification profiles vs. operator long-duration soaks**: Reproducible CI qualification runs automatically every week and on demand via `.github/workflows/benchmark.yml` (`-Doptimize=ReleaseFast`, uploading `benchmark-report.txt` and peak RSS metrics):
> - **`standard`** (`5s` Workload 12 embedded + full E2E) and **`extended`** (`30s` sustained compaction/GC Workload 12 + full E2E): **both** profiles enforce mandatory `--require-rss` peak-memory verification and all Workload 11/12 (`compact_steps`, `reclaimed_bytes`, `compactions`, `stalls`, `gc_sweeps`, `p99_ratio`, `recorder_mem_bytes`) and E2E (including E7 `p99` and `post_ack_skew_p99_us`) pass/fail gates against `bench/baselines.json` via `scripts/check_bench_regression.mjs`.
> - **`quick`**: fast `--smoke` sanity check.
>
> CI profiles use a default 100-key hot working set in Workload 12 (`--records=2000`) to fit GitHub-hosted runner limits; for multi-hour production stability qualification on dedicated hardware with a dataset larger than cache, scale Workload 12's working set directly via `--records=<N>` (`> 2000`, e.g., `--workload=12 --records=100000 --duration=24h`). Each `LatencyRecorder` in `bench/stats.zig` uses a fixed **33,840-byte O(1) HDR histogram** (Workload 12 maintains 3 recorders — aggregate, half-1, and half-2 — for a constant **101,520-byte** total footprint regardless of soak duration).

---

## 3. The 12 Application Workloads

Every workload reports `ops`, `ops/sec`, and nanosecond-measured **p50, p95, p99, p99.9** latencies (displayed in microseconds). Latency recording in `bench/stats.zig` uses a fixed **33,840-byte O(1) bounded-memory HDR log-linear histogram**, keeping instrumentation memory overhead constant even across multi-hour (`--duration=1h` / `--duration=24h`) operator soak runs without growing unbounded sample arrays.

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
    - **Measures**: Confirms synchronous `deleteSubtree` rejects subtrees exceeding `max_sync_delete_records (256)` with `BATCH_LIMIT_EXCEEDED`, then executes an O(1) logical `RangeDelete` tombstone followed by async `LsmEngine.compactStep()` cleanup while proving physical compaction reclamation (`compact_steps >= 1`, `reclaimed_bytes > 0`) and verifying sibling subtrees remain intact.
12. **Continuous Write/Read Load Under Compaction + GC**
    - **Measures**: Sustained `60% write / 30% read / 10% top-20 query` workload over `--duration` (`1s` smoke, `5s` CI `standard`, `30s` CI `extended` qualification using a default `100`-key hot working set, or multi-hour operator soaks scaling the working set larger than cache via `--records=<N>` for `N > 2000` and `--duration=1h`/`24h`) with aggressive MemTable flushes, leveled compaction (`compactStep`), and `GcManager.sweepStep`. Publishes `keys`, `compactions`, `stalls` (write-stall events triggered when L0 files reach the LSM `l0_stall_count` configuration threshold), `gc_sweeps`, `ssts`, `storage_bytes`, `recorder_mem_bytes` (aggregate **101,520 B** across 3 fixed **33,840 B** O(1) HDR histograms: aggregate, half-1, and half-2), and the first-half vs second-half `p99_ratio` to verify sustained compaction/GC progress and tail-latency stability without write-stall runaway.

---

## 4. Interpreting the 15 Mandatory Observability Metrics

These 15 metrics are emitted both by the live server (`/metrics` in Prometheus & JSON formats) and at the end of every `zdb-bench` run:

| Metric | Unit | Healthy Target / Interpretation |
| :--- | :--- | :--- |
| `commit_latency_p50` | `us` | Median write commit latency (`WAL + MemTable + Index + ChangeJournal + Receipt`). |
| `commit_latency_p95` | `us` | 95th-percentile commit latency; tracks group-commit / MemTable rotation smoothness. |
| `commit_latency_p99` | `us` | 99th-percentile commit latency; watch for spikes during L0 flushes or compaction. |
| `commit_latency_p999` | `us` | 99.9th-percentile tail latency; detects L0 write stalls (triggered at the `l0_stall_count` LSM threshold; published as `stalls` in Workload 12) or `fsync` outliers. |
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

Implemented in `bench/e2e_server_bench.zig`, the `--e2e` suite measures full-stack production latency and throughput over real loopback TCP sockets (`TCP_NODELAY`), RFC 6455 binary WebSocket frames, and ZDB v1 wire protocol framing (`0x5A44`). By default, `zig build bench -- --e2e` runs **E1–E7** against an auto-spawned `--dev` server (or against `--server-url` when supplied) and **always spawns a dedicated local authenticated JWT+RLS server for E8** (`runE2eAuthJwtRls` in `bench/e2e_server_bench.zig`).

| ID | E2E Benchmark | Protocol / Concurrency | What It Measures |
| :--- | :--- | :--- | :--- |
| **E1** | **E2E Point-Get (`exact_get`, 1 client)** | 1 WS client, `query_req` (`exact_get`) | Baseline single-connection round-trip latency (`p50/p95/p99/max` µs) over 5,000 seeded documents (`500` in `--smoke`). |
| **E2** | **E2E Point-Get (`exact_get`, concurrent)** | 8 concurrent WS clients | Multi-client concurrent point-read throughput (`ops/sec`) and tail latency under parallel socket I/O. |
| **E3** | **E2E Writes (`mutate_req`, 1 client)** | 1 WS client, `mutate_req` (`.set`) | End-to-end single-client durable commit latency (wire decode + WAL + LSM + receipt encode). |
| **E4** | **E2E Writes (`mutate_req`, concurrent)** | 16 concurrent WS clients (`8` in `--smoke`) | Concurrent durable write throughput stressing server mutex/group-commit batching (`GroupCommitQueue` + WAL). |
| **E5** | **E2E Indexed Query (top-20)** | 1 WS client, `query_req` | Filtered (`status == "open"`) + sorted (`score DESC`) top-20 query over 5,000 seeded documents using a `.ready` composite index. |
| **E6** | **E2E Deep Cursor Pagination (`PageCursor`)** | 1 WS client, sequential `query_req` + `PageCursor` | Walks every page (`LIMIT 50`, 50 pages) across 2,500 matching documents via physical `PageCursor` seek (`O(log N + page_size)` on single-range index scans without in-memory sorting), comparing page 1 vs final page latency to confirm deep-page stability without offset-scan degradation. |
| **E7** | **E2E Realtime WS Fan-Out (`commit→delta`)** | 1 writer + 16 active WS subscribers (`8` in `--smoke`), `5` warmup + `120` measured commits (`1,920` deltas) | End-to-end `commit→delta` (`subscribe_delta`) delivery latency (`p50/p95/p99/max` µs) and aggregate fan-out deliveries/sec across live WebSocket subscribers. End-to-end `commit→delta` p99 includes the single writer's durable WAL `fdatasync` commit latency alongside the 16-subscriber WebSocket broadcast; E7 also publishes and gates `post_ack_skew_p99_us` (`max(0, subscriber_recv_ns - writer_ack_recv_ns)` — residual delivery skew observed after the writer receives its `mutate_req` acknowledgment). |
| **E8** | **E2E Authenticated HS256 JWT + RLS** | Always spawns its own dedicated local authenticated `zdb-server` (no `--dev`, ignores `--server-url`), concurrent WS clients (`4` in `--smoke`) | Spawns a dedicated local server (`runE2eAuthJwtRls` in `bench/e2e_server_bench.zig`) with `--jwt-hs256-secret`/`--jwt-issuer`/`--jwt-audience`, mints real HS256 JWTs for `admin`, `alice` (`org alpha`), and `bob` (`org beta`), registers compiled RLS policies (`/admin/rls`), org memberships (`/admin/memberships`), and a composite index `(status ASC, score DESC)`, verifies negative cross-org RLS isolation (alice denied writing to `beta`), and measures concurrent `auth_req` + RLS-checked `mutate_req` + RLS-checked indexed `query_req` throughput and latency. |

> [!NOTE]
> All core engine optimizations — pre-zeroed 16 MiB WAL segments with `fdatasync`, 2-phase pipelined WAL Group Commit (`fdatasync` outside `engine_rwlock` + direct `WriteBatch` → `coalesce_buf`), SSTable v2 (`ZDBSST02`) with 16-entry restart points and zero-copy `PinnedBlock` decoding, lock-free `PosixStorageIO`, `PreparedListPolicy` RLS, and O(matching) `dirty_subs` realtime dispatch — are active by default in `zdb-server`.

---

## 6. Comparative GCP Benchmarks

> [!NOTE]
> The tables below report comparative measurements collected on a dedicated GCP `n2-standard-4` instance (`pd-ssd`, Debian 12). To reproduce them locally or on your own cloud VM, use the harnesses in [`bench/compare/`](../bench/compare/README.md) or run the built-in `zig build bench -- --all` suite.

To evaluate ZDB against mature database engines without methodology bias (same VM, clean data directory per engine, explicit durability/security tiers, compiled native clients, same Node.js 22 SDK runtime, and cold-disk larger-than-cache reads), we ran three independent suites on GCP.

### 6.1 Hardware, Build & Methodology

- **VM**: GCP `n2-standard-4` (`europe-west1-b`, 4 vCPU Intel Cascade Lake, 16 GiB RAM, 50 GiB `pd-ssd`, Debian 12). Each engine ran solo on a clean directory.
- **ZDB Build**: Zig `0.17.1`, `-Doptimize=ReleaseFast` (`v0.1.0`), strict WAL `fdatasync` + Group Commit + compiled V1 RLS + composite index `(status ASC, score DESC)`.
- **Native Compiled Clients (`10,000` docs `~250 B` JSON, `pd-ssd`)**: Each engine driven by its fastest native compiled client — ZDB `zdb-bench` (Binary WS & Embedded LSM/RAM Mirror), PostgreSQL 15.20 (`pgbench -M prepared`, `synchronous_commit=on`, measured both with and without RLS), Redis 7.0.15 (`redis-benchmark`, AOF `appendfsync=always` and volatile RAM), and SQLite 3.40.1 Pure C `-O3` (`sqlite3_stmt` prepared, `synchronous=FULL` and `NORMAL`).
- **Node.js 22 Official SDKs (`16` concurrent clients, `0` errors)**: `@zdb/sdk` (Node.js `22.24.0`, native `NodeWebSocket` over `node:net`/`node:tls`, Binary WS + HS256 JWT + compiled V1 RLS + `fdatasync`) vs `pg` (prepared statements + RLS) vs `ioredis` (AOF `always`, 0 RLS, manual ZSET) vs PocketBase 0.40.6 (`undici` Keep-Alive, SQLite WAL `synchronous=NORMAL`) vs SurrealDB 4.0.2 (`undici` Keep-Alive + JWT Bearer, SurrealKV).
- **Cold-Disk > Cache (`100,000 × ~2 KiB` records, `32 MiB` engine cache, `drop_caches`)**: Dataset filled with high-entropy incompressible random base64 payloads (`453 MiB` on disk for ZDB = `14.16×` its `32 MiB` `BlockCache`, `432 MB` for PostgreSQL, `200 MB` for SQLite) to prevent SSTable compression shortcuts; engine restarted and OS page cache cleared via `sync && echo 3 > /proc/sys/vm/drop_caches` before random reads.

### 6.2 Native Compiled Clients & Embedded Local Engine (`10k docs`, `pd-ssd`)

| Benchmark (Native C / Zig) | **ZDB (`v0.1.0`, `ReleaseFast`)** | Reference Competitors (Same VM) |
| :--- | ---: | :--- |
| **Embedded Point-Get (`local_lsm`, 1t)** | **629,547 ops/s** (`p50 1.46 µs`, `p99 1.89 µs`) | SQLite Pure C `-O3` `FULL`: `427,106 ops/s` (`2.18 µs`) |
| **Embedded RAM Mirror (1t, offline)** | **3,655,289 ops/s** (`p50 0.07 µs`) | Local synchronous client cache mirror (`0` disk/network) |
| **Embedded Durable Writes (1t, 0 idx)** | **1,629 ops/s** (`p50 0.43 ms`) | SQLite Pure C `-O3` `FULL`: `1,112 ops/s` (`1.09 ms`) |
| **Native WS Point-Get (16c)** | **124,461 ops/s** (`p50 32–39 µs`) | Redis 7 C: `132,979 ops/s` · PG 15 C (`pgbench`): `80,077` (RLS) / `89,190` (no RLS) |
| **Native WS Durable Writes (1c, `fdatasync`)** | **2,321 ops/s** (`p50 0.41 ms`) | PG 15 C: `1,892 ops/s` · Redis 7 C AOF `always`: `824 ops/s` |
| **Native WS Durable Writes (16c, `fdatasync`)** | **12,692 ops/s** (`p50 1.20 ms`, `p99 1.76–2.15 ms`) | PG 15 C: `19,596 ops/s` · Redis 7 C AOF `always`: `5,721 ops/s` |
| **Native WS Range+Sort `LIMIT 20` (1c)** | **14,047 ops/s** (`p50 59.5 µs`) | PG 15 C 16c: `707 ops/s` (RLS) / `22,358 ops/s` (superuser no RLS) |
| **Native WS Realtime Fan-Out (17c)** | **22,082 deltas/s** (`p50 0.55–0.61 ms`) | End-to-end `fdatasync` commit → pushed delta (`21.7k–24.3k`) |
| **Native WS Auth HS256 JWT + RLS (E8, 16c)** | **25,938 ops/s** (`p50 234–243 µs`) | `PreparedListPolicy` + pre-zeroed WAL |

### 6.3 Node.js 22 Runtime & Official SDKs (`16c`, `10k docs`, `0` errors)

| Engine & SDK (Node.js 22) | Durability & Security | Point-Get (16c) | Writes (1c) | Writes (16c) | Range+Sort `LIMIT 20` (16c) |
| :--- | :--- | ---: | ---: | ---: | ---: |
| **`@zdb/sdk` (Binary WS)** | WAL `fdatasync` + Group Commit + **RLS** | **25,741 ops/s** (`p50 0.54 ms`, `p99 1.44 ms`) | **1,799 ops/s** (`p50 0.55 ms`) | **11,265 ops/s** (`p50 1.40 ms`, `p99 2.06 ms`) | **8,709 ops/s** (`p50 1.62 ms`) |
| **`pg` (PostgreSQL 15.20 Prepared)** | `synchronous_commit=on` + **RLS** + B-Tree | 16,557 ops/s (`p99 3.69 ms`) | 1,752 ops/s (`0.55 ms`) | **12,340 ops/s** (`p99 3.65 ms`) | 6,568 ops/s (`1.82 ms`) |
| **`ioredis` (Redis 7.0.15 AOF)** | AOF `always` *(0 RLS, manual ZSET)* | **31,224 ops/s** (`p99 1.96 ms`) | 739 ops/s (`1.33 ms`) | 6,795 ops/s (`p99 9.62 ms`) | **16,072 ops/s** (`0.74 ms`) |
| **PocketBase 0.40.6 (`undici` KA)** | SQLite WAL `synchronous=NORMAL` *(no fsync/tx)* | 3,314 ops/s (`p99 15.26 ms`) | 925 ops/s (`0.92 ms`) | 2,162 ops/s (`p99 22.11 ms`) | 2,253 ops/s (`5.52 ms`) |
| **SurrealDB 4.0.2 (`undici` KA + JWT)** | SurrealKV disk + composite index | 2,574 ops/s (`p99 15.63 ms`) | 453 ops/s (`2.16 ms`) | 1,836 ops/s (`p99 18.89 ms`) | 1,653 ops/s (`8.77 ms`) |

*Realtime Fan-Out in `@zdb/sdk` (Node.js 22, 16 subscribers + 1 writer, `fdatasync` + RLS): **16,620 deliveries/s** (`p50 0.82 ms`, `p99 1.81 ms`, `0` errors).*

### 6.4 Cold-Disk > Cache (`100k × ~2 KiB` incompressible, `32 MiB` cache, `drop_caches`)

| Engine (`32 MiB` cache cap, OS page cache dropped) | On-Disk Size | Cold Point-Get (5,000 reads) | Cold Range+Sort `LIMIT 20` (500 queries) |
| :--- | ---: | ---: | ---: |
| **ZDB (16c WS, `BlockCache=32 MiB`)** | `453 MiB` *(14.2× cache)* | **10,940 ops/s** (`p50 1.21 ms`, `p99 4.02 ms`) | **803 ops/s** (`p50 13.5 ms`, `p95 49.5 ms`) |
| **PostgreSQL 15.20 (`pgbench -M prepared`, 16c, no RLS)** | `432 MB` | **29,556 ops/s** (`avg 0.541 ms`) | **2,299 ops/s** (`avg 6.96 ms`) |
| **SQLite 3.40.1 Pure C `-O3` (1t embedded, `FULL`)** | `200 MB` | 3,816 ops/s (`p50 0.224 ms`, `p99 0.785 ms`) | 249 ops/s (`p50 3.93 ms`, `p99 5.74 ms`) |

### 6.5 Server Resource Footprint & Binary Sizes (`10k docs` + composite index)

- **Server RAM (`10k docs` + composite index, Linux `x86_64`)**: `19.6 MB` `VmRSS` (`3.6 MB` idle) and `16.0 MB` disk (including pre-zeroed 16 MiB WAL) — vs PocketBase `106.45 MB` RSS (`32.0 MB` binary), PostgreSQL `35.25 MB` RSS, SurrealDB `185.72 MB` RSS (`287.8 MB` binary), and Redis `19.68 MB` RSS.
- **Release Binary Sizes (`-Doptimize=ReleaseFast`)**: `~27.9 MB` static Linux `x86_64` binary (`x86_64-linux-musl`) · `~13 MB` macOS `arm64` binary (`aarch64-macos`).

### 6.6 Engine Architecture Highlights & Trade-Offs

Key design choices behind ZDB's latency and memory profile (with zero durability or security trade-offs):
- **Storage & Commit Path**: Pre-zeroed 16 MiB WAL segments with Linux `fdatasync` (eliminating separate metadata `fsync` per commit), direct `WriteBatch` → `coalesce_buf` serialization, 2-phase pipelined Group Commit (`fdatasync` outside `engine_rwlock` with `durable_seq` visibility), lock-free `PosixStorageIO` (`syncDir`/`rename`/`pread` + `POSIX_FADV_RANDOM`), and compaction `fill_cache=false`.
- **Read & Query Path**: **SSTable v2 (`ZDBSST02`)** with 16-entry restart points, adaptive blocks + `Mode.raw`, 14-bit Bloom + `prefix_bloom`, zero-copy `PinnedBlock` decoding (`getPinnedWithCallback`), lazy chunked active-MemTable + `LevelConcatSource`, arena-backed `QueryResult`, and `PreparedListPolicy` resolving collection RLS once per query.
- **Network & SDK**: `iovec` single-`sendmsg` WebSocket framing + 64-bit in-place unmasking, lock-free atomic `MetricsRegistry`, and `@zdb/sdk` native RFC 6455 `NodeWebSocket` over `node:net`/`node:tls`.

**Where mature C engines still hold an objective advantage**:
- **High-concurrency durable writes (16c)**: PostgreSQL 15 (`19.6k ops/s` C / `12.3k` Node `pg`) remains ahead of ZDB (`12.7k` Zig / `11.3k` Node, though ZDB delivers lower 16c Node p99 at `2.06 ms` vs `3.65 ms`) due to its multi-buffered WAL ring buffer and mature `bgwriter`.
- **Cold-disk random I/O larger than RAM (`drop_caches`)**: PostgreSQL 15 (`29.6k` cold get, `2.3k` cold range, tested without RLS) remains ahead of ZDB (`10.9k` cold get, `803` cold range) thanks to OS page-cache readahead over single-level B-Trees vs multi-SST LSM merges.
- **Single-thread local embedded Range+Sort**: SQLite Pure C `-O3` (`107.7k ops/s`, `9 µs`) remains faster than ZDB Local LSM (`22.2k ops/s`, `42 µs`) on single-threaded local sorted scans.
- **Unindexed / no-RLS RAM workloads**: Redis `ioredis` (`31.2k` point-get / `16.1k` manual ZSET range) outperforms `@zdb/sdk` when RLS, secondary index maintenance, and structured document decoding are not required.
