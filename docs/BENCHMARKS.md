# ZDB Benchmarks & Observability Guide

> **Reference Specifications**: `SPEC.md` §4.2 & §5 · `architecture_plan.md` §10.2

The ZDB benchmark suite (`bench/` / `zig build bench`) exercises the real `zdb_core` storage (`LsmEngine`), partition/OCC (`PartitionEngine`, `GcManager`), query (`Planner`, `Executor`), security (`RlsEngine`), and real-time (`RealtimeEngine`, `SubscriptionIndex`, `ViewMaintainer`, `BackpressureManager`) engines across **12 application workloads** and **15 mandatory observability metrics**.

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
```

### Supported CLI Flags

| Flag | Default (Full) | Default (`--smoke`) | Description |
| :--- | :--- | :--- | :--- |
| `--smoke` | `false` | `true` | Fast deterministic CI mode running all 12 workloads in seconds. |
| `--json` | `false` | `false` | Appends a delimited `=== JSON SUMMARY ===` block with per-workload stats, index sweep, and all 15 observability metrics. |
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

## 4. Interpreting the 15 Mandatory Observability Metrics (`SPEC.md` §4.2)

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
| `changefeed_lag` | revisions | Pending revision lag between latest committed partition revision and changefeed/resync/async-fulltext consumer watermark (`0` when caught up). |
| `pending_socket_bytes` | bytes | Total queued outbound bytes across all active connections in `BackpressureManager`. Strictly bounded by `max_pending_bytes` / `max_tenant_pending_bytes` (`FORCE_RESYNC` triggers before OOM). |
| `offline_replay_latency` | `us` | 95th-percentile latency per replayed offline outbox mutation (including idempotency check and OCC validation). |
| `transaction_conflict_rate` | ratio (`conflicts / tx_total`) | Fraction of OCC transactions (`op = .tx`) aborted with `TX_CONFLICT` due to point or range phantom contention. |
| `cache_hit_ratio` | ratio (`hits / total`) | Fraction of reads served directly from the local RAM/client cache mirror without hitting `LsmEngine`. |
| `storage_bytes_per_record` | bytes/record | Physical SSTable storage footprint divided by live record count; tracks payload overhead, secondary index bloat, and tombstone/GC reclamation efficiency. |
