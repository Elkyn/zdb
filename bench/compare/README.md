# ZDB Reproducible Comparative Benchmark Suite

> **Reference Campaign Results & Full Methodology**: [`docs/BENCHMARKS.md`](../../docs/BENCHMARKS.md)

This directory contains self-contained, zero-dependency (for ZDB) benchmark harnesses so anyone can independently reproduce **Track A** (native compiled Zig core + E2E), **Track B** (same-runtime Node.js 22+ official SDK duel), and **Track C** (incompressible cold-disk reads larger than engine cache).

---

## Prerequisites

- **Zig** (to build `zdb-server` and `zdb-bench` in `ReleaseFast`):
  ```bash
  zig build -Doptimize=ReleaseFast server
  ```
- **Node.js 22.6+** (required for native TypeScript execution of `sdks/typescript/src/client.ts` with zero build step; `node:sqlite` is built into Node 22.5+).
- **Optional competitor drivers** (only needed if you pass `pg` or `redis` to `--engines`):
  ```bash
  npm install --no-save pg ioredis
  ```

---

## One-Command Reproduction

### 1. Track A — Built-In Zig Native Suite (Embedded Core + Live-Server E2E)

Exercises all 12 embedded workloads (`LsmEngine`, `PartitionEngine`, `Executor`, `RlsEngine`, `RealtimeEngine`) plus live-server TCP + RFC 6455 Binary WebSocket E2E benchmarks (**E1–E8**, including authenticated HS256 JWT + RLS):

```bash
# Fast CI smoke run (~2–4s)
zig build bench -- --all --smoke

# Full ReleaseFast production-scale run (embedded + live-server E2E)
zig build -Doptimize=ReleaseFast server
zig build bench -Doptimize=ReleaseFast -- --all
```

Pass `--json` to emit a machine-readable JSON summary block, or `--e2e --server-url=ws://127.0.0.1:7654/ws` to benchmark an externally running server.

---

### 2. Track B — Node.js 22+ `@zdb/sdk` & Comparative SDK Runner

Runs real `@zdb/sdk` (`ZdbClient` over native RFC 6455 `NodeWebSocket`) against an auto-spawned `zdb-server` (or `--url ws://127.0.0.1:7654/ws`), seeding `N` records, registering composite index `(status ASC, score DESC)` via `client.ensureIndex(...)`, warming up, and measuring:

1. **Point-Get** (`1c` and `16c`)
2. **Durable Writes** (`1c` and `16c`)
3. **Indexed Range + Sort `LIMIT 20`** (`1c` and `16c`)
4. **Realtime Fan-Out** (`16` subscribers + `1` writer, measuring end-to-end `commit → delta` delivery latency and deliveries/sec)

```bash
# Zero-install fast smoke run (1,000 records, auto-spawns & cleans up zdb-server)
node bench/compare/run_node_compare.mjs --smoke

# Full Track B run (10,000 records, 16 concurrent clients, JSON summary included)
node bench/compare/run_node_compare.mjs --records 10000 --json

# Head-to-head ZDB vs built-in node:sqlite (zero npm installs)
node bench/compare/run_node_compare.mjs --engines zdb,sqlite --records 10000

# Full 4-engine duel (requires local PostgreSQL & Redis + `npm install --no-save pg ioredis`)
node bench/compare/run_node_compare.mjs \
  --engines zdb,sqlite,pg,redis \
  --records 10000 \
  --pg-url postgres://postgres:postgres@127.0.0.1:5432/postgres \
  --redis-url redis://127.0.0.1:6379

# Benchmark an already-running zdb-server (optional ZDB_TOKEN for authenticated mode)
ZDB_TOKEN="<jwt>" node bench/compare/run_node_compare.mjs --url ws://127.0.0.1:7654/ws --records 10000
```

---

### 3. Track C — Incompressible Cold-Disk Benchmark (`Dataset > Cache`)

Generates high-entropy incompressible `~2 KiB` payloads (`crypto.randomBytes(1536).toString("base64")`) so SSTable compression cannot shrink the dataset into RAM, caps ZDB's SSTable `BlockCache` (`--block-cache-mb 32`), reports exact on-disk footprint and dataset/cache ratio, and measures **Cold Point-Get** and **Cold Indexed Range + Sort `LIMIT 20`**.

```bash
# Fast smoke run (1,000 × ~2 KiB docs, auto-restarts server to clear ZDB BlockCache)
node bench/compare/run_cold_disk_compare.mjs --smoke

# Single-command 100k run (clears ZDB in-process BlockCache via restart; OS page cache may stay warm)
node bench/compare/run_cold_disk_compare.mjs --records 100000 --block-cache-mb 32
```

#### True OS-Cold-Cache Run on Linux (`drop_caches`)

To flush both ZDB's in-process `BlockCache` **and** the Linux kernel page cache between seeding and reading, run the two-phase workflow:

```bash
# Phase 1: Seed 100,000 incompressible ~2 KiB records (~380 MiB on disk vs 32 MiB BlockCache)
node bench/compare/run_cold_disk_compare.mjs \
  --phase seed \
  --data-dir /tmp/zdb-cold-bench \
  --records 100000 \
  --block-cache-mb 32

# Phase 2: Flush dirty buffers and drop Linux page cache, dentries, and inodes
sudo sh -c 'sync && echo 3 > /proc/sys/vm/drop_caches'

# Phase 3: Boot fresh zdb-server (--block-cache-mb 32) and measure true cold-disk reads
node bench/compare/run_cold_disk_compare.mjs \
  --phase read \
  --data-dir /tmp/zdb-cold-bench \
  --records 100000 \
  --block-cache-mb 32 \
  --json

# Clean up when finished
rm -rf /tmp/zdb-cold-bench
```

---

## Equivalent Durability & Security Parity Matrix

Never compare durable `fsync` commits against volatile RAM or relaxed-durability writes without labeling them explicitly. Both runners enforce or report the following parity settings:

| Engine | Durability Setting | Index / Query Parity | Security / Realtime Notes |
| :--- | :--- | :--- | :--- |
| **ZDB (`@zdb/sdk`)** | `sync_wal = true` (`fdatasync` per Group Commit batch, pre-zeroed 16 MiB WAL segments, CRC32C) | Native composite index `(status ASC, score DESC)` via `ensureIndex()` | Native compiled V1 RLS (`--jwks-url` / `--jwt-hs256-secret`); native Binary WS push subscriptions |
| **SQLite (`node:sqlite`)** | `PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL; PRAGMA cache_size = -32768;` | Composite B-Tree `(status ASC, score DESC)` | Embedded single-process (no network hop, no RLS, no realtime push transport). Avoid comparing `synchronous = NORMAL` (skips per-commit `fsync`) against `sync_wal = true`. |
| **PostgreSQL (`pg`)** | `SET synchronous_commit = on;` (`fsync` per commit) | Server-side prepared statements + typed columns + composite B-Tree `(status ASC, score DESC)` | Supports SQL RLS policies; realtime benchmark uses transactional `LISTEN` / `pg_notify` |
| **Redis (`ioredis`)** | `appendonly yes` + `appendfsync always` *(configure on `redis-server`; runner checks and warns if relaxed)* | Manual ZSET (`MULTI SET + ZADD`; `ZREVRANGEBYSCORE` + `MGET` = 2 RTTs) | No native RLS or structured secondary query planner; realtime uses `PUBLISH` / `SUBSCRIBE` |

To start a durability-equivalent local Redis instance for Track B:

```bash
redis-server --appendonly yes --appendfsync always --save ""
```

---

## Hardware & Measurement Notes

- **Build Mode**: Always build `zdb-server` with `-Doptimize=ReleaseFast` before recording numbers; debug builds include safety checks and unoptimized codecs that reduce throughput by 5–15×.
- **Isolation**: Run one engine at a time on a clean local SSD directory to prevent cross-engine disk I/O contention or OS page-cache pollution.
- **High-Resolution Timing**: Both Node.js runners record every individual operation latency and wall-clock duration using `process.hrtime.bigint()` (nanosecond monotonic clock) and compute exact `ops/s`, `p50`, `p95`, and `p99` (ms).
- **Reference GCP Baseline**: The recorded Wave 16.1 comparative numbers in [`docs/BENCHMARKS.md`](../../docs/BENCHMARKS.md) were measured on a dedicated GCP `n2-standard-4` (`4 vCPU` Intel Cascade Lake, `16 GiB` RAM, `50 GiB pd-ssd`, Debian 12, Node.js `22.14.0`). Expect higher single-client write latency on macOS APFS (`F_FULLFSYNC` barrier) than on Linux `ext4`/`xfs` `fdatasync` on NVMe/SSD.
