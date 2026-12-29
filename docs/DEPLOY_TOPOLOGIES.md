# ZDB Deployment Topologies & Local Verification Guide (`DEPLOY_TOPOLOGIES.md`)

**Status**: Canonical  
**Scope**: All five ZDB deployment topologies, stateless Gateway/Core separation, S3/GCS-compatible backup/restore (`database_epoch`), declarative manifests under `deploy/`, and **local-only** verification procedures.

> **Local-Only Declarative Manifests**: All container images, Docker Compose profiles, Kubernetes StatefulSet manifests, and Knative/Cloud Run service manifests in `deploy/` are declarative reference configurations. Every verification procedure in this guide runs strictly locally via Zig test suites, multi-process localhost topologies, deterministic simulation testing (DST), or local container/filesystem archive endpoints (`ZDB_ARCHIVE_ENDPOINT`) — without provisioning live cloud infrastructure.

---

## 1. Deployment Modes Overview

| Mode | Topology | Primary Durability | Use Case | Declarative Artifacts |
| :--- | :--- | :--- | :--- | :--- |
| **1. Embedded (SQLite-like)** | In-process library (`core/`, `libzdb`, `zdb_napi.node`, `zdb_wasm.wasm`) | Local directory WAL + LSM (or OPFS/IDB cache in browser) | Local dev, desktop/mobile apps, CLI tools, embedded services | `build.zig` (`c-abi`, `napi`, `wasm`), `sdks/{typescript,swift,kotlin}` |
| **2. Single-Node Server** | Unified `zdb-server --mode=single-node` (Gateway + Core + LSM) | Local NVMe / Persistent Volume WAL + LSM | 90% of production workloads (tens of thousands of ops/sec) | `deploy/Dockerfile.core`, `deploy/docker-compose.yml` (`--profile single-node`) |
| **3. HA Single-Raft + Stateless Gateway** | 3–5 `zdb-core` Raft replicas + N stateless `zdb-gateway` instances | Single-Group Raft quorum + WAL/LSM | Zone fault tolerance, automatic leader failover, massive WS fan-out | `deploy/Dockerfile.core`, `deploy/Dockerfile.gateway`, `deploy/docker-compose.yml` (`--profile raft`), `deploy/k8s-core-statefulset.yaml`, `deploy/cloudrun-gateway.yaml` |
| **4. Scale-Out (Multi-Raft)** | Multiple per-partition Raft groups + dynamic Gateway routing | Per-partition Raft quorums + WAL/LSM | Sustained high write throughput, multi-TB datasets, hotspot bucketing | `core/consensus/{multi_raft,partition_router,partition_migrator}.zig`, `server/raft_net.zig` (`CoreRaftEngine`) |
| **5. Backup/Restore & `SegmentStore` Extension** | Consistent MVCC snapshots + WAL/Journal archive to S3/GCS-compatible endpoint; optional primary `SegmentStore` profile | Local/Raft primary + async S3/GCS archive (`database_epoch` safety) | Point-in-time recovery, disaster recovery, future SlateDB-style serverless storage | `server/archive/{backup_restore,local_object_store}.zig`, `deploy/docker-compose.yml` (`archive-emulator`) |

---

## 2. Mode-by-Mode Architecture & Contracts

### Mode 1: Embedded (SQLite-like, Zero External Dependencies)

The entire storage engine (`core/storage/`), query planner/RLS (`core/query/`, `core/security/`), and change journal (`core/partition/`) compile with zero external dependencies into the application process:

- **Zig / C-ABI (`libzdb` + `ffi/include/zdb.h`)**: Used natively by Zig services, Swift (`sdks/swift`), and Kotlin (`sdks/kotlin` via `zdb_jni.c`).
- **Node.js / Bun (`zdb_napi.node`)**: Zero-copy `Buffer` exchange via pure-Zig N-API `extern` declarations.
- **Browser Web Worker (`zdb_wasm.wasm`)**: `wasm32-freestanding` linear-memory engine invoked via `Transferable ArrayBuffer` with IndexedDB/OPFS persistence and an in-RAM JS reactive mirror (`0` FFI calls on hot UI reads).

```text
[ Application Process (TS / Swift / Kotlin / Zig) ]
   ├── UI / Hot Reads (in-RAM reactive mirror)
   ├── Coarse-grained FFI (C-ABI / N-API / WASM Worker)
   └── ZDB Embedded Core (Planner + RLS + LSM + WAL) ──▶ Local Directory
```

---

### Mode 2: Single-Node Server

A single `zdb-server --mode=single-node` process embeds the HTTP/WebSocket edge, JWT/OIDC verification, query/RLS engine, real-time subscription engine, and LSM/WAL storage engine.

- **Image**: `deploy/Dockerfile.core` overridden with `--mode=single-node` (or `docker compose -f deploy/docker-compose.yml --profile single-node`).
- **Persistent Volume**: `/var/lib/zdb` stores the WAL segments, `Manifest`, SSTables, and local archive staging.
- **Optional Continuous Archive**: Point `ZDB_ARCHIVE_ENDPOINT` at a local S3/GCS-compatible endpoint to ship MVCC checkpoints and WAL/Journal segments asynchronously without blocking foreground writes.

---

### Mode 3: HA Single-Raft + Stateless Gateways

Separates **stateless connection/auth edge** (`zdb-gateway`) from **stateful durability/consensus** (`zdb-core`):

```text
[ Web / iOS / Android / Node Clients ]
        │  Binary WebSocket / HTTP (TLS, JWT)
        ▼
[ Stateless Gateways (--mode=gateway) ]  (Cloud Run / autoscaled replicas, 60m WS timeout)
        │  Internal Binary Core RPC (:9090)
        ▼
[ Stateful Core Cluster (--mode=core) ]  (3–5 replicas, GKE StatefulSet / Docker Raft profile)
   ├── Node 1 (Leader)   ◀── Raft (:9100) ──▶ Node 2 (Follower)
   │                                      └──▶ Node 3 (Follower)
   └── /var/lib/zdb (Persistent Disk) ──▶ Archive Store / Emulator (:9000)
```

Key architectural invariants:
1. **Deterministic State Machine**: `revision`, `generation`, `ChangeEvent` (`0x03`), `MutationReceipt` (`0x04`), and `security_version` are assigned **inside Raft `apply()`** so leader and followers produce bit-identical state.
2. **Gap-Free Snapshot Transfer**: `InstallSnapshot` transfers all five key families (`0x01..0x05`, including retained `ChangeJournal`, `MutationReceipts`, `gc_floor_revision`, and `security_version`) so leader failover preserves idempotency and subscription replay.
3. **Linearizable vs. Follower Reads**: `ReadIndex` provides linearizable reads; `follower_reads` enforce both bounded replication staleness and the cluster `security_version` watermark, automatically falling back to leader `ReadIndex` after any ACL revocation.
4. **Stateless Gateway Lifecycle (`deploy/cloudrun-gateway.yaml`)**:
   - Configured with `timeoutSeconds: 3600` (Cloud Run 60-minute WebSocket ceiling) and `containerConcurrency: 1000`.
   - Clients reconnect using `Cursor { database_epoch, partition_id, revision, query_hash, security_version, partition_cursors }`: `ZdbClient` with `autoReconnect: true` handles WebSocket transport reconnection while applications manage resubscription and `resync` events; `OfflineZdbClient` builds on top of this with managed offline cache/outbox reconciliation (refresh JWT -> flush idempotent outbox -> reconcile ACKs -> pull deltas from `Cursor`). Multi-partition and scatter-gather cursors populate `partition_cursors: []PartitionRevision` so split/moved partitions resume accurately.
   - Gateways enforce per-connection/per-tenant quotas (`ZDB_WS_MAX_PENDING_BYTES`, `ZDB_WS_MAX_SUBS_PER_CONN`) and emit `FORCE_RESYNC` cleanly for slow consumers without OOM.
   - **Asymmetric JWT Boundary (Fail-Closed HS256 Rejection)**: `--mode=gateway` refuses symmetric `ZDB_JWT_HS256_SECRET` by default (`error.UnsafeGatewayHs256`), requiring asymmetric public-key `--jwks-url` (`RS256`, `ES256`, or `EdDSA`) so a compromised Gateway holds zero client-signing authority and cannot forge Core admin JWTs. Explicit `--unsafe-gateway-hs256` / `ZDB_UNSAFE_GATEWAY_HS256=true` is available strictly for local dev/testing.

---

### Mode 4: Scale-Out (Multi-Raft)

Scales write throughput and storage horizontally beyond a single Raft group:

1. **Deterministic Partition-to-Group Mapping**: `CoreRaftEngine` (`server/raft_net.zig`) multiplexes `ZDB_RAFT_GROUPS` (`1..N`) Raft groups over the Raft listener and maps each `partition_id` deterministically via `fnv1a64(partition_id) % groups.len` (multiple partitions may share a single Raft group; reserved internal partitions prefixed with `__` always map to group `0`).
2. **Hotspot Bucketing**: High-volume collections (e.g., `/orgs/$orgId/messages/$messageId`) distribute across `N` sub-partitions deterministically via FNV-1a 64-bit `bucket(id, N)` (`{orgId}#b{bucket}`).
3. **Dynamic Gateway Routing**: Gateways cache `partition_id -> leader_endpoint` (`core/consensus/partition_router.zig`) and immediately refresh on `NOT_LEADER`, `PARTITION_MOVED`, or `PARTITION_SPLIT` responses.
4. **Live Partition Split & Migration**: `core/consensus/partition_migrator.zig` splits hot partitions and transfers ownership cleanly, returning `PARTITION_MOVED` / `PARTITION_SPLIT` resync signals to clients holding multi-partition `Cursor` maps.
5. **Bounded Cross-Partition Queries**: Wildcards and cross-partition queries execute bounded scatter-gather with K-way merge-sort (`core/query/scatter_gather.zig`) and async global secondary indexes/aggregations (`core/partition/global_index.zig`), while single-partition OCC transactions enforce `CROSS_PARTITION_TX_NOT_SUPPORTED` across partitions.

---

### Mode 5: Backup/Restore (`database_epoch`) & `SegmentStore` Extension

Per [`SPEC_SEMANTIC_CONTRACT.md`](SPEC_SEMANTIC_CONTRACT.md) and [`SPEC_CODECS.md`](SPEC_CODECS.md), **primary durability is always local WAL/LSM or Raft quorum**, never remote object storage ahead of local/Raft commit. Archive storage (`ZDB_ARCHIVE_ENDPOINT`) is used strictly for consistent backups, MVCC snapshots, and WAL/ChangeJournal archiving:

1. **Consistent Checkpoint Export**: `server/archive/backup_restore.zig` pins an MVCC snapshot at `revision` `R`, reads immutable SSTables and `Manifest` via `SegmentStore`, and writes SHA-256 verified segments + metadata to a local directory path (`--archive-endpoint ./archive`) or S3/R2/MinIO/GCS-compatible HTTP archive endpoint (`server/archive/local_object_store.zig` with native pure-Zig AWS SigV4 signing via `server/archive/sigv4.zig` when `ZDB_ARCHIVE_ACCESS_KEY_ID` / `ZDB_ARCHIVE_SECRET_ACCESS_KEY` are set, or optional `ZDB_ARCHIVE_BEARER_TOKEN`).
2. **Restore & `database_epoch` Bump**: Restoring from backup atomically increments `database_epoch` in metadata family `0x05`.
3. **Client Resync Safety**: Any offline or reconnecting client presenting a `Cursor` with an older `database_epoch` (e.g., after a backup restore rolls back `revision`) is immediately rejected with a resync signal so the client discards stale cached state and reloads a clean snapshot.
4. **Optional Future Extensions**: The split `Manifest` / `SegmentStore` boundary cleanly enables an optional future SlateDB-style primary object-storage profile and optional cross-partition 2PC without altering the canonical [`SPEC_SEMANTIC_CONTRACT.md`](SPEC_SEMANTIC_CONTRACT.md) `Value` or [`SPEC_CODECS.md`](SPEC_CODECS.md) `storage_codec` contracts.

---

## 3. Ports, Environment Variables & Endpoints

### Standard Ports (Binary Defaults vs. Deployment Manifests)

| Channel | Binary Default (`server/config.zig`) | Manifest Value (`deploy/*.yaml`) | Modes | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| HTTP / WebSocket | `127.0.0.1:7654` | `0.0.0.0:8080` (`PORT=8080`) | `single-node`, `gateway`, `core` | Client HTTP+WS (`single-node`, `gateway`); Admin `/healthz`, `/readyz`, `/metrics` (`core`) |
| Binary Core RPC | `127.0.0.1:7655` | `0.0.0.0:9090` | `core` | Internal stateless Gateway <-> stateful Core framing (`server/core_rpc.zig`) |
| Binary Raft RPC | `127.0.0.1:7656` | `0.0.0.0:9100` | `core` (Raft) | Peer `AppendEntries` / `RequestVote` / `InstallSnapshot` transport (`server/raft_net.zig`) |
| Archive Emulator | *(none / local dir)* | `127.0.0.1:9000` (MinIO) | `archive-emulator` | Local S3-compatible container in Compose (`ZDB_ARCHIVE_ENDPOINT`) |

### Key Environment Variables

`zdb-server` defaults (`server/config.zig`) are safe for local single-node execution, while container/K8s/Cloud Run manifests (`deploy/*.yaml`) explicitly override ports, paths, and cluster modes:

| Variable | Binary Default (`server/config.zig`) | Deployment Manifest Value (`deploy/*.yaml`) | Mode | Description |
| :--- | :--- | :--- | :--- | :--- |
| `ZDB_MODE` | `single-node` | `core`, `gateway`, or `single-node` | All | Operating mode: `single-node`, `core`, or `gateway` |
| `ZDB_HTTP_ADDR` / `PORT` | `127.0.0.1:7654` *(precedence: `--listen` > `ZDB_HTTP_ADDR` > `PORT`; bare `PORT` binds `0.0.0.0:<PORT>`, or `127.0.0.1:<PORT>` in `--dev`)* | `PORT=8080` *(Docker/Compose)* / `ZDB_HTTP_ADDR=0.0.0.0:8080` *(K8s/Helm)* | All | HTTP/WS bind address or port (`PORT` is injected automatically by Cloud Run) |
| `ZDB_DATA_DIR` | `./zdb_data` | `/var/lib/zdb` | `core`, `single-node` | Persistent WAL/LSM/Manifest directory |
| `ZDB_CORE_RPC_ADDR` | `127.0.0.1:7655` | `0.0.0.0:9090` | `core` | Internal Core binary RPC listen address |
| `ZDB_CORE_ENDPOINTS` | `""` | `zdb-core:9090` / headless K8s `:9090` list | `gateway` | Comma-separated Core RPC endpoints |
| `ZDB_RAFT_ADDR` | `127.0.0.1:7656` | `0.0.0.0:9100` | `core` | Internal Core-to-Core Raft TCP listen address |
| `ZDB_RAFT_ENABLED` | `false` | `"true"` *(Raft profiles & K8s)* | `core` | Enable Single/Multi-Raft consensus |
| `ZDB_NODE_ID` *(fallback: `ZDB_RAFT_NODE_ID`, `POD_NAME`)* | `node-1` | `"1".."3"` (Compose) / `metadata.name` (K8s -> 1-based peer ID) | `core`, `gateway` | Unique string node identifier (literal default `node-1`; in Raft clusters, maps to a 1-based Raft peer ID — e.g., StatefulSet `zdb-core-0` resolves to peer `1`) |
| `ZDB_RAFT_PEERS` *(alias: `ZDB_PEERS`)* | `""` | `1=host1:9100,2=host2:9100,3=host3:9100` | `core` | 1-based peer map (`id=host:port,...` or `id@host:port,...`) |
| `ZDB_RAFT_GROUPS` | `1` | *(inherits `1` unless set)* | `core` | Number of Multi-Raft consensus groups (`fnv1a64(partition_id) % N`) |
| `ZDB_BLOCK_CACHE_MB` | `32` | *(inherits `32` unless set)* | `core`, `single-node` | Shared SLRU SSTable block cache size in MiB |
| `ZDB_ARCHIVE_ENDPOINT` | `""` | `http://archive-emulator:9000` | `core`, `single-node` | Backup archive target: local directory path (e.g., `./archive`) or HTTP endpoint |
| `ZDB_ARCHIVE_BUCKET` | `zdb-backups` *(effective default when empty)* | `zdb-backups` | `core`, `single-node` | Target bucket/prefix name on the archive endpoint |
| `ZDB_ARCHIVE_ACCESS_KEY_ID` / `ZDB_ARCHIVE_SECRET_ACCESS_KEY` | `""` *(falls back to `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY`)* | `${MINIO_ROOT_USER}` / `${MINIO_ROOT_PASSWORD}` *(Compose)* | `core`, `single-node` | Enables native pure-Zig AWS SigV4 request signing (`server/archive/sigv4.zig`) for S3/R2/MinIO/GCS archive endpoints (with optional `ZDB_ARCHIVE_REGION` / `ZDB_ARCHIVE_SESSION_TOKEN`) |
| `ZDB_BACKUP_INTERVAL_SEC` | `0` *(disabled)* | `"3600"` *(K8s StatefulSet)* | `core`, `single-node` | Periodic automated full backup interval in seconds (`0` disables) |
| `ZDB_GC_INTERVAL_SEC` | `0` *(disabled)* | `"60"` | `core`, `single-node` | Background MVCC/tombstone GC sweep interval in seconds (`0` disables) |
| `ZDB_GC_RETENTION_SEC` | `86400` | `"86400"` | `core`, `single-node` | ChangeJournal / receipt / tombstone retention window in seconds |
| `ZDB_UNINDEXED_SCAN_THRESHOLD` | `0` *(strict prod; `1000` in `--dev`)* | *(inherits `0` strict)* | `core`, `single-node` | Max records scanned without a secondary index before returning `INDEX_REQUIRED` |
| `ZDB_JWT_ISSUER` | `""` | `https://auth.example.com/` | All | Expected JWT `iss` claim (RFC 8725) |
| `ZDB_JWT_AUDIENCE` | `""` | `zdb-api` | All | Expected JWT `aud` claim |
| `ZDB_JWKS_URL` | `""` | `https://auth.example.com/.well-known/jwks.json` | All | HTTPS OIDC JWKS endpoint for asymmetric (`RS256`/`ES256`/`EdDSA`) verification & key rotation (required for JWT auth in `--mode=gateway`, 5-min TTL cache + 10s cooldown) |
| `ZDB_UNSAFE_GATEWAY_HS256` | `false` | *(unset)* | `gateway` | Dev/testing-only override allowing symmetric `ZDB_JWT_HS256_SECRET` in `--mode=gateway` (by default Gateway fails closed with `error.UnsafeGatewayHs256` so Gateways hold zero client-signing authority) |
| `ZDB_METRICS_REQUIRE_AUTH` | `false` | `"true"` *(K8s & Cloud Run)* / `"false"` *(Helm default)* | All | Require a verified monitoring (`role: "metrics"`) or admin bearer JWT on `GET /metrics` across all modes (fails closed when enabled without a JWT verifier) |
| `ZDB_ALLOWED_ORIGINS` | `""` *(same-host only)* | *(optional comma-separated origins)* | `single-node`, `gateway` | Explicit cross-origin browser SPA allowlist for HTTP/WebSocket `Origin` checks (`--allowed-origins`); wildcard `*` is rejected |
| `ZDB_WS_IDLE_TIMEOUT_SEC` | `3600` | `"3600"` | `gateway`, `single-node` | Max WebSocket idle/connection lifetime in seconds |
| `ZDB_WS_MAX_PENDING_BYTES` | `1048576` | `"1048576"` | `gateway`, `single-node` | Per-connection outbound queue cap before `FORCE_RESYNC` |
| `ZDB_WS_MAX_SUBS_PER_CONN` | `256` | `"256"` | `gateway`, `single-node` | Per-connection active subscription cap |

### Health & Prometheus Observability Endpoints

- **`GET /healthz`**: Liveness probe (`200 OK` when the event loop and HTTP server are responsive).
- **`GET /readyz`**:
  - **Unified Unauthenticated Redaction (Single-Node, Core & Gateway)**: Across **single-node, Core, and Gateway**, whenever authentication is enabled (a JWT verifier is configured and anonymous dev mode is disabled), unauthenticated `/readyz` requests return only minimal `{"ready":true}` (`200 OK`) or `{"ready":false}` (`503 Service Unavailable`). Detailed internal diagnostics (`database_epoch`, `current_seq`, Raft role/term/leader/group status, or Gateway backend metadata) are returned only when authenticated with a monitoring (`role: "metrics"`) or admin bearer JWT, **or** when no JWT verifier (`ZDB_JWKS_URL` / `ZDB_JWT_HS256_SECRET`) is configured or anonymous dev mode is enabled.
  - **Single-Node & Core modes**: Lock-free readiness probe (`server/http_ws.zig`) reporting cached runtime readiness (`ready_atomic`), LSM poison status (`!lsm.isPoisoned()`), and cached per-group Raft health (`consecutive_step_errors < 3` across all groups, refreshed asynchronously). It does **not** perform a synchronous quorum round-trip or unconditionally prove a reachable leader on every probe.
  - **Gateway mode**: Pings a configured Core RPC endpoint and returns `200 OK` when reachable (`503` otherwise), applying the same authentication redaction rule before including `mode`, `database_epoch`, and `current_seq`.
- **`GET /metrics`** (and `GET /metrics?format=json`): Exports the 15 required engine metrics (documented in [`BENCHMARKS.md`](BENCHMARKS.md) §4):
  `commit_latency_p50`, `commit_latency_p95`, `commit_latency_p99`, `commit_latency_p999`, `write_amplification`, `index_entries_per_write`, `records_scanned_per_result`, `subscription_candidates_per_write`, `subscription_fanout`, `changefeed_lag`, `pending_socket_bytes`, `offline_replay_latency`, `transaction_conflict_rate`, `cache_hit_ratio`, `storage_bytes_per_record`.
  - **Live metric semantics**: On a live server, `cache_hit_ratio` reflects LSM SSTable block-cache hits (`block_cache_hits` / `block_cache_misses`) and `storage_bytes_per_record` approximates bytes per commit (`storage_bytes / max(1, commit_count)`).
  - **Access control**: Unified across `single-node`, `core`, and `gateway` via `--metrics-require-auth` / `ZDB_METRICS_REQUIRE_AUTH=true` (requires a verified `role: "metrics"` or admin bearer JWT and fails closed if enabled without a JWT verifier). In `gateway` mode, `/metrics` also requires monitoring/admin auth whenever a JWT verifier is configured and anonymous dev mode is disabled. Combine with `NetworkPolicy` or an authenticated reverse proxy for network-layer isolation.

### Browser Origin Policy (HTTP & WebSocket)

When browser clients send an `Origin` header on HTTP RPC, admin, or WebSocket upgrade requests, `zdb-server` enforces strict origin validation to prevent cross-site WebSocket hijacking (CSWSH) and browser CSRF:

- **Same-Host HTTP & HTTPS Allowed**: Both `http://<Host>` and `https://<Host>` matching the request's `Host` header are accepted automatically, so TLS-terminating reverse proxies (Caddy, Nginx, Cloud Run, load balancers) work out of the box without extra configuration.
- **Explicit Cross-Origin SPA Allowlist**: Browser SPAs served from a different origin (e.g., `https://app.example.com` calling `https://zdb.example.com`) must be explicitly opted in via `--allowed-origins` / `ZDB_ALLOWED_ORIGINS` (comma-separated exact origins such as `https://app.example.com,https://admin.example.com`).
- **Fail-Closed Wildcard Rejection**: Wildcard `*` entries are rejected — never attempt to open all origins in production.

---

## 4. Secrets & Rolling Key Rotation Runbook

### 4.1 Passing Secrets Without `ps` Exposure

Never pass raw production secrets inline on the command line (visible to local users via `ps` / `/proc/<pid>/cmdline` and shell history). Instead, mount `0400` read-only secret files (e.g., Kubernetes `Secret` volumes) and pass **`--*-secret-file`** flags (or `ZDB_*_FILE` environment variables) — or inject them via environment variables:

| Secret Purpose | Recommended File Flag (`Env File Var`) | Environment Variable | Rotation Grace Flag / Variable |
| :--- | :--- | :--- | :--- |
| Gateway ↔ Core RPC (`ZDB-ENC2`) | `--gateway-secret-file <path>` (`ZDB_GATEWAY_SECRET_FILE`) | `ZDB_GATEWAY_SECRET` | `--gateway-secret-prev-file <path>` / `ZDB_GATEWAY_SECRET_PREV_FILE` / `ZDB_GATEWAY_SECRET_PREV` |
| Core ↔ Core Raft (`ZDB-ENC2`) | `--raft-secret-file <path>` (`ZDB_RAFT_SECRET_FILE`) | `ZDB_RAFT_SECRET` | `--raft-secret-prev-file <path>` / `ZDB_RAFT_SECRET_PREV_FILE` / `ZDB_RAFT_SECRET_PREV` |
| Fallback Shared Cluster Secret *(legacy; prefer role-separated keys)* | `--cluster-secret-file <path>` (`ZDB_CLUSTER_SECRET_FILE`) | `ZDB_CLUSTER_SECRET` | `ZDB_CLUSTER_SECRET_PREV` |
| Static HS256 JWT Secret (`>= 32` B, `single-node` / `core` only by default) | `--jwt-hs256-secret-file <path>` (`ZDB_JWT_HS256_SECRET_FILE`) | `ZDB_JWT_HS256_SECRET` | *(use asymmetric OIDC JWKS `ZDB_JWKS_URL` for split Gateway/Core and multi-`kid` rotation; `--mode=gateway` refuses HS256 unless `--unsafe-gateway-hs256` is explicitly set)* |
| Archive HMAC-SHA256 Signing Key | `--archive-signing-key-file <path>` (`ZDB_ARCHIVE_SIGNING_KEY_FILE`) | `ZDB_ARCHIVE_SIGNING_KEY` | *(keep previous key available offline for older archives)* |

All `ZDB-ENC2` transport secrets must be at least **32 random bytes** (e.g., `openssl rand -hex 32`) and strictly role-separated: Gateways must **only** receive `ZDB_GATEWAY_SECRET`, never `ZDB_RAFT_SECRET`.

### 4.2 Rolling `ZDB-ENC2` Key Rotation (`ZDB_GATEWAY_SECRET_PREV` & `ZDB_RAFT_SECRET_PREV`)

Outbound `ZDB-ENC2` peer dials (`handshakeInitiatorForRole` in `server/cluster_crypto.zig`) always authenticate `ZDB-ENC2-INIT` using the **primary** secret, whereas inbound responders accept **either** the primary secret or the configured `*_PREV` secret. Because of this asymmetry, setting `primary=NEW, prev=OLD` directly in Phase 1 would cause restarted Raft nodes to dial not-yet-restarted peers with `NEW` (which those peers do not yet recognize), creating one-way peer links.

To rotate Raft and Gateway transport secrets with zero one-way peer links and zero cluster split, always follow this **4-phase cluster-safe order** (verified end-to-end in `tests/server_e2e_test.zig`):

1. **Phase 1 — Accept `NEW` on Core/Raft First (`primary=OLD`, `prev=NEW`)**:
   - Generate new 32+ byte secrets (`NEW_RAFT_KEY`, `NEW_GATEWAY_KEY`).
   - Keep `OLD` as the primary secret (`ZDB_RAFT_SECRET=OLD_RAFT_KEY`, `ZDB_GATEWAY_SECRET=OLD_GATEWAY_KEY`) and configure `NEW` in the `*_PREV` slot (`ZDB_RAFT_SECRET_PREV=NEW_RAFT_KEY`, `ZDB_GATEWAY_SECRET_PREV=NEW_GATEWAY_KEY`, or their `--*-secret-prev-file` / `ZDB_*_PREV_FILE` equivalents) on all Core/Raft nodes.
   - Perform a rolling restart of **Core** replicas one pod at a time (waiting for `/readyz` and Raft leader health after each pod).
   - *Why this is safe*: every Core node still initiates outbound Raft peer dials with `OLD` (accepted by every node), while restarted nodes already accept inbound `ZDB-ENC2` handshakes signed with `NEW` from any peer or Gateway.
2. **Phase 2 — Promote `NEW` to Primary on Core/Raft (`primary=NEW`, `prev=OLD`)**:
   - Once **all** Core replicas have completed Phase 1, flip Core/Raft secrets so `NEW` is primary (`ZDB_RAFT_SECRET=NEW_RAFT_KEY`, `ZDB_GATEWAY_SECRET=NEW_GATEWAY_KEY`) and `OLD` is in `*_PREV` (`ZDB_RAFT_SECRET_PREV=OLD_RAFT_KEY`, `ZDB_GATEWAY_SECRET_PREV=OLD_GATEWAY_KEY`).
   - Perform a rolling restart of **Core** replicas one pod at a time (waiting for `/readyz` and Raft leader health after each pod).
   - *Why this is safe*: every peer already accepts `NEW` (from Phase 1) and restarted peers still accept `OLD` via `*_PREV` (from Phase 2), so every Raft link stays bidirectional throughout the rollout with zero one-way peer links.
3. **Phase 3 — Roll Stateless Gateways to `NEW`**:
   - Update stateless **Gateway** replicas to `ZDB_GATEWAY_SECRET=NEW_GATEWAY_KEY` (or `--gateway-secret-file`) and roll Gateway pods. Because all Core nodes already accept `NEW`, Gateways switch cleanly without dropping Core RPC traffic.
   - Verify `/readyz` and replication metrics across all Core replicas and Gateways.
4. **Phase 4 — Revoke `OLD` (`*_PREV`)**:
   - Remove `ZDB_RAFT_SECRET_PREV` and `ZDB_GATEWAY_SECRET_PREV` (and their `*_FILE` flags or Secret keys) from Core/Raft nodes so only `NEW` remains, then perform one final rolling restart of Core pods so the retired `OLD` keys are no longer accepted anywhere in the cluster.

---

## 5. Backup & Restore Durability & Crash-Recovery Walkthrough

`zdb-server restore` is engineered so a crash, I/O error, tampered archive, or power loss never leaves the live `--data-dir` half-written or corrupted:

### 5.1 Verification & Staging Phase (Before Touching Target)
1. **Descriptor & Archive Integrity**: Downloads `backup_meta.bin` into memory, verifies its HMAC-SHA256 tag in constant time when `ZDB_ARCHIVE_SIGNING_KEY` is configured (and fails closed if an HMAC-signed backup is restored without a key), validates safe relative filenames, and enforces total byte budgets.
2. **Isolated Staging & PITR Replay**: Streams every SSTable and WAL segment into an isolated staging directory (`<target>.restore_staging.*` on the same filesystem), verifying per-file **SHA-256** checksums and (when `--target-time` / `--target-seq` is used) verifying archived WAL manifest & segment HMAC-SHA256 signatures before replaying committed mutations.
3. **Epoch Bump & Pre-Cutover `fsync`**: Atomically increments `database_epoch` in metadata family `0x05`, removes any stale `wal_durable.meta`, and calls `fsync` on `sst/`, `wal/`, and the staging root directory. Any `fsync` or I/O error propagates immediately and aborts restore without modifying `<target>`.

### 5.2 Atomic Cutover: Same-Filesystem Swap vs. Mountpoint Fallback
- **Same-Filesystem Atomic Swap (Default)**:
  1. Renames existing `<target>` → `<target>.restore_prev.<ts>_<rand>` and `fsync`s the parent directory.
  2. Renames `<staging>` → `<target>` and `fsync`s the parent directory (if this rename fails, `<target>.restore_prev.*` is immediately renamed back to `<target>` and parent-`fsync`ed).
  3. Deletes `<target>.restore_prev.<ts>_<rand>` **only after** the parent directory `fsync` has durably committed `<target>`.
- **Mountpoint / Cross-Device Fallback (`replaceDirInPlace`)**:
  - When `<target>` is a dedicated filesystem mountpoint (e.g., a Kubernetes PVC mounted directly at `/var/lib/zdb`) and renaming `<target>` itself returns `EBUSY` / `EXDEV` / `EACCES`:
    1. Copies/moves all verified staged files into `<target>/.restore_staging.<ts>_<rand>` and `fsync`s it **before** touching any live file.
    2. Moves all existing entries inside `<target>` into `<target>/.restore_prev.<ts>_<rand>` (same-filesystem atomic renames).
    3. Moves all staged entries from `.restore_staging` into `<target>` (rolling back every moved entry from `.restore_prev` on any failure).
    4. `fsync`s `<target>` and removes `.restore_prev` and `.restore_staging` **only after** the commit `fsync` succeeds.
- **`fsync` Error Propagation**: Durability barriers on SSTable files, WAL files, staging subdirectories, and parent/target directories propagate errors upward instead of silently continuing — ensuring restore only reports success once data is crash-durable on disk.

### 5.3 Crash-Recovery Operator Procedure (Power Loss Mid-Restore)
If the host loses power or the restore process is `SIGKILL`ed mid-cutover:

1. **Keep `zdb-server` stopped** while inspecting the data directory and its parent directory (`ls -la "$(dirname "$DATA_DIR")" "$DATA_DIR"`).
2. **Identify the exact cutover state**:
   - **Case A — `<target>` exists AND `<target>.restore_prev.*` exists** (crash after rename completed, before cleanup): `<target>` already holds the fully verified restored dataset with bumped `database_epoch`. Verify `MANIFEST` exists inside `<target>`, archive or remove `<target>.restore_prev.*`, and start `zdb-server`.
   - **Case B — `<target>` is missing AND `<target>.restore_prev.*` exists** (crash in the narrow window between moving old `<target>` and renaming `<staging>`): either rename `<staging>` → `<target>` (if staging completed) or restore original state via `mv <target>.restore_prev.* <target>` and re-run `zdb-server restore`.
   - **Case C — Mountpoint fallback crashed leaving `<target>/.restore_prev.*` or `<target>/.restore_staging.*`**: do not start `zdb-server` against a partially swapped directory. Move any remaining `.restore_prev.*` contents back or re-run `zdb-server restore "$BACKUP_ID" --data-dir "$DATA_DIR"` (restore is idempotent against the immutable archive).
3. **Recommended zero-risk path**: Whenever disk space permits, restore into a **fresh isolated directory** (`--data-dir /var/lib/zdb-restored`), run a read-only sanity check against the restored node, and cut over traffic once verified.

---

## 6. Local-Only Verification Instructions (No Live Cloud)

### 6.1 Native Zig Verification (Always Available on Host)

Verify Zig toolchain (`0.17.1`) and run the server build plus local Gateway/Core, archive `database_epoch`, and Raft cluster tests:

```bash
zig version
zig build server

# Online indexing, GC, full-text (`index_gc_fulltext_test`), and S3/GCS backup/restore & PITR (`archive_pitr_test`)
zig build test-ops

# Authentication, RLS, and Gateway/Core cluster security tests
zig build test-security

# HTTP/WS server, Gateway <-> Core integration, and end-to-end server tests
zig build test-server

# Single-Group Raft DST partitions/failover + local cluster_single_raft smoke test
zig build test-raft

# Multi-Raft dynamic routing, partition splits, bucketing, scatter-gather + cluster_multi_raft smoke test
zig build test-multiraft

# Cross-platform FFI targets & 12-workload smoke benchmark
zig build c-abi
zig build napi
zig build wasm
zig build bench -- --smoke
```

### 6.2 Local Two-Process Gateway <-> Core + Archive Test (Without Docker)

You can run the stateless Gateway and stateful Core directly as two local processes against a local filesystem/HTTP object store emulator:

```bash
# Terminal 1: Start Stateful Core on localhost:9090 (Admin/Metrics on localhost:8081)
./zig-out/bin/zdb-server \
  --mode=core \
  --data-dir=/tmp/zdb-local-core \
  --listen=127.0.0.1:8081 \
  --core-rpc-listen=127.0.0.1:9090

# Terminal 2: Start Stateless Gateway bound to loopback localhost:8080 pointing to localhost Core
# (Use ZDB_HTTP_ADDR=127.0.0.1:8080 rather than bare PORT=8080, which binds 0.0.0.0)
ZDB_HTTP_ADDR=127.0.0.1:8080 ZDB_CORE_ENDPOINTS=127.0.0.1:9090 \
  ./zig-out/bin/zdb-server --mode=gateway

# Terminal 3: Verify health and metrics locally
curl -fsS http://127.0.0.1:8081/healthz
curl -fsS http://127.0.0.1:8080/healthz
curl -fsS http://127.0.0.1:8081/metrics
```

> **Core RPC encryption note**: Omitting `ZDB_GATEWAY_SECRET` allows plaintext Core RPC on local loopback in development only. For any non-loopback or production deployment, set a strong `ZDB_GATEWAY_SECRET` (≥ 32 bytes) on both Core and Gateway to enforce `ZDB-ENC2` X25519 + ChaCha20-Poly1305 AEAD encryption.

### 6.3 Local Containerized Verification (When Docker Engine Is Installed Locally)

`deploy/docker-compose.yml` requires `MINIO_ROOT_USER`, `MINIO_ROOT_PASSWORD`, `ZDB_GATEWAY_SECRET`, and `ZDB_JWT_HS256_SECRET` (plus `ZDB_RAFT_SECRET` for `--profile raft`) to be exported before interpolation (`config` or `up`) — zero hardcoded signing credentials are embedded in Compose defaults. Exposed host ports by profile:

| Service / Profile | Host Port | Target |
| :--- | :--- | :--- |
| `zdb-gateway` (default) | `:8080` | Stateless HTTP/WS Gateway (`http://127.0.0.1:8080`) |
| `zdb-core` (default) | `:8081` | Stateful Core admin/health/metrics (`http://127.0.0.1:8081`) |
| `zdb-single-node` (`--profile single-node`) | `:8082` | Unified Single-Node server (`http://127.0.0.1:8082`) |
| `zdb-gateway-raft` (`--profile raft`) | `:8088` | Stateless Gateway in front of 3-node Raft Core (`:18081`, `:18082`, `:18083`) |
| `archive-emulator` (MinIO) | `127.0.0.1:9000` / `:9001` | Local S3-compatible emulator API & web console |

> **Archive emulator, profile & dev-secret notes**:
> - **Profiles**: Passing `--profile single-node` or `--profile raft` to `docker compose` **adds** those profiled services alongside the unprofiled default services (`zdb-core`, `zdb-gateway`, `archive-emulator`).
> - **Gateway `:8080` Auth & Explicit Secrets**: `deploy/docker-compose.yml` fails closed unless you explicitly export `ZDB_GATEWAY_SECRET`, `ZDB_JWT_HS256_SECRET`, and (for `--profile raft`) `ZDB_RAFT_SECRET` (each ≥ 32 bytes), while the default split Compose profile intentionally omits `ZDB_JWT_HS256_SECRET` from `zdb-gateway` and `zdb-gateway-raft` (enforcing `UnsafeGatewayHs256`). Consequently, authenticated client requests through Gateway `:8080` require setting `ZDB_JWKS_URL` (pointing to an asymmetric `RS256`/`ES256`/`EdDSA` JWKS endpoint); for quick local HS256 testing with `zdb dev-token`, use `--profile single-node` (`:8082`) — or explicitly set `ZDB_UNSAFE_GATEWAY_HS256=true` alongside `ZDB_JWT_HS256_SECRET` for local dev only. Restrict published ports before any non-local exposure.
> - **Archive emulator**: MinIO in Docker Compose creates the `zdb-backups` bucket on boot and wires `ZDB_ARCHIVE_ACCESS_KEY_ID` / `ZDB_ARCHIVE_SECRET_ACCESS_KEY` from `MINIO_ROOT_USER` / `MINIO_ROOT_PASSWORD`. ZDB natively signs S3/R2/MinIO/GCS requests with pure-Zig AWS SigV4 (`server/archive/sigv4.zig`) whenever access keys are configured (and also supports bearer token auth via `ZDB_ARCHIVE_BEARER_TOKEN`). For filesystem-only local backup and PITR testing without containers, pass a local directory directly via `--archive-endpoint ./archive`.

Run **only** against a local Docker daemon — never push to or provision live cloud clusters:

```bash
# Export mandatory archive-emulator credentials & random 32-byte signing secrets before running Compose
export MINIO_ROOT_USER=zdbadmin
export MINIO_ROOT_PASSWORD="$(openssl rand -hex 16)"
export ZDB_GATEWAY_SECRET="$(openssl rand -hex 32)"
export ZDB_JWT_HS256_SECRET="$(openssl rand -hex 32)"
export ZDB_RAFT_SECRET="$(openssl rand -hex 32)" # required for --profile raft

# Validate Compose syntax without starting containers
docker compose -f deploy/docker-compose.yml config

# Build & run default Core (:8081) + Gateway (:8080) + local MinIO emulator (:9000)
docker compose -f deploy/docker-compose.yml up --build -d
curl -fsS http://127.0.0.1:8081/healthz
curl -fsS http://127.0.0.1:8080/healthz
docker compose -f deploy/docker-compose.yml down

# Optional: unified single-node profile (:8082)
docker compose -f deploy/docker-compose.yml --profile single-node up --build -d
curl -fsS http://127.0.0.1:8082/healthz
docker compose -f deploy/docker-compose.yml --profile single-node down

# Optional: 3-node local Raft HA profile (Gateway on :8088, Core nodes on :18081-:18083)
docker compose -f deploy/docker-compose.yml --profile raft up --build -d
curl -fsS http://127.0.0.1:8088/healthz
docker compose -f deploy/docker-compose.yml --profile raft down
```

> **Warning (destructive volume removal)**: Adding `-v` (`docker compose down -v`) permanently deletes all named Docker volumes (`zdb-core-data`, `zdb-single-data`, `zdb-raft-1..3`, `zdb-archive-data`). Only pass `-v` when you explicitly want to wipe all local persisted state.

### 6.4 Declarative Manifest Validation (Offline / Dry-Run Only)

Validate Kubernetes and Cloud Run YAML manifests strictly offline (no cluster connection):

```bash
# With kubectl installed (offline client-side validation only):
kubectl apply --dry-run=client --validate=false -f deploy/k8s-core-statefulset.yaml
kubectl apply --dry-run=client --validate=false -f deploy/cloudrun-gateway.yaml

# Pure Python structural check (works on minimal hosts without Docker/kubectl):
python3 -c '
import pathlib
for p in sorted(pathlib.Path("deploy").glob("*.y*ml")):
    txt = p.read_text()
    assert "\t" not in txt, f"tab found in {p}"
    print(f"OK (no tabs, {len(txt.splitlines())} lines): {p}")
'
```
