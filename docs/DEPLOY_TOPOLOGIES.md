# ZDB Deployment Topologies & Local Verification Guide (`DEPLOY_TOPOLOGIES.md`)

**Status**: Canonical (Jalon 3–5)  
**Scope**: All five ZDB deployment topologies from `architecture_plan.md` Section 9, stateless Gateway/Core separation, S3/GCS-compatible backup/restore (`database_epoch`), declarative manifests under `deploy/`, and **local-only** verification procedures.

> **R5 Constraint (Zero Live Cloud Provisioning)**: All container images, Docker Compose profiles, Kubernetes StatefulSet manifests, and Knative/Cloud Run service manifests in `deploy/` are **declarative definitions only**. All runtime verification executes locally via Zig test suites, multi-process localhost topologies, deterministic simulation testing (DST), or local container/emulator endpoints (`ZDB_ARCHIVE_ENDPOINT`). Never provision live GCP, AWS, or external cloud resources.

---

## 1. Deployment Modes Overview (`architecture_plan.md` §9)

| Mode | Topology | Primary Durability | Use Case | Declarative Artifacts |
| :--- | :--- | :--- | :--- | :--- |
| **1. Embedded (SQLite-like)** | In-process library (`core/`, `libzdb`, `zdb_napi.node`, `zdb_wasm.wasm`) | Local directory WAL + LSM (or OPFS/IDB cache in browser) | Local dev, desktop/mobile apps, CLI tools, embedded services | `build.zig` (`c-abi`, `napi`, `wasm`), `sdks/{typescript,swift,kotlin}` |
| **2. Single-Node Server** | Unified `zdb-server --mode=single-node` (Gateway + Core + LSM) | Local NVMe / Persistent Volume WAL + LSM | 90% of production workloads (tens of thousands of ops/sec) | `deploy/Dockerfile.core`, `deploy/docker-compose.yml` (`--profile single-node`) |
| **3. HA Single-Raft + Stateless Gateway** | 3–5 `zdb-core` Raft replicas + N stateless `zdb-gateway` instances | Single-Group Raft quorum + WAL/LSM | Zone fault tolerance, automatic leader failover, massive WS fan-out | `deploy/Dockerfile.core`, `deploy/Dockerfile.gateway`, `deploy/docker-compose.yml` (`--profile raft`), `deploy/k8s-core-statefulset.yaml`, `deploy/cloudrun-gateway.yaml` |
| **4. Scale-Out (Multi-Raft)** | Multiple per-partition Raft groups + dynamic Gateway routing | Per-partition Raft quorums + WAL/LSM | Sustained high write throughput, multi-TB datasets, hotspot bucketing | `core/consensus/{multi_raft,partition_router,partition_migrator}.zig`, `server/cluster_multi_raft.zig` |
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
   ├── Node 0 (Leader)   ◀── Raft (:9100) ──▶ Node 1 (Follower)
   │                                      └──▶ Node 2 (Follower)
   └── /var/lib/zdb (Persistent Disk) ──▶ Archive Emulator (:9000)
```

Key architectural invariants:
1. **Deterministic State Machine**: `revision`, `generation`, `ChangeEvent` (`0x03`), `MutationReceipt` (`0x04`), and `security_version` are assigned **inside Raft `apply()`** so leader and followers produce bit-identical state.
2. **Gap-Free Snapshot Transfer**: `InstallSnapshot` transfers all five key families (`0x01..0x05`, including retained `ChangeJournal`, `MutationReceipts`, `gc_floor_revision`, and `security_version`) so leader failover preserves idempotency and subscription replay.
3. **Linearizable vs. Follower Reads**: `ReadIndex` provides linearizable reads; `follower_reads` enforce both bounded replication staleness and the cluster `security_version` watermark, automatically falling back to leader `ReadIndex` after any ACL revocation.
4. **Stateless Gateway Lifecycle (`deploy/cloudrun-gateway.yaml`)**:
   - Configured with `timeoutSeconds: 3600` (Cloud Run 60-minute WebSocket ceiling) and `containerConcurrency: 1000`.
   - Clients reconnect transparently using `Cursor { database_epoch, partition_id, revision, query_hash, security_version }` (`sdks/` resumable reconnection sequence: refresh JWT -> flush idempotent outbox -> reconcile ACKs -> pull deltas from `Cursor`).
   - Gateways enforce per-connection/per-tenant quotas (`ZDB_WS_MAX_PENDING_BYTES`, `ZDB_WS_MAX_SUBS_PER_CONN`) and emit `FORCE_RESYNC` cleanly for slow consumers without OOM.

---

### Mode 4: Scale-Out (Multi-Raft)

Scales write throughput and storage horizontally beyond a single Raft group:

1. **Per-Partition Raft Groups**: Each `partition_id` is owned by an independent Raft group (`core/consensus/multi_raft.zig`).
2. **Hotspot Bucketing**: High-volume collections (e.g., `/orgs/$orgId/messages/$messageId`) distribute across `N` sub-partitions deterministically via FNV-1a 64-bit `bucket(id, N)` (`{orgId}#b{bucket}`).
3. **Dynamic Gateway Routing**: Gateways cache `partition_id -> leader_endpoint` (`partition_router.zig`) and immediately refresh on `NOT_LEADER`, `PARTITION_MOVED`, or `PARTITION_SPLIT` responses.
4. **Live Partition Split & Migration**: `partition_migrator.zig` splits hot partitions and transfers ownership cleanly, returning `PARTITION_MOVED` / `PARTITION_SPLIT` resync signals to clients holding multi-partition `Cursor` maps.
5. **Bounded Cross-Partition Queries**: Wildcards and cross-partition queries execute bounded scatter-gather with K-way merge-sort (`core/query/scatter_gather.zig`) and async global secondary indexes/aggregations (`core/partition/global_index.zig`), while single-partition OCC transactions enforce `CROSS_PARTITION_TX_NOT_SUPPORTED` across partitions.

---

### Mode 5: Backup/Restore (`database_epoch`) & `SegmentStore` Extension

Per `SPEC.md` §1.2 Rule 7, **primary durability is always local WAL/LSM or Raft quorum**, never S3/GCS ahead of local/Raft commit. Object storage (`ZDB_ARCHIVE_ENDPOINT`) is used strictly for consistent backups, MVCC snapshots, and WAL/ChangeJournal archiving:

1. **Consistent Checkpoint Export**: `server/archive/backup_restore.zig` pins an MVCC snapshot at `revision` `R`, reads immutable SSTables and `Manifest` via `SegmentStore`, and uploads segments + metadata to the S3/GCS-compatible endpoint (`server/archive/local_object_store.zig` or local MinIO container).
2. **Restore & `database_epoch` Bump**: Restoring from backup atomically increments `database_epoch` in metadata family `0x05`.
3. **Client Resync Safety**: Any offline or reconnecting client presenting a `Cursor` with an older `database_epoch` (e.g., after a backup restore rolls back `revision`) is immediately rejected with a resync signal so the client discards stale cached state and reloads a clean snapshot.
4. **Optional Future Extensions**: The split `Manifest` / `SegmentStore` boundary cleanly enables an optional future SlateDB-style primary object-storage profile and optional cross-partition 2PC without altering the canonical `Value` or `storage_codec` contracts.

---

## 3. Ports, Environment Variables & Endpoints

### Standard Ports

| Port | Protocol | Modes | Purpose |
| :--- | :--- | :--- | :--- |
| `8080` | HTTP / WebSocket | `single-node`, `gateway`, `core` | Client HTTP+WS (`single-node`, `gateway`); Admin `/healthz`, `/readyz`, `/metrics` (`core`) |
| `9090` | Binary Core RPC | `core` | Internal stateless Gateway <-> stateful Core framing (`server/core_rpc.zig`) |
| `9100` | Binary Raft RPC | `core` (Raft) | Peer `AppendEntries` / `RequestVote` / `InstallSnapshot` transport |
| `9000` | HTTP (S3/GCS) | `archive-emulator` | Local S3/GCS-compatible backup/archive emulator (`ZDB_ARCHIVE_ENDPOINT`) |

### Key Environment Variables

| Variable | Default | Mode | Description |
| :--- | :--- | :--- | :--- |
| `PORT` | `8080` | All | HTTP/WS bind port (injected automatically by Cloud Run) |
| `ZDB_MODE` | `core` | All | Operating mode: `single-node`, `core`, or `gateway` |
| `ZDB_DATA_DIR` | `/var/lib/zdb` | `core`, `single-node` | Persistent WAL/LSM/Manifest directory |
| `ZDB_CORE_RPC_ADDR` | `0.0.0.0:9090` | `core` | Internal Core binary RPC listen address |
| `ZDB_CORE_ENDPOINTS` | `zdb-core:9090` | `gateway` | Comma-separated Core RPC endpoints |
| `ZDB_RAFT_ENABLED` | `false` | `core` | Enable Single/Multi-Raft consensus |
| `ZDB_RAFT_NODE_ID` | `0` | `core` | Unique Raft node ID |
| `ZDB_RAFT_PEERS` | `""` | `core` | Peer map (`id=host:9100,...`) |
| `ZDB_ARCHIVE_ENDPOINT` | `""` | `core`, `single-node` | Local S3/GCS emulator URL (e.g., `http://archive-emulator:9000`) |
| `ZDB_ARCHIVE_BUCKET` | `zdb-backups` | `core`, `single-node` | Target bucket name on the archive endpoint |
| `ZDB_ARCHIVE_PATH_STYLE` | `true` | `core`, `single-node` | Force path-style S3 requests for local emulators |
| `ZDB_JWT_ISSUER` | `""` | `gateway`, `single-node` | Expected JWT `iss` claim (RFC 8725) |
| `ZDB_JWT_AUDIENCE` | `""` | `gateway`, `single-node` | Expected JWT `aud` claim |
| `ZDB_JWKS_URL` | `""` | `gateway`, `single-node` | OIDC JWKS endpoint for key rotation (`kid` cache) |
| `ZDB_WS_IDLE_TIMEOUT_SEC` | `3600` | `gateway`, `single-node` | Max WebSocket idle/connection lifetime |
| `ZDB_WS_MAX_PENDING_BYTES` | `1048576` | `gateway`, `single-node` | Per-connection outbound queue cap before `FORCE_RESYNC` |
| `ZDB_WS_MAX_SUBS_PER_CONN` | `256` | `gateway`, `single-node` | Per-connection active subscription cap |

### Health & Prometheus Observability Endpoints

- `GET /healthz`: Liveness probe (`200 OK` when event loop and HTTP server are responsive).
- `GET /readyz`: Readiness probe (`200 OK` when LSM/WAL recovery is complete and Raft leader/quorum is reachable).
- `GET /metrics`: Prometheus text exposition exporting the 15 required engine metrics (`SPEC.md` §4.2):
  `commit_latency_p50`, `commit_latency_p95`, `commit_latency_p99`, `commit_latency_p999`, `write_amplification`, `index_entries_per_write`, `records_scanned_per_result`, `subscription_candidates_per_write`, `subscription_fanout`, `changefeed_lag`, `pending_socket_bytes`, `offline_replay_latency`, `transaction_conflict_rate`, `cache_hit_ratio`, `storage_bytes_per_record`.

---

## 4. Local-Only Verification Instructions (No Live Cloud)

### 4.1 Native Zig Verification (Always Available on Host)

Verify Zig toolchain (`0.17.1`) and run the server build plus local Gateway/Core, archive `database_epoch`, and Raft cluster tests:

```bash
zig version
zig build server

# Jalon 3: Online indexing, GC, full-text, local S3/GCS backup/restore (database_epoch bump),
#          and end-to-end two-process localhost Gateway <-> Core integration
zig build test-jalon3

# Jalon 4: Single-Group Raft DST partitions/failover + local cluster_single_raft smoke test
zig build test-jalon4

# Jalon 5: Multi-Raft dynamic routing, partition splits, bucketing, scatter-gather + cluster_multi_raft smoke test
zig build test-jalon5

# Cross-platform FFI targets & 12-workload smoke benchmark
zig build c-abi
zig build napi
zig build wasm
zig build bench -- --smoke
```

### 4.2 Local Two-Process Gateway <-> Core + Archive Test (Without Docker)

You can run the stateless Gateway and stateful Core directly as two local processes against a local filesystem/HTTP object store emulator:

```bash
# Terminal 1: Start Stateful Core on localhost:9090 (Admin/Metrics on localhost:8081)
./zig-out/bin/zdb-server \
  --mode=core \
  --data-dir=/tmp/zdb-local-core \
  --listen=127.0.0.1:8081 \
  --core-rpc-listen=127.0.0.1:9090

# Terminal 2: Start Stateless Gateway on localhost:8080 pointing to localhost Core
PORT=8080 ZDB_CORE_ENDPOINTS=127.0.0.1:9090 \
  ./zig-out/bin/zdb-server --mode=gateway

# Terminal 3: Verify health and metrics locally
curl -fsS http://127.0.0.1:8081/healthz
curl -fsS http://127.0.0.1:8080/healthz
curl -fsS http://127.0.0.1:8081/metrics
```

### 4.3 Local Containerized Verification (When Docker Engine Is Installed Locally)

Run **only** against local Docker daemon — never push to or provision live cloud clusters:

```bash
# Validate Compose syntax without starting containers
docker compose -f deploy/docker-compose.yml config

# Build & run default Core + Gateway + local MinIO S3 emulator
docker compose -f deploy/docker-compose.yml up --build -d
curl -fsS http://127.0.0.1:8081/healthz
curl -fsS http://127.0.0.1:8080/healthz
docker compose -f deploy/docker-compose.yml down -v

# Optional: 3-node local Raft HA profile
docker compose -f deploy/docker-compose.yml --profile raft up --build -d
curl -fsS http://127.0.0.1:8088/healthz
docker compose -f deploy/docker-compose.yml --profile raft down -v
```

### 4.4 Declarative Manifest Validation (Offline / Dry-Run Only)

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
