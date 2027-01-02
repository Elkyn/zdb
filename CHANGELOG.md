# Changelog

Release notes for Hemefox.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Indexes and restore

- Direct full-text and vector searches return `IndexNotFound` when the requested image has not been loaded. A loaded index with no matches still returns an empty result.
- Index validation with `repair=false` leaves full-text and vector images untouched and reports `ValidationMismatch` on revision or definition drift.
- Snapshot installation checks access policies and partition assignments before replacing records. Moves and splits preserve stored geographic index layouts.
- New geographic indexes accept up to eight equality fields followed by an ascending point field. Levels must be in the range 1–30. Existing catalog entries remain readable and droppable.
- Restore returns HTTP 404 with `wal_not_found` for missing WAL history and HTTP 400 with `target_not_reached` when the available log ends before the requested sequence or time. The CLI includes the error code in its log.

### Breaking & Operator-Visible Changes
- **Query Complexity Limits**: Enforced bounded query complexity limits across wire frames, HTTP JSON, and the query planner (`max_query_filters = 64`, `max_query_order_by = 16`, `max_query_or_groups = 16`, `max_query_includes = 16`, `max_query_projections = 64`, `max_query_projection_bytes = 4096`).
- **C-ABI Status Return Width (`ZdbStatus`)**: Changed C-ABI status-returning functions from `u16` to 32-bit `c_int` (`ZdbStatus`) matching `ffi/include/zdb.h`; native C, Swift, and Kotlin consumers should rebuild against updated headers and libraries.
- **OCC Journal Scan Caps**: Bounded optimistic concurrency control (OCC) conflict journal scans to `4,096` events / `4 MiB`, returning `TX_CONFLICT` safely when exceeded instead of performing unbounded scans.
- **Hardened Auth, Admin & Studio Endpoints**:
  - Enforced HS256 JWT secret minimum length (`>= 32` bytes outside `--dev`) and fail-closed rejection of symmetric `ZDB_JWT_HS256_SECRET` in `--mode=gateway` (`error.UnsafeGatewayHs256`, requiring asymmetric `--jwks-url` `RS256`/`ES256`/`EdDSA` in split Gateway/Core topologies; `--unsafe-gateway-hs256` / `ZDB_UNSAFE_GATEWAY_HS256` dev/testing opt-in).
  - Rejected JWKS RSA keys `< 2048` bits and remote symmetric `oct` JWKS keys.
  - Enforced admin-only bearer JWT authorization on `GET /admin/schema` and `POST /admin/rls/simulate`.
  - Externalized embedded ZDB Studio assets to `/studio.js` and `/studio.css` (reverse proxies exposing `/studio` must also forward `/studio.js` and `/studio.css`; see `deploy/Caddyfile.example`).
- **Storage Upgrade Note (Bloom v1/v2)**: `v0.1.0` SSTables remain 100% readable via versioned Bloom v1/v2 (`v2_hash_flag`); data directories created by pre-release development commit `a6d139e` must be rebuilt or restored from backup.

### Security
- **Class C Payload Stripping**: Class C `count_only` invalidations no longer carry full document payloads, eliminating a memory quota bypass on count-only subscriptions.
- **`handleAuthReq` OOM Double-Free Fix**: Fixed a potential out-of-memory double-free in `handleAuthReq`.
- **Realtime `auth_generation` Revocation Fence**: Added a monotonic `auth_generation` revocation fence for real-time subscriptions so stale deltas from prior auth generations cannot bypass revocation.
- **Atomic JWKS Loading**: Hardened `JwksFetcher` to load key sets atomically while skipping individual malformed or weak keys (`< 2048`-bit RSA, remote `oct`) instead of aborting valid key rotation.
- **Pre-Auth RLS Checks on Index & Range Reads**: Enforced pre-authorization Row-Level Security (RLS) checks on secondary-index and primary range reads.
- **Cross-Instance Shared Offline Persistence Identity Binding (`@zdb/sdk`)**: Bound shared offline persistence adapters to caller identity via `ownerIdentityKey` and persisted-owner verification to prevent cross-user cache/outbox leakage across shared browser or device storage.
- **Fulltext `all_terms` Linear `O(N)` Intersection & Churn Reclamation**: Replaced quadratic posting-list intersection and quadratic document-update token diffing with linear `O(N)` hash-set operations, and immediately pruned empty posting sets and dead token keys on document updates/deletions to prevent unbounded vocabulary-churn memory retention.
- **Per-Image OCC Conflict RLS Masking**: Evaluated secondary-index OCC range-conflict checks strictly against row images (`before_indexed_fields` / `after_or_delta`) that pass the caller's `canList` check, preventing conflict-probe disclosure across private↔public transitions.
- **Bounded Partition Metadata Cache, Non-Dev Core RPC Auth & Private Revision Masking**: Capped `PartitionMetaCache` (`4,096` partitions, `<= 256`-byte IDs) and `sync_pull` `partition_id` length (`<= 256` bytes), restricted bare Gateway-authored `AuthContext` RPC fallback strictly to `--dev` on loopback, and masked partition `snapshot_revision` / `gc_floor` on statically denied queries, empty authenticated exact-gets, and empty unauthorized `sync_pull` responses.
- **Strict ZDB Studio CSP**: Externalized embedded Studio assets to `/studio.js` and `/studio.css` and enforced `Content-Security-Policy: script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'` alongside `X-Frame-Options: DENY` and `X-Content-Type-Options: nosniff`.
- **Browser Origin Policy**: Allowed reverse-proxied TLS `https://<Host>` origins alongside same-host `http://<Host>`, added explicit cross-origin SPA allowlisting via `--allowed-origins` / `ZDB_ALLOWED_ORIGINS`, and rejected wildcard `*` origins.
- **Secret-File Loading & Secret Hygiene**: Added `--jwt-hs256-secret-file`, `--gateway-secret-file`, `--gateway-secret-prev-file`, `--raft-secret-file`, `--raft-secret-prev-file`, `--cluster-secret-file`, and `--archive-signing-key-file` (plus matching `ZDB_*_FILE` environment variables and `zdb-server restore --signing-key-file` / `--archive-signing-key-file`), zeroed secret buffers on shutdown via `std.crypto.secureZero`, and unified fail-closed `/metrics` auth (`ZDB_METRICS_REQUIRE_AUTH`).
- **Principal-Scoped Idempotency Receipts**: Isolated post-upgrade mutation idempotency receipts per authenticated principal `sub` with a safe legacy fallback strictly for pre-upgrade raw-key receipts where `request_hash == null` (anonymous `--dev` callers share the anonymous namespace).
- **WAL PITR HMAC-SHA256 Authentication**: Extended optional HMAC-SHA256 archive signing (`ZDB_ARCHIVE_SIGNING_KEY`) beyond `backup_meta.bin` to archived WAL manifests and segments, and propagated `fsync` durability errors during restore staging and atomic cutover.
- **`ZDB-ENC2` Peer Identity & 4-Phase Helm Rotation**: Validated expected `peer_node_id` during `ZDB-ENC2` cluster handshakes, wired `secrets.gatewaySecretPrevKey` / `secrets.raftSecretPrevKey` (`optional: true`) into the Helm StatefulSet chart, and corrected the rolling key-rotation runbook to the cluster-safe 4-phase order (accept `NEW` via `*_PREV` before promoting `NEW` to primary).
- **Fail-Closed Split Gateway Symmetric HS256 Rejection (`CWE-269`)**: Refused symmetric `ZDB_JWT_HS256_SECRET` in `--mode=gateway` by default (`error.UnsafeGatewayHs256` in both `ServerConfig.validate` and `GatewayServer.create`, with dev/testing opt-in `--unsafe-gateway-hs256` / `ZDB_UNSAFE_GATEWAY_HS256`), and removed `ZDB_JWT_HS256_SECRET` from Gateway services in `deploy/docker-compose.yml` so compromised stateless Gateways cannot forge Core admin JWTs.
- **Admin HTTP Query Parse-Error Leak Fix (`CWE-401/CWE-400`)**: Fixed memory leaks on handled HTTP `400` parse errors in `POST /admin/query` (`or_groups` filter arrays and `impersonate` UID/claims) and added `errdefer` cleanup for `jsonValueToModelValue` in `server/admin_http.zig`.
- **Write-Only `.increment` Error Masking**: Masked internal target-type error details on unauthorized write-only `.increment` mutations to prevent blind type-probing oracle leaks.
- **Class B Role-Downgrade View Detachment & `sameAuthIdentity` Claims Parity**: Detached Class B shared live views on auth role downgrades and extended `sameAuthIdentity` to compare non-ephemeral JWT claims so privilege changes never reuse stale cached view state.
- **Scatter-Gather Ref-Inclusion Parity (`CWE-203`)**: Normalized unauthorized or missing scatter-gather `include` references to `.not_found` so cross-partition queries do not leak target existence.
- **Core RPC Bounded Write Timeout**: Added a bounded write timeout on Core RPC outbound sends to isolate stalled Gateways without blocking Core dispatch.
- **Per-Principal Realtime Subscription Tenant Isolation (`CWE-863/CWE-770`)**: Isolated pre-auth WebSocket connections under per-connection buckets (`unauth:<id>`) and atomically rebound authenticated sessions via `rebindConnectionTenant` into principal-scoped quota buckets (`u:<uid>` / `t:<len>:<tenant>:u:<uid>`) so one authenticated user cannot exhaust another user's realtime subscription or pending-bytes quota.
- **Local Archive Symlink Containment (`CWE-61`)**: Enforced segment-by-segment `follow_symlinks = false` (`O_NOFOLLOW`) directory/file traversal and exclusive temp creation (`O_CREAT | O_EXCL`) across `local_object_store.zig` (`writeFileAtomic`, `getObject`, `getObjectToFile`, `headObject`, `deleteObject`, `listObjects`), failing closed with `error.SymlinkNotAllowed` on planted `.tmp` symlinks, target symlinks, or symlinked subdirectories.
- **Fail-Closed Docker Compose Secrets**: Removed all hardcoded default fallback values for `ZDB_GATEWAY_SECRET`, `ZDB_JWT_HS256_SECRET`, and `ZDB_RAFT_SECRET` in `deploy/docker-compose.yml` in favor of mandatory `:?` interpolation guards.
- **`include_refs` & Fulltext Resource Caps + SDK Auth Transition Locking (`143bfd2`)**: Enforced `include_refs` limits (`256` distinct canonical targets, `4 MiB` cumulative decoded bytes -> `QUERY_TOO_EXPENSIVE`, subpath aliases rejected as `.not_found`), fulltext caps (`4096`-byte query text, `256`-byte field name, `64` unique query tokens), concurrent SDK auth-transition locking across TypeScript/Swift/Kotlin, and redaction of empty metadata responses.
- **Residual-RLS Scan-Budget Isolation, Per-Principal Core RPC Queues & Unified `/readyz` Redaction (`9f8eefa`)**: Isolated per-branch `rls_filtered` counts from `authorized_scanned` (preventing OR-padding scan-budget oracles), isolated Core RPC queues per principal, hardened Class B `view_exit` handling and Kanban proxy forwarding, and unified `/readyz` minimal `{"ready":true|false}` redaction for unauthenticated callers across `single-node`, `core`, and `gateway` whenever authentication is enabled.
- **Class B Live-Query View Memory Budgets & Write-RLS-Before-`RECEIPT_EXPIRED` Ordering (`c9bda42`, `27b18c2`)**: Enforced Class B retained view memory limits (`4 MiB` per view, `16 MiB` per tenant/principal, `128 MiB` global -> `FORCE_RESYNC` with `QUERY_TOO_EXPENSIVE` / `backpressure`), failed closed by purging cached view state and keeping `security_version` un-advanced when an RLS refresh exceeds view budgets, emitted immediate `FORCE_RESYNC` (`security_revoked`) on outright RLS revocation, and evaluated write RLS before `RECEIPT_EXPIRED` across single-op mutations, transactions, and subtree deletions.
- **Hardened Helm Chart Security Context & S3 Archive Credentials**: Added pod-level `seccompProfile: RuntimeDefault` and hardened container `containerSecurityContext` (`allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`, `runAsNonRoot: true`, `capabilities.drop: [ALL]`, `seccompProfile: RuntimeDefault`, paired with a writable `/tmp` `emptyDir`) plus optional S3/GCS archive credential `secretKeyRef` injection (`ZDB_ARCHIVE_ACCESS_KEY_ID`, `ZDB_ARCHIVE_SECRET_ACCESS_KEY`, `ZDB_ARCHIVE_SESSION_TOKEN`, `ZDB_ARCHIVE_SIGNING_KEY`, `ZDB_ARCHIVE_BEARER_TOKEN`), `config.archiveRegion`, and `extraEnv`/`extraEnvFrom` in `deploy/helm/zdb`.
- **Raw Kubernetes StatefulSet Security Parity**: Aligned `deploy/k8s-core-statefulset.yaml` 1:1 with the hardened Helm chart by adding pod-level `seccompProfile: RuntimeDefault`, container-level `securityContext` (`allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`, `runAsNonRoot: true`, `capabilities.drop: [ALL]`, `seccompProfile: RuntimeDefault`), and a writable `/tmp` `emptyDir` volume/mount, guarded against drift in `scripts/build_docs.mjs --check`.
- **Network-Facing Decoder Fuzzing**: Added fuzz harnesses in `tests/security_fuzz_test.zig` exercising untrusted binary wire frames/payloads, HTTP/WebSocket/JSON parsers, JWT/JWKS parsers, and RLS lexer/parser/compiler inputs.

### Changed
- **Storage & Hot-Path Performance**: Added backwards-compatible versioned SSTable Bloom filter v2 (`v2_hash_flag`, preserving full `v1` read support on upgrade) alongside compaction, query executor (including sort-then-unique projection deduplication), and Gateway/HTTP-WS hot-path performance improvements.
- **Reproducible CI Benchmark Qualification & Regression Gate**: Added `.github/workflows/benchmark.yml` (`workflow_dispatch` with `standard`/`extended`/`quick` profiles + weekly Monday schedule) running the ReleaseFast 12-workload embedded suite and live-server E2E suite with fixed 33,840-byte O(1) bounded-memory HDR histogram latency stats (`bench/stats.zig`), Workload 11 physical compaction reclamation proof (`compact_steps >= 1`, `reclaimed_bytes > 0`), Workload 12 published compaction/stall/GC/storage metrics (`compactions`, `stalls`, `gc_sweeps`, `ssts`, `storage_bytes`, `recorder_mem_bytes`, `p99_ratio`), mandatory `--require-rss` peak RSS telemetry and W12 stall/compaction/GC qualification gate checks against `bench/baselines.json` (`scripts/check_bench_regression.mjs`), step summary tables, and `benchmark-report.txt` artifact uploads.
- **Standardized Real-Time Subscription Taxonomy**: Reconciled subscription class naming across docs and engine — `Class A` covers `exact_path` & `direct_collection`, `Class B` covers filtered/sorted `ORDER BY ... LIMIT K` top-K live views, and `Class C` covers `count_only` / aggregations (superseding the earlier `0.1.0` changelog phrasing that listed `direct_collection` as Class B and top-K as Class C).
- **Deployment, Docs & Release CI**:
  - Gated `.github/workflows/release.yml` on the full reusable `.github/workflows/ci.yml` suite (`workflow_call`) prior to cross-compiled binary and multi-arch Docker builds.
  - Updated `deploy/Caddyfile.example` to proxy `/studio.js`, `/studio.css`, and `/admin/*` alongside `/studio` and updated `/metrics` auth comments.
  - Updated `docs/SPEC_SEMANTIC_CONTRACT.md`, `docs/docs.html`, `docs/DEPLOY_TOPOLOGIES.md`, `docs/BENCHMARKS.md`, `deploy/helm/zdb/README.md`, and `SECURITY.md` with normative receipt/resource-budget contracts, unified `/readyz` & `/v1/ws` documentation, Helm S3 archive credential examples, and strengthened `scripts/build_docs.mjs --check` parity guards across both Markdown specs and HTML docs.

### Fixed
- **`admin_http.zig` OOM Double-Free Fix**: Fixed a potential out-of-memory double-free in `server/admin_http.zig`.
- **SDKs & Byte-Exact UTF-8 Codecs**:
  - Enforced byte-exact UTF-8 decoding across TypeScript (`ignoreBOM: true`), Kotlin (strict `CharsetDecoder`), and Swift (`String(decoding:as:UTF8.self)` byte-equality check preserving leading `U+FEFF` on macOS 14+).
  - Fixed Kotlin FNV-1a test constant and offline cache empty exact-read crash.
  - Hardened TypeScript, React, Swift, and Kotlin wire codecs, WASM `initAuto`, Gateway `/v1/ws` routing, and npm `.d.ts` declaration packaging; updated `README.md` quickstart cleanup to `await unsubscribe();`.

### Removed
- **Legacy `ClassAEngine`**: Retired `core/realtime/class_a.zig` (`ClassAEngine`) in favor of unified `RealtimeEngine.subscribeClassA`.

## [0.1.0] - 2026-12-28

Initial open-source release of ZDB — a local-first, real-time, single-binary database engine written in pure Zig `0.17.1`.

### Added

#### Core Engine & Storage
- Pure-Zig, zero-dependency MVCC LSM-Tree storage engine (`core/`) featuring CRC32C-checksummed WAL, MemTable, SSTables, Bloom filters, leveled compaction, and configurable block cache (`ZDB_BLOCK_CACHE_MB`).
- `PartitionEngine` with optimistic concurrency control (OCC), idempotent mutation receipts, background MVCC/tombstone garbage collection (`ZDB_GC_INTERVAL_SEC`, `ZDB_GC_RETENTION_SEC`), and 1,024-seed Deterministic Simulation Testing (DST).
- Explicit secondary indexes (`scalar`, `composite`, `array_contains`, `fulltext`) with online background index building and query cost budgets.
- Compiled V1 Row-Level Security (RLS) predicates evaluated **before `LIMIT`** with redacted non-admin `EXPLAIN` output.

#### Real-Time Protocol, Auth & Cluster Architecture
- Unified HTTP/WebSocket server (`zdb-server`) exposing `/ws` (binary WebSocket), `/v1/rpc` (HTTP RPC), `/studio`, `/healthz`, `/readyz`, and `/metrics` (Prometheus & JSON).
- Exact-path, direct-collection, and filtered/sorted `ORDER BY ... LIMIT K` real-time subscriptions *(initially described as Class A/B/C; taxonomy standardized in `[Unreleased]` above)* with cursor-based resume, automatic delta catch-up, revocation handling, and bounded backpressure (`FORCE_RESYNC`).
- Split Stateless Edge Gateway (`--mode=gateway`) and Stateful Core (`--mode=core`) deployment modes alongside `--mode=single-node`.
- Single-Group Raft and Multi-Raft consensus (`ZDB_RAFT_GROUPS`) with leader routing, shard migration, scatter-gather queries, and global index support.
- Role-separated `ZDB-ENC2` forward-secret AEAD transport (X25519 + HKDF-SHA256 + ChaCha20-Poly1305) isolating Gateway↔Core (`ZDB_GATEWAY_SECRET`) and Core↔Core Raft (`ZDB_RAFT_SECRET`) domains with zero-downtime key rotation (`*_PREV`).
- Strict RFC 8725 JWT (`HS256`, `RS256`, `ES256`, `EdDSA`) and HTTPS OIDC JWKS (`ZDB_JWKS_URL`) verification with 5-minute TTL cache and anti-DoS refresh cooldown, plus non-loopback `--dev` binding guards.

#### Backups, PITR & Operations
- Collision-resistant immutable backups with per-file SHA-256 verification and optional HMAC-SHA256 descriptor signing (`ZDB_ARCHIVE_SIGNING_KEY`).
- Point-in-Time Recovery (PITR) via archived WAL replay (`zdb-server restore --target-time` / `--target-seq`) with isolated staging-directory swap and automatic `database_epoch` increment.
- Production deployment artifacts: multi-stage Dockerfiles (`deploy/Dockerfile.core`, `deploy/Dockerfile.gateway`), Docker Compose topologies (`deploy/docker-compose.yml`), Kubernetes 3-node Raft StatefulSet (`deploy/k8s-core-statefulset.yaml`), Cloud Run Gateway manifest (`deploy/cloudrun-gateway.yaml`), Caddy HTTPS/WSS reverse proxy example (`deploy/Caddyfile.example`), starter Helm chart (`deploy/helm/zdb`), and POSIX one-line installer (`scripts/install.sh`).

#### FFI, SDKs, CLI & Studio
- Cross-platform FFI targets built from the same canonical core: C-ABI static/shared `libzdb` (`zig build c-abi`), Node-API addon `zdb_napi.node` (`zig build napi`), and `wasm32-freestanding` `zdb_wasm.wasm` (`zig build wasm`).
- Local-first offline SDKs for TypeScript (`sdks/typescript`), React 18+ (`sdks/react`), Swift (`sdks/swift`), and Kotlin (`sdks/kotlin`) with optimistic mutations, idempotent outbox replay, and pluggable storage adapters (`Memory`, `IndexedDB`, `OPFS`, `Hybrid`, Node N-API).
- Developer CLI (`cli/zdb.mjs`) for local dev launch, declarative config apply, index/schema/health inspection, Raft compaction, and backup restoration.
- Embedded **ZDB Studio** web UI served at `/studio`.

#### Documentation & Benchmarks
- Interactive GitHub Pages documentation site (`docs/`) with automated spec generation, link/anchor checks (`scripts/build_docs.mjs --check`), and live snippet verification (`docs/snippets/verify_docs.test.ts`).
- 12-workload embedded and live TCP/WebSocket E2E benchmark suite (`zdb-bench`, `zig build bench -- --smoke`).
