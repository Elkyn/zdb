# Changelog

All notable changes to ZDB are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security
- **Strict ZDB Studio CSP**: Externalized embedded Studio assets to `/studio.js` and `/studio.css` and enforced `Content-Security-Policy: script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'` alongside `X-Frame-Options: DENY` and `X-Content-Type-Options: nosniff`.
- **Admin Endpoint Auth**: Enforced admin-only bearer JWT authorization on `/admin/schema` and `/admin/rls/simulate` endpoints.
- **Browser Origin Policy**: Allowed reverse-proxied TLS `https://<Host>` origins alongside same-host `http://<Host>`, added explicit cross-origin SPA allowlisting via `--allowed-origins` / `ZDB_ALLOWED_ORIGINS`, and rejected wildcard `*` origins.
- **Secret-File Loading & Secret Hygiene**: Added `--jwt-hs256-secret-file`, `--gateway-secret-file`, `--gateway-secret-prev-file`, `--raft-secret-file`, `--raft-secret-prev-file`, `--cluster-secret-file`, and `--archive-signing-key-file` (plus matching `ZDB_*_FILE` environment variables and `zdb-server restore --signing-key-file` / `--archive-signing-key-file`), zeroed secret buffers on shutdown via `std.crypto.secureZero`, rejected weak HS256 secrets (`< 32` bytes), and unified fail-closed `/metrics` auth (`ZDB_METRICS_REQUIRE_AUTH`).
- **Principal-Scoped Idempotency Receipts**: Isolated mutation idempotency receipts per authenticated principal `sub` with backwards-compatible legacy receipt upgrade fallback for pre-upgrade datasets (anonymous `--dev` callers share the anonymous namespace).
- **WAL PITR HMAC-SHA256 Authentication**: Extended optional HMAC-SHA256 archive signing (`ZDB_ARCHIVE_SIGNING_KEY`) beyond `backup_meta.bin` to archived WAL manifests and segments, and propagated `fsync` durability errors during restore staging and atomic cutover.
- **`ZDB-ENC2` Peer Identity & Helm Rotation**: Validated expected `peer_node_id` during `ZDB-ENC2` cluster handshakes and wired `secrets.gatewaySecretPrevKey` / `secrets.raftSecretPrevKey` (`optional: true`) into the Helm StatefulSet chart for rolling key rotation.

### Changed
- **Storage & Hot-Path Performance**: Added backwards-compatible versioned SSTable Bloom filter v2 (preserving full `v1` read support on upgrade) alongside compaction, query executor, and Gateway/HTTP-WS hot-path performance improvements.
- **Deployment, Docs & Release CI**:
  - Added a `verify` release gate (`zig build test-security`, `zig build test-server`, `node scripts/build_docs.mjs --check`) to `.github/workflows/release.yml` prior to binary and Docker builds.
  - Updated `deploy/Caddyfile.example` to proxy `/studio.js`, `/studio.css`, and `/admin/*` alongside `/studio` and updated `/metrics` auth comments.
  - Updated `docs/DEPLOY_TOPOLOGIES.md` (`backup_meta.bin`, Browser Origin Policy, rolling key-rotation flags, crash-recovery walkthrough), `SECURITY.md` threat model clarifications, and Helm rolling key-rotation commands.
  - Clarified real-time subscription class taxonomy (`Class A`: `exact_path` & `direct_collection`, `Class B`: filtered/sorted `ORDER BY ... LIMIT K` top-K live views, `Class C`: `count_only` / aggregations).

### Fixed
- **SDKs & Wire Compatibility**: Hardened TypeScript, React, Swift, and Kotlin wire codecs, WASM `initAuto`, Gateway `/v1/ws` routing, and npm `.d.ts` declaration packaging; updated `README.md` quickstart cleanup to `await unsubscribe();`.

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
- Class A (`exact_path`), Class B (`direct_collection`), and Class C (`ORDER BY ... LIMIT K`) real-time subscriptions with cursor-based resume, automatic delta catch-up, revocation handling, and bounded backpressure (`FORCE_RESYNC`).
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
