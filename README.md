# ZDB

**Local-first, real-time, single-binary database engine written in Zig 0.17.1** — with MVCC LSM storage, compiled Row-Level Security (RLS), reactive subscriptions, multi-node Raft/Multi-Raft replication, stateless edge Gateways, and native offline SDKs.

> **Interactive Documentation**: [`docs/index.html`](docs/index.html) (project overview) and [`docs/docs.html`](docs/docs.html) (full interactive guide, including the [dev HS256 JWT & RLS onboarding guide](docs/docs.html#security)) are the GitHub Pages site sources — preview them locally via `python3 -m http.server 8000 -d docs` or deploy via GitHub Pages.

---

## Why ZDB?

- **Single-Binary Core (Zero External Dependencies)**: Pure Zig storage engine (CRC32C WAL + MemTable + SSTables + Bloom filters + leveled compaction), query planner, RLS evaluator, real-time fan-out engine, HTTP/WebSocket server, and Raft consensus in one binary.
- **Real-Time by Construction**: Binary WebSocket subscriptions (`exact_path`, `direct_collection`, `ORDER BY ... LIMIT K` live views) with cursor-based resume, automatic delta catch-up, and bounded backpressure (`FORCE_RESYNC` before OOM).
- **Explicit, Predictable Performance**: Explicit secondary indexes (`scalar`, `composite`, `array_contains`, `fulltext`), compiled V1 RLS predicates injected **before `LIMIT`**, and deterministic simulation testing (DST) across storage, concurrency, and consensus.
- **Local-First Offline SDKs**: Shared canonical engine compiled to WebAssembly (`wasm32-freestanding`), C-ABI (`libzdb`), and Node-API (`zdb_napi.node`) powering TypeScript, React, Swift, and Kotlin clients with optimistic mutations, idempotent outbox replay, and pluggable offline persistence (`Memory`, `IndexedDB`, `OPFS`, `Hybrid`, plus Node `N-API` `libzdb` — no SQLite dependency).
- **Production Operations Built-In**: Split Core + stateless Cloud Run Gateway topology, role-separated X25519 + ChaCha20-Poly1305 AEAD inter-node transport, HTTPS OIDC JWKS with TTL caching, SHA-256 verified backups with optional HMAC-SHA256 signing (`ZDB_ARCHIVE_SIGNING_KEY`), archived-WAL PITR (`--target-time` / `--target-seq`) with `database_epoch` bumping, structured JSON logs, and built-in Studio UI.

---

## 30-Second Quickstart

### Prerequisites
- [Zig 0.17.1](https://ziglang.org/) (server, embedded engine, benchmarks, and FFI targets)
- Node.js 18+ for the CLI (`cli/zdb.mjs`)
- Node.js 22+ (with native TypeScript type-stripping or a TS-capable bundler) for the TypeScript (`sdks/typescript`) and React (`sdks/react`, React 18+) SDKs

### Build & Start in `--dev` Mode

```bash
# Build the server binary
zig build server

# Start a local dev server bound to loopback 127.0.0.1:7654
# (anonymous access, pretty logs, Studio UI, relaxed scan threshold — local development only)
./zig-out/bin/zdb-server --dev
# Or via the CLI:
node cli/zdb.mjs dev
```

> **Loopback-only `--dev` safety**: In single-node and Core modes, `zdb-server` unconditionally refuses to start with `--dev` / `--allow-anonymous-dev` on a non-loopback address unless `--unsafe-dev-bind` (`ZDB_UNSAFE_DEV_BIND=true`) is explicitly passed (configuring JWT does not bypass this guard). **Warning**: `GatewayServer` (`--mode=gateway`) has **no** anonymous-bind guard — never pass `--dev` or `--allow-anonymous-dev` to a Gateway. Production deployments must configure JWT/JWKS verification (`ZDB_JWKS_URL` or `ZDB_JWT_HS256_SECRET` — see the [Security & dev JWT guide](docs/docs.html#security)).

Open **ZDB Studio** in your browser at:

```
http://127.0.0.1:7654/studio
```

Verify health or apply a declarative config (`boundaries`, `indexes`, `rls`, `memberships`):

```bash
node cli/zdb.mjs health
node cli/zdb.mjs apply -f examples/kanban-realtime/zdb.json
node cli/zdb.mjs index list
```

---

## SDK Examples

### TypeScript (`sdks/typescript`)

```ts
import { ZdbClient } from "./sdks/typescript/src/client.ts";

interface Post {
  title: string;
  status: string;
  score: number;
}

const client = new ZdbClient({
  url: "ws://127.0.0.1:7654/ws",
  token: process.env.ZDB_TOKEN,
  // Opt-in automatic WebSocket reconnect (disabled by default; handle `resync` events in watchers)
  autoReconnect: true,
});
await client.connect();

// Write a document with an idempotent mutation receipt
await client.doc<Post>("/orgs/acme/posts/p1").set({
  title: "Hello ZDB",
  status: "open",
  score: 42,
});

// Create a fresh ZdbCollectionRef per query/watch (ZdbCollectionRef is a mutable builder)
const posts = await client
  .collection<Post>("/orgs/acme/posts")
  .where("status", "==", "open")
  .orderBy("score", "desc")
  .limit(20)
  .get();
console.log("Matched posts:", posts.length);

// Live real-time subscription on a fresh collection ref (handle `resync` when cursor/epoch resets)
const unsubscribe = await client
  .collection<Post>("/orgs/acme/posts")
  .watch((event) => {
    if (event.type === "resync") {
      console.warn("Resync requested:", event.resync?.reason);
      return;
    }
    console.log(event.type, event.deltas ?? event.snapshot);
  });

// Later, on app shutdown:
await unsubscribe();
await client.close();
```

> **SDK notes**: `autoReconnect` is `false` by default on `ZdbClient` (`autoReconnect: true` enables socket reconnection, while applications handle `event.type === "resync"` or use `OfflineZdbClient` for managed cache/outbox reconciliation). Browser offline storage supports `Memory`, `IndexedDB`, `OPFS`, and `Hybrid` adapters (plus Node `N-API` `libzdb` on server/CLI runtimes — no SQLite).

### React (`sdks/react`)

```tsx
import { ZdbProvider, useZdbQuery, useZdbMutation } from "./sdks/react/src/index.ts";

function PostBoard() {
  const { items, loading } = useZdbQuery("/orgs/acme/posts", {
    orderBy: [{ field: "score", direction: "desc" }],
    limit: 20,
    realtime: true,
  });
  const { set, patch, remove } = useZdbMutation();

  if (loading) return <p>Loading…</p>;
  return (
    <button onClick={() => set("/orgs/acme/posts/p2", { title: "New", score: 100 })}>
      Add Post ({items.length})
    </button>
  );
}

export function App({ client }) {
  return (
    <ZdbProvider client={client}>
      <PostBoard />
    </ZdbProvider>
  );
}
```

### Swift (`sdks/swift` via C-ABI `libzdb`)

```swift
import ZDB

let db = try ZdbEmbeddedEngine.open(
    dataDir: "/path/to/local_db",
    options: EmbeddedOpenOptions(allowAnonymous: true, syncWal: true)
)
defer { db.close() }

// Local embedded reads/writes & offline outbox sync share the exact same Zig core
```

### Kotlin (`sdks/kotlin` via JNI + `libzdb`)

```kotlin
import dev.zdb.ZdbEmbeddedEngine
import dev.zdb.EmbeddedOpenOptions

ZdbEmbeddedEngine.open(
    dataDir = "/path/to/local_db",
    options = EmbeddedOpenOptions(allowAnonymous = true, syncWal = true)
).use { db ->
    val abi = ZdbEmbeddedEngine.abiVersion()
    println("ZDB embedded engine ABI v$abi ready")
}
```

---

## Architecture Overview

```text
                    ┌─────────────────────────────────────────┐
                    │  SDKs (TS / React / Swift / Kotlin)     │
                    │  RAM Mirror + Offline Outbox + BinaryWS │
                    └────────────────────┬────────────────────┘
                                         │ HTTP / Binary WebSocket (/ws, /v1/rpc)
                                         ▼
                    ┌─────────────────────────────────────────┐
                    │  Stateless Edge Gateway (--mode=gateway)│
                    │  HTTPS JWKS (TTL cache) · Quotas ·      │
                    │  Leader Routing · Backpressure Queues   │
                    └────────────────────┬────────────────────┘
                                         │ ZDB-ENC2 AEAD (ZDB_GATEWAY_SECRET)
                                         ▼
        ┌────────────────────────────────────────────────────────────────┐
        │  Stateful Core Cluster (--mode=core, 3–5 Nodes)                │
        │  ┌──────────────────┐  ┌──────────────────┐  ┌──────────────┐  │
        │  │ Raft / Multi-Raft│  │ Query Planner &  │  │ Realtime     │  │
        │  │ (ZDB_RAFT_SECRET)│  │ Compiled V1 RLS  │  │ Class A/B/C  │  │
        │  └────────┬─────────┘  └────────┬─────────┘  └──────┬───────┘  │
        │           └─────────────────────┼───────────────────┘          │
        │                                 ▼                              │
        │        PartitionEngine (MVCC · OCC · Idempotency · GC)         │
        │                                 │                              │
        │        LsmEngine (CRC32C WAL · MemTable · SSTables · Bloom)    │
        └─────────────────────────────────┬──────────────────────────────┘
                                          │ SHA-256 Verified Backups & Archived WAL
                                          │ (optional HMAC via ZDB_ARCHIVE_SIGNING_KEY)
                                          ▼
                            S3 / GCS / Local Archive Store
```

For full design specifications, see:
- [`docs/ARCHITECTURE_PLAN.md`](docs/ARCHITECTURE_PLAN.md)
- [`docs/SPEC_SEMANTIC_CONTRACT.md`](docs/SPEC_SEMANTIC_CONTRACT.md)
- [`docs/SPEC_CODECS.md`](docs/SPEC_CODECS.md)
- [`docs/DEPLOY_TOPOLOGIES.md`](docs/DEPLOY_TOPOLOGIES.md)

---

## CLI Reference

### `cli/zdb.mjs`

| Command | Description |
| :--- | :--- |
| `node cli/zdb.mjs dev [--listen 127.0.0.1:7654] [--data-dir ./zdb_data]` | Launch `zdb-server --dev` with Studio UI link |
| `node cli/zdb.mjs apply -f zdb.json [--url ...]` | Apply declarative boundaries, indexes, RLS policies, and memberships |
| `node cli/zdb.mjs index create <collection> <fields...> [--kind ...] [--name ...]` | Create a secondary index (`scalar`, `composite`, `array_contains`, `fulltext`) |
| `node cli/zdb.mjs index list [--json]` | List all registered secondary indexes |
| `node cli/zdb.mjs index drop <id>` | Drop a secondary index by ID |
| `node cli/zdb.mjs query <collection> [--order field:desc] [--limit 50]` | Run an ad-hoc JSON query |
| `node cli/zdb.mjs schema` | Inspect active boundaries, discovered collections, secondary indexes, schema rules, index build jobs, and `security_version` (does not return RLS policy expressions) |
| `node cli/zdb.mjs health` | Query `/healthz` and `/readyz` |
| `node cli/zdb.mjs compact` | Trigger Raft log compaction |
| `node cli/zdb.mjs restore <backup-id-or-path> --data-dir <dir>` | Restore a verified backup and atomically bump `database_epoch` |

Authentication supports `ZDB_TOKEN=<jwt>`, `--token-file <path>`, or `--token-stdin`.

### `zdb-server` CLI

```bash
zdb-server --help
zdb-server --dev

# 1. Stop any running zdb-server before restoring and capture an actual backup ID
#    (returned by POST /admin/backup as JSON .backup_id, or pick the newest directory in ./archive/zdb-backups/backups/)
BACKUP_ID="$(ls -1 ./archive/zdb-backups/backups | sort -V | tail -n 1)"

# 2. Option A — Restore a SHA-256 verified full backup into an isolated --data-dir (bumps database_epoch automatically):
#    (Local filesystem --archive-endpoint ./archive works out-of-the-box; HTTP endpoints also supported)
zdb-server restore "$BACKUP_ID" --data-dir ./zdb_restored --archive-endpoint ./archive

# 3. Option B — Point-in-Time Recovery (PITR) into a separate isolated --data-dir
#    (target timestamp or WAL seq must lie within the archived WAL horizon after $BACKUP_ID):
zdb-server restore "$BACKUP_ID" --data-dir ./zdb_restored_pitr --archive-endpoint ./archive --target-time "$TARGET_UTC"
# Or by exact WAL sequence:
zdb-server restore "$BACKUP_ID" --data-dir ./zdb_restored_seq --archive-endpoint ./archive --target-seq "$TARGET_SEQ"

# 4. Option C — Verify optional HMAC-SHA256 backup descriptor signature:
#    Server signs backups with --archive-signing-key (or ZDB_ARCHIVE_SIGNING_KEY);
#    restore verifies signatures with --signing-key (or ZDB_ARCHIVE_SIGNING_KEY):
zdb-server restore "$BACKUP_ID" --data-dir ./zdb_restored_signed --archive-endpoint ./archive --signing-key "$ZDB_ARCHIVE_SIGNING_KEY"
```

> **Restore safety**: Always stop the running server before replacing its live data directory, or restore into an isolated directory (`--data-dir ./zdb_restored`) first and swap after verification. When signing backups, pass `--archive-signing-key` on `zdb-server` (backup creation) and `--signing-key` on `zdb-server restore` (backup verification); both also read `ZDB_ARCHIVE_SIGNING_KEY`.

---

## Deployment Modes

1. **Single-Node** (`--mode=single-node`): Unified binary with local LSM storage, HTTP/WS API, and Studio UI.
2. **Docker Compose** (`deploy/docker-compose.yml`):
   ```bash
   # Core + Stateless Gateway + MinIO archive emulator
   MINIO_ROOT_USER=zdbadmin MINIO_ROOT_PASSWORD=zdbsecret \
     docker compose -f deploy/docker-compose.yml up --build

   # 3-Node Raft HA cluster + isolated Gateway (adds profiled services alongside default services)
   MINIO_ROOT_USER=zdbadmin MINIO_ROOT_PASSWORD=zdbsecret \
     docker compose -f deploy/docker-compose.yml --profile raft up --build
   ```
   > **Local-testing warning & archive note**: `deploy/docker-compose.yml` uses a known local dev HS256 secret (`ZDB_JWT_HS256_SECRET` / `ZDB_GATEWAY_SECRET`) and host-exposed ports — it is intended for disposable local testing only (never expose on a non-local network without replacing/removing the dev secrets and restricting published ports). Note that Docker Compose `--profile` starts the profiled services **alongside** unprofiled services (`zdb-core`, `zdb-gateway`, `archive-emulator`). For out-of-the-box local PITR testing without an authenticated HTTP proxy, use a local file-backed `--archive-endpoint ./archive`; MinIO (`archive-emulator`) is a local S3-compatible emulator, while ZDB's HTTP archive client authenticates via bearer/auth headers (`ZDB_ARCHIVE_BEARER_TOKEN`) rather than AWS SigV4.
3. **Kubernetes 3-Node Raft StatefulSet** (`deploy/k8s-core-statefulset.yaml`):
   - Headless service (`zdb-core-headless`), Downward API per-pod identity (`ZDB_NODE_ID` / `POD_NAME`), 1-based `ZDB_RAFT_PEERS`, role-separated `ZDB_GATEWAY_SECRET` and `ZDB_RAFT_SECRET`, independent Core-side JWT verification (`ZDB_JWKS_URL`, `ZDB_JWT_ISSUER`, `ZDB_JWT_AUDIENCE`, optional `ZDB_JWT_HS256_SECRET`), scheduled backup/GC env vars (`ZDB_BACKUP_INTERVAL_SEC`, `ZDB_GC_RETENTION_SEC`), `/healthz` + `/readyz` probes, and `NetworkPolicy`.
4. **Cloud Run Stateless Edge Gateway** (`deploy/cloudrun-gateway.yaml`):
   - Scales 1–100 instances with 60-minute WebSocket duration, Direct VPC Egress (or Serverless VPC Access connector) to private Core RPC endpoints, HTTPS OIDC JWKS (`ZDB_JWKS_URL`) with 5-minute TTL cache & rate-limited unknown-`kid` refresh, and structured JSON logging (`ZDB_LOG_FORMAT=json`).

---

## Benchmarks & Observability

Run the 12-workload benchmark suite (details in [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md)):

```bash
# Fast CI smoke benchmark (~1–3s)
zig build bench -- --smoke

# Live-server TCP+WebSocket E2E benchmark suite (including authenticated JWT + RLS benchmark E8)
zig build server && zig build bench -- --e2e --smoke

# ReleaseFast production-scale benchmark with JSON summary
zig build bench -Doptimize=ReleaseFast -- --json
```

All 15 core metrics plus backup success/failure counters (HDR commit & query latency percentiles, write amplification, index entries per write, records scanned per result, subscription fan-out, changefeed lag, pending socket bytes, backup success/failure counters) are exposed at `GET /metrics` (Prometheus) and `GET /metrics?format=json`.

> **`/metrics` access control by mode**:
> - **Single-Node & Core modes**: `GET /metrics` and `GET /metrics?format=json` are served **without** an application-level JWT check; restrict access at the network layer (`NetworkPolicy`, loopback/VPC binding, or an authenticated reverse proxy).
> - **Gateway mode**: enforces an authenticated monitoring (`role: "metrics"`) or admin bearer JWT whenever a JWT verifier (`ZDB_JWKS_URL` or `ZDB_JWT_HS256_SECRET`) is configured and anonymous dev access is disabled.

---

## Security Highlights

- **Loopback-Only `--dev` Mode (Single-Node / Core)**: `--dev` / `--allow-anonymous-dev` binds to `127.0.0.1` by default, and the single-node/Core HTTP server unconditionally refuses to start on non-loopback interfaces unless `--unsafe-dev-bind` (`ZDB_UNSAFE_DEV_BIND=true`) is explicitly provided. **Warning**: `GatewayServer` (`--mode=gateway`) has **no** anonymous-bind guard — never pass `--dev` to a Gateway. Production deployments on non-loopback addresses must run without `--dev` and configure JWT verification (`ZDB_JWKS_URL` or `ZDB_JWT_HS256_SECRET`; see [`docs/docs.html#security`](docs/docs.html#security) for a local HS256 JWT minting recipe).
- **Strict RFC 8725 JWT Verification**: `HS256`, `RS256`, `ES256`, `EdDSA` with `exp` checks (including fractional `exp` enforcement), `iss`/`aud` verification enforced whenever `ZDB_JWT_ISSUER` / `ZDB_JWT_AUDIENCE` are configured, and `JwksFetcher` supporting `https://` OIDC endpoints with 256 KiB cap, timeouts, 5-min TTL caching, and 10s anti-DoS refresh cooldown on unknown `kid`.
- **Compiled V1 Row-Level Security (RLS)**: Evaluated before `LIMIT` to prevent hidden-record count oracles; non-admin query explain diagnostics (wire `EXPLAIN_REQ` / `.explain()`) are redacted.
- **Raft Cluster Auth & Role-Separated AEAD Transport (`ZDB-ENC2`)**: X25519 ephemeral key exchange + HKDF-SHA256 + ChaCha20-Poly1305 with distinct `ZDB_GATEWAY_SECRET` (Gateway↔Core RPC) and `ZDB_RAFT_SECRET` (Core↔Core Raft consensus) trust domains and zero-downtime key rotation (`*_PREV`). Core nodes verify forwarded client JWTs independently (`ZDB_JWKS_URL` / `ZDB_JWT_ISSUER` / `ZDB_JWT_AUDIENCE`), while stateless Gateways receive only `ZDB_GATEWAY_SECRET` (never `ZDB_RAFT_SECRET`).
- **SHA-256 Verified Backups, PITR & Restores**: Collision-resistant immutable `auto-{epoch}-{timestamp_ms}-{caller_seq}-{global_seq}-{rand_hex}` backup IDs (millisecond timestamp + caller/global sequence + cryptographic random hex suffix) with per-file SHA-256 verification on restore, isolated staging-directory swap (zero post-backup WAL resurrection), Point-in-Time Recovery (PITR) via archived WAL replay (`--target-time` or `--target-seq`), and automatic `database_epoch` increment. Optional HMAC-SHA256 backup descriptor signing/verification is enabled only when a signing key is explicitly provided (`--archive-signing-key` on the server for backup signing, `--signing-key` on `zdb-server restore` for verification, or `ZDB_ARCHIVE_SIGNING_KEY` for both); unconfigured backups rely on per-file SHA-256 checksums rather than HMAC signatures.

---

## Testing

```bash
# Run the full Zig test suite (core, storage, security, realtime, Raft, Multi-Raft, server, audit tests)
zig build test

# Build all targets
zig build server c-abi napi wasm
```
