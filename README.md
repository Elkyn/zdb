<div align="center">

# ZDB

**Firebase's tree model. Real indexed queries. Deploy anywhere in a single binary.**

[![CI](https://github.com/Elkyn/zdb/actions/workflows/ci.yml/badge.svg)](https://github.com/Elkyn/zdb/actions/workflows/ci.yml)
[![Docs & Pages](https://github.com/Elkyn/zdb/actions/workflows/pages.yml/badge.svg)](https://elkyn.github.io/zdb/)
[![Release](https://img.shields.io/github/v/release/Elkyn/zdb)](https://github.com/Elkyn/zdb/releases/latest)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

[**Website & Interactive Docs**](https://elkyn.github.io/zdb/) · [**Quickstart**](https://elkyn.github.io/zdb/docs.html#quickstart) · [**Benchmarks**](https://elkyn.github.io/zdb/specs/benchmarks.html) · [**Auth Providers**](https://elkyn.github.io/zdb/specs/auth-providers.html)

</div>

---

ZDB is a **local-first, real-time database** written in pure Zig with zero external core dependencies.

Start embedded on a single machine (like SQLite, ~19 MB RAM) or scale to a multi-node Raft cluster behind stateless edge gateways — with real secondary indexes, real-time WebSocket subscriptions, offline-first SDKs, built-in Studio UI, and S3-compatible backups.

---

## Try It in 10 Seconds

```bash
# Install the prebuilt binary (Linux / macOS, SHA-256 verified)
curl -fsSL https://raw.githubusercontent.com/Elkyn/zdb/main/scripts/install.sh | sh

# Start an anonymous local dev server (loopback only, no JWT required, pretty logs, Studio UI)
zdb-server --dev
```

Open **ZDB Studio** in your browser at **`http://127.0.0.1:7654/studio`** to browse data, test RLS rules live, inspect query plans, and watch real-time metrics.

> **Anonymous dev vs. authenticated local dev**: `zdb-server --dev` enables `--allow-anonymous-dev` on `127.0.0.1:7654` (skipping JWT checks for quick prototyping). To test real JWT verification + Row-Level Security locally, omit `--dev`, start with `ZDB_JWT_HS256_SECRET` (or `--jwt-hs256-secret-file`), and mint a matching token via `node cli/zdb.mjs dev-token` (see Quick CLI commands below).

<details>
<summary>Or run with Docker / build from source (Zig 0.17.1)</summary>

```bash
# Docker (multi-arch linux/amd64 + linux/arm64)
docker run --rm -p 127.0.0.1:7654:8080 ghcr.io/elkyn/zdb-core:latest --mode=single-node --listen 0.0.0.0:8080 --dev --unsafe-dev-bind

# Build from source (requires Zig 0.17.1)
zig build server && ./zig-out/bin/zdb-server --dev
```

</details>

---

## What It Feels Like to Use

```ts
// From a repo checkout (once published to npm, import from "@zdb/sdk")
import { ZdbClient } from "./sdks/typescript/src/client.ts";

interface Post {
  title: string;
  authorId: string;
  visibility: "public" | "private";
  status: "open" | "closed";
  score: number;
}

const client = new ZdbClient({
  url: "ws://127.0.0.1:7654/ws",
  token: process.env.ZDB_TOKEN,
  autoReconnect: true,
});
await client.connect();

// Immutable collection handle — safe to reuse across queries & subscriptions
const posts = client.collection<Post>("/orgs/acme/posts");

// Write a document
await posts.doc("p1").set({
  title: "Hello ZDB",
  authorId: "alice",
  visibility: "public",
  status: "open",
  score: 42,
});

// Query with composite filters, sorting, OR, full-text search, vector similarity, and cursor pagination
const top = await posts
  .where("status", "==", "open")
  .where("score", ">=", 10)
  .orderBy("score", "desc")
  .limit(20)
  .get();

// Hybrid vector search (filters + full-text + HNSW/SIMD similarity, RLS-enforced before top-k)
const similar = await client
  .collection("/orgs/acme/docs")
  .where("category", "==", "guide")
  .fulltext("body", "replication")
  .nearVector("embedding", queryVec, { metric: "cosine", efSearch: 64, maxDistance: 0.4 })
  .limit(10)
  .list(); // similar.distances and each record's .distance included

// Subscribe to live deltas over binary WebSockets
const unsubscribe = await posts
  .where("status", "==", "open")
  .orderBy("score", "desc")
  .limit(20)
  .watch((event) => {
    if (event.type === "resync") return console.warn("Resync:", event.resync?.reason);
    console.log(event.type, event.deltas ?? event.snapshot);
  });

// Clean up when shutting down
await unsubscribe();
await client.close();
```

---

## Why Developers Pick ZDB

- **Tree paths without Firebase's query walls** — Organize data naturally (`/orgs/acme/posts/p1`), then query it with composite `ORDER BY`, range filters, `OR` clauses, **Extended Filter Operators** (`startsWith`, `array-contains-any`, `not-in`, `exists`), **Hybrid Search (BM25 + Vector RRF)** (Okapi BM25 + pure-Zig SIMD/HNSW Reciprocal Rank Fusion plus pure BM25 scoring), **Server-Side Aggregations** (`count`/`sum`/`avg`/`min`/`max` + `group_by` with exact `i128` & Neumaier float precision), **Geo / Spatial Search** (64-bit Hilbert spatial indexes, `near` Haversine & `within_box`, anti-meridian & polar safe), **Collection Group Queries** (cross-partition sub-collection queries with `collection_group: true` indexes), document references (`include`), and `PageCursor` pagination.
- **Fast on real disks, tiny in memory** — Single ~28 MB static Linux binary (~13 MB macOS arm64), ~19.6 MB RAM at 10k docs (`3.6 MB` idle), durable commits at `0.41 ms` p50 single-client WS / `0.43 ms` p50 embedded (`1.20 ms` p50 at 16 concurrent clients), and predictable performance with explicit indexes.
- **Real-time & offline built in** — Live filtered views over binary WebSockets (`snapshot`, `delta`, `resync`) plus an `OfflineZdbClient` with synchronous local reads, optimistic mutations, automatic outbox replay, and conflict resolution.
- **Security rules that actually filter** — Row-Level Security (RLS) rules compile into a fast evaluator enforced **before `LIMIT`, vector/hybrid top-`k`, aggregations, and geo Haversine** (with post-RLS BM25 IDF/rank isolation, fail-closed collection-group feasibility gating, per-document `can_list`, and zero-revision redaction when no authorized records match), paired with standard OIDC/JWT auth ([Clerk, Auth0, Supabase, Firebase, BetterAuth](docs/AUTH_PROVIDERS.md)).
- **Deploy however you want** — Embedded library (WASM / C-ABI / Node N-API), single binary on a VPS ([Caddy TLS example](deploy/Caddyfile.example)), Docker Compose, Cloud Run stateless gateways, or a 3–5 node Multi-Raft Kubernetes cluster with AWS S3 SigV4 backups & Point-in-Time Recovery.

---

## Benchmark Highlights

Measured on GCP (`n2-standard-4`, Debian 12, `pd-ssd`, durable `fdatasync` enabled) — see [**full methodology & caveats**](docs/BENCHMARKS.md) or reproduce locally with [`bench/compare/`](bench/compare/README.md):

| Workload | ZDB (`v0.1.0`) | Comparison |
| :--- | :---: | :--- |
| **Embedded Point-Get** (local LSM) | **629,547 ops/s** (`1.46 µs` p50) | **1.47×** SQLite C (`427k`) |
| **Durable Writes, 1 client** (binary WS, `fdatasync`) | **2,321 ops/s** (`0.41 ms` p50) | **1.23×** PostgreSQL 15 C (`1,892`) · **2.82×** Redis C AOF (`824`) |
| **Durable Writes, 16 clients** (binary WS, `fdatasync`) | **12,692 ops/s** (`1.20 ms` p50) | **2.22×** Redis C AOF (`5,721`) · PostgreSQL 15 C (`19,596` — PG 1.54× faster) |
| **Node.js Point-Get** (`@zdb/sdk`, 16c, RLS) | **25,741 ops/s** (`0.54 ms` p50) | **1.55×** PostgreSQL `pg` (`16,557`) |
| **Node.js Indexed Range+Sort `LIMIT 20`** (`@zdb/sdk`, 16c, RLS) | **8,709 ops/s** (`1.62 ms` p50) | **1.33×** PostgreSQL `pg` (`6,568`) |
| **Realtime Fan-Out** (1 writer → 16 subscribers, `fdatasync`) | **22,082 deltas/s** (`0.55 ms` p50) | Built-in binary WS |
| **Server Memory** (10k docs + composite index) | **19.6 MB RSS** (`3.6 MB` idle) | **5.4×** lighter than PocketBase (`106 MB`) |

---

## SDKs & Tooling

| Package / Tool | Path | Highlights |
| :--- | :--- | :--- |
| **TypeScript SDK** (`@zdb/sdk`) | [`sdks/typescript`](sdks/typescript) | Immutable `collection()`/`doc()`, binary WS, `OfflineZdbClient` (Memory/IDB/OPFS/Hybrid), Node N-API |
| **React Hooks** (`@zdb/react`) | [`sdks/react`](sdks/react) | `<ZdbProvider>`, `useZdbQuery`, `useZdbMutation` with optimistic updates (React 18+) |
| **Swift SDK** | [`sdks/swift`](sdks/swift) | Embedded `libzdb` via C-ABI + `ZdbRemoteClient` (`zig build c-abi`) |
| **Kotlin SDK** | [`sdks/kotlin`](sdks/kotlin) | Embedded `libzdb` via JNI + `ZdbRemoteClient` (`gradle compileZdbJni`) |
| **CLI** (`@zdb/cli`) | [`cli/zdb.mjs`](cli/zdb.mjs) | `dev`, `dev-token`, `plan`, `apply`, `index`, `query`, `schema`, `health`, `restore` |
| **ZDB Studio** | Built into `zdb-server` at `/studio` | Tree browser, live RLS Simulator (`/admin/rls/simulate`), Query Explain & Index Inspector, Metrics |

<details>
<summary>Quick CLI commands (dev tokens, declarative plan/apply, backups)</summary>

```bash
# Authenticated local dev: start zdb-server WITHOUT --dev and with a >=32-byte HS256 secret
export ZDB_JWT_HS256_SECRET="$(openssl rand -hex 32)"
zdb-server --listen 127.0.0.1:7654 --data-dir ./zdb_data &

# Mint a matching local HS256 dev JWT (defaults to --sub alice --role admin; pass --role member for non-admin RLS tests)
export ZDB_TOKEN="$(node cli/zdb.mjs dev-token --sub alice --role admin)"

# Preview & apply declarative boundaries, indexes, RLS rules, and memberships
node cli/zdb.mjs plan  -f docs/snippets/rls_example.json
node cli/zdb.mjs apply -f docs/snippets/rls_example.json

# Manage secondary indexes (scalar, composite, array_contains, fulltext, vector, geo, collection_group)
node cli/zdb.mjs index create '/orgs/$orgId/posts' status:asc score:desc --kind composite --wait
node cli/zdb.mjs index create '/orgs/$orgId/docs/$id' embedding --kind vector --dims 384 --metric cosine --wait
node cli/zdb.mjs query /orgs/acme/docs --vector-field embedding --vector '[0.1,-0.2,0.3]' --metric cosine --ef-search 64 --limit 10
node cli/zdb.mjs index list
node cli/zdb.mjs schema

# HTTP JSON Query API (`POST /admin/query`) also supports Hybrid Search (BM25 + Vector RRF),
# Server-Side Aggregations (`aggregations` + `group_by`), Extended Filter Operators (`startsWith`,
# `array-contains-any`, `not-in`, `exists`), Geo / Spatial Search (`geo.near` / `geo.within_box`),
# and Collection Group Queries (`collection_group`). See docs/docs.html for examples.

# Restore a verified S3 / local backup into an isolated directory (bumps database_epoch)
# ZDB_ARCHIVE_SIGNING_KEY is read automatically from the environment (avoiding CLI secret exposure in `ps`)
zdb-server restore "$BACKUP_ID" --data-dir ./zdb_restored --archive-endpoint ./archive
```

</details>

---

## Deploy Anywhere

| Mode | Best For | Ready-to-Use Files |
| :--- | :--- | :--- |
| **Embedded** | Mobile, desktop, CLI, edge workers | `zig build c-abi napi wasm` |
| **Single-Node + TLS** | Most apps & VPS deployments | `install.sh` + [`deploy/Caddyfile.example`](deploy/Caddyfile.example) |
| **Docker Compose / GHCR** | Local multi-service stacks & staging | [`deploy/docker-compose.yml`](deploy/docker-compose.yml) · `ghcr.io/elkyn/zdb-{core,gateway}` |
| **HA Multi-Raft + Edge** | Multi-zone HA, Cloud Run + GKE / Kubernetes | [`deploy/k8s-core-statefulset.yaml`](deploy/k8s-core-statefulset.yaml) · [`deploy/cloudrun-gateway.yaml`](deploy/cloudrun-gateway.yaml) · [`deploy/helm/zdb`](deploy/helm/zdb/Chart.yaml) |

---

## Documentation & Specifications

- **Interactive Site & Developer Guide**: **[elkyn.github.io/zdb](https://elkyn.github.io/zdb/)** ([source](docs/docs.html))
- **OIDC Auth Providers (Clerk, Auth0, Supabase, Firebase, BetterAuth)**: [`docs/AUTH_PROVIDERS.md`](docs/AUTH_PROVIDERS.md)
- **Deployment Topologies & PITR Runbooks**: [`docs/DEPLOY_TOPOLOGIES.md`](docs/DEPLOY_TOPOLOGIES.md)
- **Benchmarks & Observability**: [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) · [`bench/compare/`](bench/compare/README.md)
- **Semantic Contract (MVCC, OCC, Types, RLS V1)**: [`docs/SPEC_SEMANTIC_CONTRACT.md`](docs/SPEC_SEMANTIC_CONTRACT.md)
- **Wire & Storage Codecs**: [`docs/SPEC_CODECS.md`](docs/SPEC_CODECS.md)

---

## Development & Contributing

Requires **Zig `0.17.1`** and **Node.js `22+`** (CLI, TypeScript/React SDKs, and documentation verification).

```bash
zig build test                                   # Full Zig core, storage, security, Raft & server test suite
zig build server c-abi napi wasm bench-build     # Build all binaries and FFI targets
node --test sdks/typescript/test/*.test.ts       # TypeScript SDK tests
node --test sdks/react/test/*.test.ts            # React SDK tests
node --test cli/zdb.test.mjs                     # CLI tests
node scripts/build_docs.mjs --check              # Verify GH Pages docs, links & anchors
```

See [`CONTRIBUTING.md`](CONTRIBUTING.md), [`SECURITY.md`](SECURITY.md), and [`CHANGELOG.md`](CHANGELOG.md). Licensed under [Apache-2.0](LICENSE).
