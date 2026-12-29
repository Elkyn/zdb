# `@zdb/cli`

Zero-dependency developer and operations CLI for [ZDB](https://github.com/Elkyn/zdb).

Manage local development servers, mint dev HS256 JWTs, preview and apply declarative schemas/indexes/RLS policies, inspect health, trigger Raft compaction, and run Point-In-Time Recovery (PITR) restores.

## Requirements

- **Node.js `>= 22.0.0`**
- **`zdb-server`** binary in `PATH`, `./zig-out/bin/zdb-server`, or passed via `--server-bin` / `ZDB_SERVER_BIN` (required only for `zdb dev` and `zdb restore`).

## Installation

```bash
# Run directly from a source checkout
node cli/zdb.mjs --help

# Or install globally / via npx once published
npm install -g @zdb/cli
zdb --help
```

## Quickstart

```bash
# 1. Start a local dev server (loopback only, anonymous dev mode, Studio UI at http://127.0.0.1:7654/studio)
zdb dev

# 2. When targeting an authenticated server (`zdb-server --jwt-hs256-secret ...` or `deploy/docker-compose.yml`),
#    mint a matching HS256 admin JWT (`--secret` / `ZDB_JWT_HS256_SECRET` must match the server's secret;
#    the built-in fallback secret matches `deploy/docker-compose.yml`, not a plain `zdb-server --dev`):
export ZDB_TOKEN=$(zdb dev-token --sub alice --role admin --admin)

# 3. Dry-run declarative changes (zero mutations)
zdb plan -f docs/snippets/rls_example.json --url http://127.0.0.1:7654

# 4. Apply boundaries, secondary indexes, RLS policies, and org memberships
zdb apply -f docs/snippets/rls_example.json --url http://127.0.0.1:7654
```

## Commands

| Command | Description |
| :--- | :--- |
| `zdb dev` | Start a local `zdb-server --dev` instance (`--listen`, `--data-dir`, `--server-bin`) |
| `zdb dev-token` | Generate a local HS256 JWT (`--sub`, `--role`, `--admin`, `--iss`, `--aud`, `--ttl`, `--secret`, `--claims`, `--json`) |
| `zdb plan -f zdb.json` | Diff declarative config against `/admin/schema` with zero mutations (`--json` for CI) |
| `zdb apply -f zdb.json` | Apply boundaries, secondary indexes, RLS policies, and memberships |
| `zdb index create <col> <fields...>` | Create a `scalar`, `composite`, `array_contains`, `fulltext`, or `vector` index (`--dims`, `--metric`, `--m`, `--ef-construction`, `--online`, `--sync`, `--wait`) |
| `zdb index list` | List registered secondary indexes (`--json`) |
| `zdb index drop <id>` | Drop a secondary index by numeric ID |
| `zdb schema` | Print current live schema, boundaries, indexes, and collections as JSON |
| `zdb query <col>` | Run an admin query (`--order field:desc`, `--limit 50`, `--vector-field`, `--vector`, `--metric`, `--ef-search`, `--max-distance`) |
| `zdb health` | Query `/healthz` and `/readyz` and print combined status |
| `zdb compact` | Trigger Raft log compaction via `POST /admin/raft/compact` |
| `zdb restore <backup>` | Restore a backup snapshot with optional PITR (`--target-time`, `--target-seq`, `--replay-wal`) |

## Common Examples

```bash
# Create a composite secondary index (single-quote $params in your shell)
zdb index create '/orgs/$orgId/posts/$postId' status score:desc \
  --kind composite --name posts_status_score --wait

# Create a vector index (cosine | l2 | dot)
zdb index create '/orgs/$orgId/docs/$id' embedding \
  --kind vector --dims 384 --metric cosine --m 16 --ef-construction 100 --wait

# List indexes as JSON
zdb index list --json

# Query a collection sorted by score descending
zdb query /orgs/acme/posts --order score:desc --limit 20

# Run a vector similarity query (returns matching documents with `distance`)
zdb query /orgs/acme/docs \
  --vector-field embedding \
  --vector '[0.12, -0.34, 0.56]' \
  --metric cosine \
  --ef-search 64 \
  --max-distance 0.4 \
  --limit 10

# Point-in-time recovery from a backup archive
zdb restore auto-1-1735300000-1 \
  --data-dir ./zdb_data \
  --archive-endpoint http://127.0.0.1:9000 \
  --target-time 2026-12-27T18:00:00Z
```

## Authentication & Environment Variables

Avoid passing tokens on the command line (visible in process lists and shell history). Prefer:

- `ZDB_TOKEN=<jwt>` — Bearer token read from environment (recommended)
- `--token-file <path>` — Read bearer token from a restricted file
- `--token-stdin` — Read bearer token from stdin

Other supported environment variables:

- `ZDB_URL` — Default target server URL (default: `http://127.0.0.1:7654`)
- `ZDB_SERVER_BIN` — Path to `zdb-server` binary for `dev` and `restore`
- `ZDB_JWT_ISSUER`, `ZDB_JWT_AUDIENCE`, `ZDB_JWT_HS256_SECRET` — Defaults for `zdb dev-token`

## Testing

```bash
npm test
# or from repo root:
node --test cli/zdb.test.mjs
```

## License

Apache-2.0 — see [LICENSE](./LICENSE).
