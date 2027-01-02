# Hemefox CLI

Use `hemefoxctl` to preview a schema, apply indexes and policies, run queries and operate a Hemefox server. The CLI runs on Node.js 22 or newer. From the repository root, call `node cli/hemefoxctl.mjs`. The local `@hemefox/cli` package installs the same command as `hemefoxctl`.

## Run locally

Build the server with Blood 0.0.28. Start a development instance with a fresh directory.

```sh
scripts/build.sh server
node cli/hemefoxctl.mjs dev --data-dir ./hemefox_data
```

The development server permits anonymous access and administration on loopback. Keep it private. To use another executable, set `HEMEFOX_SERVER_BIN` or pass `--server-bin`. The CLI also looks in `build/bin/` and on `PATH`.

Open a second terminal at the same repository root.

```sh
node cli/hemefoxctl.mjs health
node cli/hemefoxctl.mjs plan -f docs/snippets/rls_example.json --json
node cli/hemefoxctl.mjs apply -f docs/snippets/rls_example.json
node cli/hemefoxctl.mjs index list --json
node cli/hemefoxctl.mjs schema
```

[The example configuration](../docs/snippets/rls_example.json) defines a partition boundary, an index on status and score, a policy and a membership. `plan` compares the file with the server schema without writing. `apply` sends boundaries, indexes, policies and memberships in that order. A failure can leave earlier operations committed. Inspect the schema and plan again before retrying. The default file is `hemefox.json`.

## Query a collection

The query below selects up to 20 open posts once the composite index is ready. A fresh collection returns an empty page.

```sh
node cli/hemefoxctl.mjs query /orgs/acme/posts \
  --where 'status == open' --order score:desc --limit 20
```

Quote patterns that contain `$` so the shell passes the capture name unchanged. To create a separate scalar index and wait for the build, run the following command.

```sh
node cli/hemefoxctl.mjs index create '/orgs/$orgId/posts' published \
  --kind scalar --name posts_published --online --wait
```

Use `index list` to inspect state and numeric IDs. `index drop <id>` removes an index. `compact` requests storage compaction. `restore` starts the server's restore command. Read the [backup and recovery guide](../docs/DEPLOY_TOPOLOGIES.md) before choosing a destination.

## Connect to a protected server

Use `--url` or `HEMEFOX_URL` for the server's HTTP base URL. The default is `http://127.0.0.1:7654`. Use HTTPS through your trusted proxy for remote access.

```sh
node cli/hemefoxctl.mjs schema --url https://db.example.org --token-file /run/secrets/ops-jwt
```

The CLI reads a token from `--token-file`, `--token-stdin` or `HEMEFOX_TOKEN` in that order. Avoid putting credentials in command arguments. Use `dev-token` only for local HS256 tests. Its default role is `admin` and its fallback secret is public. Supply a private test key in `HEMEFOX_JWT_HS256_SECRET`, specify the role explicitly, and match `HEMEFOX_JWT_ISSUER` and `HEMEFOX_JWT_AUDIENCE` to the server. See [authentication](../docs/AUTH_PROVIDERS.md) for an example.

Run `node cli/hemefoxctl.mjs --help` for the full command list. Run `npm test --prefix cli` to execute the CLI tests.
