# Authentication and row policies

Hemefox verifies a signed JWT to identify the caller. A row policy decides what that identity may do at a path. Configure both before accepting application traffic. Use a separate administrator identity for schema changes.

## Connect an identity provider

Give Hemefox a trusted JSON Web Key Set (JWKS), the exact token issuer and the audience for this application. Take these settings from the issuer's configuration. Never derive the key URL from an incoming token. The [JWT best current practices](https://www.rfc-editor.org/rfc/rfc8725.html) explain why the verifier checks the issuer, audience and algorithm separately.

```sh
export HEMEFOX_JWKS_URL=https://identity.example.org/.well-known/jwks.json
export HEMEFOX_JWT_ISSUER=https://identity.example.org/
export HEMEFOX_JWT_AUDIENCE=https://tasks.example.org
export HEMEFOX_ALLOWED_ORIGINS=https://app.example.org
build/bin/hemefox --listen=127.0.0.1:7654 --data-dir=./hemefox_data --metrics-require-auth
```

Replace the example URLs. Terminate HTTPS and WSS at a trusted reverse proxy and keep the upstream listener private. The browser origin list is comma-separated. A wildcard grants no access. The [deployment guide](DEPLOY_TOPOLOGIES.md) covers private listeners and replicated servers.

| Provider | Key source and claims |
| --- | --- |
| [Clerk](https://clerk.com/docs/guides/sessions/manual-jwt-verification) | Append `/.well-known/jwks.json` to the Frontend API URL. Configure a token with an `aud` for the application. Use the exact issuer for that instance. |
| [Auth0](https://auth0.com/docs/secure/tokens/json-web-tokens/json-web-key-sets) | Use `https://TENANT/.well-known/jwks.json` for asymmetric signing. Use the API identifier as audience. Preserve the trailing slash if the issuer contains one. |
| [Supabase Auth](https://supabase.com/docs/guides/auth/jwts) | For asymmetric signing, use `https://PROJECT.supabase.co/auth/v1/.well-known/jwks.json`. The issuer normally ends in `/auth/v1`. This endpoint has no keys for an HS256-only project. |
| [Firebase Authentication](https://firebase.google.com/docs/auth/admin/verify-id-tokens) | Use a Firebase ID token. For project `PROJECT`, use issuer `https://securetoken.google.com/PROJECT`, audience `PROJECT` and Google's [Secure Token JWKS](https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com). Hemefox expects JWK entries, so a map of PEM certificates will not work. |
| [Better Auth](https://better-auth.com/docs/plugins/jwt) | The JWT plugin exposes `/api/auth/jwks` with the default base path. Match the configured issuer and audience. Both default to the base URL. |

These are configuration examples. The local test below runs without an external identity service. For a managed service, also test token issuance and rotation in a staging environment.

## What the server checks

- A token needs a nonempty subject (`sub`) and an expiration (`exp`). The server checks `nbf` when present. With issuer and audience configured, `iss` must match exactly and `aud` must match as a string or contain the configured audience as an array element.
- The verifier supports HS256, RS256, ES256 and EdDSA with matching keys. Use asymmetric signing for gateways. By default a gateway rejects a static HS256 secret. For a single node using HS256, mount a dedicated secret of at least 32 bytes via `--jwt-hs256-secret-file`.
- A JWKS source can be an HTTPS endpoint, a local file or a `file://` URL. Plain HTTP is limited to loopback. The fetcher rejects redirects. The defaults are a five-minute key lifetime, ten-second refresh cooldown, ten-second network timeout and 256 KiB response limit. Publish a replacement key before issuing tokens that use it. Allow for caches in front of the provider.
- Only a verified, top-level `role: "admin"` or boolean `admin: true` grants administrative access. Keep these claims under issuer control. A membership named `admin` grants only what your row policies allow. The top-level `metrics` role permits protected metrics access.
- The default WebSocket authentication deadline is 5,000 ms. Set `--ws-auth-deadline-ms` to adjust it. For a new token call `await db.authenticate(token)`. Recreate retired watches after changing identity. See [refresh and resubscription](REALTIME.md#token-refresh).

## Write a policy

Use the path to bind tenant identifiers. A rule for `/orgs/$orgId/posts/$postId` can call `isMember($orgId)` to check the identity's membership in the matched organization. A stricter check can name roles, as in `isMember($orgId, ['editor', 'admin'])`. Memberships are database records managed by an administrator.

| Operation | Expression inputs |
| --- | --- |
| `can_get`, `can_list` | `record` is the stored document. |
| `can_create` | `newRecord` is the proposed document. |
| `can_update` | Inspect both `record` and `newRecord` to protect ownership fields. |
| `can_delete` | `record` is the document being removed. |

Missing rules deny access for ordinary clients. Write separate read and list rules. A more specific literal child policy takes precedence over a matching capture. An empty result can mean that no rows were visible. Avoid using an empty query as proof of nonexistence.

Expressions can use `auth.uid`, `auth.authenticated`, identifier paths such as `auth.claims.team.id`, bound variables, comparisons, `in`, `&&`, `||` and `!`. For claims with URL-shaped names, configure the issuer to provide an identifier-safe claim instead. See [authorization semantics](SPEC_SEMANTIC_CONTRACT.md#authorization).

## Run a local policy check

Use a fresh shell at the repository root with Node.js 22.18 or newer, OpenSSL and a server built by `scripts/build.sh server`. Keep port 7654 free. The example uses a temporary HS256 secret and a new data directory. It leaves anonymous development access disabled.

```sh
export HEMEFOX_JWT_HS256_SECRET="$(openssl rand -hex 32)"
export HEMEFOX_JWT_ISSUER=https://issuer.example.org/
export HEMEFOX_JWT_AUDIENCE=posts
export HEMEFOX_URL=http://127.0.0.1:7654
data="$(mktemp -d)"
build/bin/hemefox --listen=127.0.0.1:7654 --data-dir="$data" &
server_pid=$!
```

Wait for the listening message. In that shell, apply the [example schema](snippets/rls_example.json) as an administrator. The schema grants Alice a membership in Acme. Bob has no membership. Explicitly select `member` for ordinary tokens because `dev-token` defaults to `admin`.

```sh
HEMEFOX_TOKEN="$(node cli/hemefoxctl.mjs dev-token --sub operator --role admin)" \
  node cli/hemefoxctl.mjs apply -f docs/snippets/rls_example.json
export ALICE_TOKEN="$(node cli/hemefoxctl.mjs dev-token --sub alice --role member)"
export BOB_TOKEN="$(node cli/hemefoxctl.mjs dev-token --sub bob --role member)"
unset HEMEFOX_JWT_HS256_SECRET
```

Alice creates a private post. Reading the same path as Bob returns `ABSENT`. A missing document has that same result.

```sh
node --input-type=module <<'JS'
import { HemefoxClient, ABSENT } from "./sdks/typescript/src/client.ts"
for (const name of ["ALICE_TOKEN", "BOB_TOKEN"]) {
  const db = new HemefoxClient({ url: "ws://127.0.0.1:7654/ws", token: process.env[name] })
  try {
    await db.connect()
    const post = db.doc("/orgs/acme/posts/first")
    if (name === "ALICE_TOKEN") {
      await post.set({ authorId: "alice", visibility: "private", title: "Draft" })
    }
    const data = await post.get()
    console.log(data === ABSENT ? "absent" : data.title)
  } finally {
    await db.close()
  }
}
JS
```

Expect `Draft` followed by `absent`. Stop the local server and clear the test credentials. The directory at `$data` contains only this example's database.

```sh
kill "$server_pid"
wait "$server_pid"
unset ALICE_TOKEN BOB_TOKEN HEMEFOX_JWT_ISSUER HEMEFOX_JWT_AUDIENCE HEMEFOX_URL
```
