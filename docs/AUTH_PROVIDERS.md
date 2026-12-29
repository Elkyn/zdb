# Production OIDC & JWT Auth Provider Guides

> **Reference Implementation & Specs**: `server/config.zig` · `core/security/jwt.zig` · `server/jwks_fetcher.zig` · `core/security/rls_parser.zig` · [`SPEC_SEMANTIC_CONTRACT.md`](SPEC_SEMANTIC_CONTRACT.md)

ZDB verifies JWTs natively in Zig with zero external dependencies, enforcing RFC 8725 strict algorithm allowlisting (`HS256`, `RS256`, `ES256`, `EdDSA`; `alg: "none"` is rejected), mandatory `exp` and non-empty `sub` claims, optional exact `iss` and `aud` validation, and automatic JWKS key rotation.

---

## 1. ZDB Auth Configuration Reference

Every flag below is verified directly against `server/config.zig`:

| Environment Variable | CLI Flag | Default | Description |
| :--- | :--- | :--- | :--- |
| `ZDB_JWKS_URL` | `--jwks-url <url\|path>` | *(empty)* | OIDC JWKS endpoint (`https://...`, loopback `http://127.0.0.1:...`, `file://...`, or local file path). Remote non-loopback `http://` is rejected; HTTP redirects are not followed. |
| `ZDB_JWT_ISSUER` | `--jwt-issuer <iss>` | *(empty)* | Exact expected JWT `iss` claim string (watch trailing slashes, e.g., Auth0). |
| `ZDB_JWT_AUDIENCE` | `--jwt-audience <aud>` | *(empty)* | Expected JWT `aud` claim (matches either a single string or an element in an `aud` string array per RFC 7519 §4.1.3). |
| `ZDB_JWT_HS256_SECRET` | `--jwt-hs256-secret <secret>` / `--jwt-hs256-secret-file <path>` | *(empty)* | Static HS256 shared secret (registered as default `kid: "default"`). Must be **>= 32 bytes** in production (RFC 7518 §3.2). Refused by default in `--mode=gateway` (`error.UnsafeGatewayHs256`, requiring asymmetric `ZDB_JWKS_URL` so Gateways cannot forge Core admin JWTs). Prefer `--jwt-hs256-secret-file` or env var over inline CLI flag. |
| `ZDB_UNSAFE_GATEWAY_HS256` | `--unsafe-gateway-hs256` | `false` | Dev/testing-only override permitting symmetric `ZDB_JWT_HS256_SECRET` in `--mode=gateway`. Never enable in production — use asymmetric `ZDB_JWKS_URL` (`RS256`, `ES256`, or `EdDSA`) for split Gateway/Core deployments. |
| `ZDB_METRICS_REQUIRE_AUTH` | `--metrics-require-auth` | `false` | Require a verified monitoring (`role: "metrics"`) or admin bearer JWT on `GET /metrics`. **Fails closed** at startup (`MetricsAuthRequiresJwtVerifier`) if enabled without a configured JWT verifier (outside `--allow-anonymous-dev`). In `gateway` mode, `/metrics` enforces monitoring/admin auth whenever a JWT verifier is configured and anonymous dev mode is disabled. |
| `ZDB_WS_AUTH_DEADLINE_MS` | `--ws-auth-deadline-ms <ms>` | `5000` | Maximum time a newly connected WebSocket has to send `AuthReq` before disconnect. |
| `ZDB_ALLOW_ANONYMOUS_DEV` | `--allow-anonymous-dev` | `false` | Dev-only anonymous bypass (`true` under `--dev`). Refuses to start on non-loopback addresses unless `--unsafe-dev-bind` is explicitly passed. |

### Production JWT Key Policy (RFC 7518), JWKS Hygiene & Admin-Claim Semantics

- **RFC 7518 Minimum Key Strengths & Strict `kty`/`alg` Pairing** (`core/security/jwt.zig`):
  - **`HS256` (`kty: "oct"`)**: Static/local shared secret must be **`>= 32 bytes`** (256 bits) in production per RFC 7518 §3.2. In split Gateway/Core deployments, `--mode=gateway` **fails closed** (`error.UnsafeGatewayHs256`) if `ZDB_JWT_HS256_SECRET` is configured so stateless Gateways hold zero client-signing authority; use asymmetric public-key `--jwks-url` (`RS256`, `ES256`, or `EdDSA`) instead (`--unsafe-gateway-hs256` / `ZDB_UNSAFE_GATEWAY_HS256` is strictly for dev/testing).
  - **`RS256` (`kty: "RSA"`)**: RSA modulus must be **`>= 2048 bits`** (2048–4096 bit) per RFC 7518 §3.3; weak `< 2048`-bit keys are rejected.
  - **`ES256` (`kty: "EC"`, `crv: "P-256"`)** and **`EdDSA` (`kty: "OKP"`, `crv: "Ed25519"`)**: Curve and key byte lengths are strictly verified.
  - **Strict `kty`/`alg` pairing**: Every token's JWS header `alg` must match the resolved key's exact `KeyMaterial` algorithm (`RSA`↔`RS256`, `EC`/`P-256`↔`ES256`, `OKP`/`Ed25519`↔`EdDSA`, `oct`↔`HS256`). `alg: "none"`, unknown algorithms, and unsupported `crit` header extensions are unconditionally rejected.
- **Remote JWKS Security Policy** (`server/jwks_fetcher.zig`):
  - Remote `https://` JWKS endpoints accept **asymmetric signing keys only** (`RSA`, `EC`, `OKP` with `use: "sig"` or omitted `use`). Symmetric `kty: "oct"` keys and encryption keys (`use: "enc"`) from remote JWKS are rejected to prevent algorithm/key-confusion attacks.
  - Cached for **5 minutes** (`default_ttl_ns`). On an unknown or expired `kid`, ZDB automatically refreshes the JWKS endpoint (rate-limited by a **10-second** anti-DoS cooldown, **10s** HTTP timeout, **256 KiB** max payload, no HTTP redirects).
- **Admin-Claim Semantics (`isAdminClaims` in `core/security/jwt.zig`)**:
  - Canonical across Single-Node, Core, CoreRPC, Gateway, and C-ABI: `isAdminClaims(auth)` returns `true` **only** when `auth.authenticated == true` AND the verified JWT payload contains top-level `role == "admin"` (exact string) **or** `admin == true` (boolean).
  - Required for all privileged admin endpoints (`requires_admin = true`): `GET /admin/schema`, `POST /admin/rls/simulate`, `POST /admin/boundaries`, `POST|DELETE /admin/index`, `POST /admin/rls`, `POST|DELETE /admin/memberships`, `POST|DELETE /admin/schema/rules`, `POST /admin/gc`, `POST /admin/backup`, `POST /admin/restore`, `POST /admin/raft/compact`, and `AdminIndexReq` / `client.ensureIndex`.
  - Monitoring endpoints (`GET /metrics` when protected, and detailed Gateway `GET /readyz`) use `isMetricsAuthorized(auth)`, which accepts `isAdminClaims(auth)` **or** top-level `role == "metrics"`.
- **Strict CEL V1 RLS Syntax** (`core/security/rls_parser.zig`):
  - Allowed roots: `auth`, `auth.uid`, `auth.authenticated`, `auth.claims.<ident>(.<ident>)*`, `record`, `record.<ident>(.<ident>)*`, `newRecord`, `newRecord.<ident>(.<ident>)*`, `$pathVar`, and `isMember(<orgExpr>[, 'role' | ['r1', 'r2']])`.
  - Allowed operators: `==`, `!=`, `<`, `<=`, `>`, `>=`, `in`, `&&`, `||`, `!`.
  - **Dot segments only**: Claim path segments must match `[A-Za-z_][A-Za-z0-9_]*`. Bracket indexing (`auth.claims["..."]`), method calls (`.includes()`, `.matches()`), and reserved keywords (`get`, `exists`, `ref`, `map`, `filter`, `all`, etc.) are rejected at policy compile time.

---

## 2. Clerk

Clerk issues `RS256` JWTs signed by your instance's OIDC JWKS endpoint.

### Server Environment

```bash
export ZDB_JWKS_URL="https://<your-domain>.clerk.accounts.dev/.well-known/jwks.json"
export ZDB_JWT_ISSUER="https://<your-domain>.clerk.accounts.dev"
export ZDB_JWT_AUDIENCE="zdb"
# For custom production domains, replace with:
# export ZDB_JWKS_URL="https://clerk.<your-domain>.com/.well-known/jwks.json"
# export ZDB_JWT_ISSUER="https://clerk.<your-domain>.com"

./zig-out/bin/zdb-server --listen 0.0.0.0:7654 --data-dir /var/lib/zdb
```

### Clerk JWT Template (`zdb`)

In **Clerk Dashboard → Sessions → JWT Templates**, create a template named `zdb` so `aud`, `org_id`, `org_role`, and `public_metadata` are embedded cleanly in the token:

```json
{
  "aud": "zdb",
  "org_id": "{{org.id}}",
  "org_role": "{{org.role}}",
  "public_metadata": "{{user.public_metadata}}"
}
```

> [!TIP]
> If you also need a Clerk user to invoke ZDB `/admin/*` endpoints, include `"role": "{{user.public_metadata.role}}"` at the top level of the template (so `role == "admin"` satisfies ZDB's `isAdminClaims` check) or mint a separate service token for CI/CD migrations.

### Client Authentication (`@zdb/sdk`)

```ts
import { ZdbClient } from "@zdb/sdk";

const token = await clerk.session.getToken({ template: "zdb" });
const client = new ZdbClient({ url: "wss://db.example.com/ws", token });
await client.connect();
```

### Verified RLS Policies (Clerk Claims)

Map Clerk's `org_id`, `org_role`, and nested `public_metadata` directly via `auth.claims.*`:

```json
{
  "pattern": "/orgs/$orgId/tasks/$taskId",
  "can_get": "auth.authenticated && (auth.claims.org_id == $orgId || auth.claims.public_metadata.role == 'superadmin')",
  "can_list": "auth.authenticated && auth.claims.org_id == $orgId",
  "can_create": "auth.authenticated && auth.claims.org_id == $orgId && newRecord.owner_id == auth.uid",
  "can_update": "auth.authenticated && auth.claims.org_id == $orgId && (record.owner_id == auth.uid || auth.claims.org_role == 'org:admin')",
  "can_delete": "auth.authenticated && auth.claims.org_id == $orgId && (auth.claims.org_role == 'org:admin' || auth.claims.public_metadata.role == 'superadmin')"
}
```

---

## 3. Auth0

Auth0 issues `RS256` access tokens via your tenant JWKS URL. Notice that Auth0's `iss` claim **always includes a trailing slash (`/`)**.

### Server Environment

```bash
export ZDB_JWKS_URL="https://<tenant>.auth0.com/.well-known/jwks.json"
export ZDB_JWT_ISSUER="https://<tenant>.auth0.com/"
export ZDB_JWT_AUDIENCE="https://api.<your-app>.com"

./zig-out/bin/zdb-server --listen 0.0.0.0:7654 --data-dir /var/lib/zdb
```

### Auth0 Post-Login Action (Role & Custom Claims)

> [!IMPORTANT]
> **Claim Key Format in ZDB RLS**: ZDB's strict CEL V1 parser (`core/security/rls_parser.zig`) accesses claims via identifier dot paths (`auth.claims.<ident>`) and rejects bracket indexing (`auth.claims["https://..."]`). Do **not** use URL-prefixed claim keys containing `:`, `/`, or `.` for claims you need inside ZDB RLS rules. Instead, attach identifier-safe claims (`zdb_org_id`, `zdb_role`, or nested `zdb: { org_id, role }`) — and set top-level `role: "admin"` for admin callers.

Create a **Post-Login Action** in **Auth0 Dashboard → Actions → Flows → Login**:

```js
exports.onExecutePostLogin = async (event, api) => {
  const roles = event.authorization?.roles || [];
  const isAdmin = roles.includes("zdb_admin");
  const orgId = event.organization?.id || event.user.app_metadata?.org_id || "";

  // Top-level `role: "admin"` authorizes ZDB /admin/* endpoints and index creation
  if (isAdmin) {
    api.accessToken.setCustomClaim("role", "admin");
  }

  // Identifier-safe nested object for ZDB RLS (`auth.claims.zdb.*`)
  api.accessToken.setCustomClaim("zdb", {
    org_id: orgId,
    role: isAdmin ? "admin" : (roles[0] || "member"),
    plan: event.user.app_metadata?.plan || "free",
  });
};
```

> [!NOTE]
> Make sure your Auth0 API (**Applications → APIs → Settings**) uses **RS256** as the signing algorithm and matches `ZDB_JWT_AUDIENCE` (`Identifier`). Auth0 only allows non-namespaced custom claims that do not collide with reserved OIDC claim names.

### Verified RLS Policies (Auth0 Claims)

```json
{
  "pattern": "/orgs/$orgId/projects/$projectId",
  "can_get": "auth.authenticated && (auth.claims.zdb.org_id == $orgId || auth.claims.role == 'admin')",
  "can_list": "auth.authenticated && auth.claims.zdb.org_id == $orgId",
  "can_create": "auth.authenticated && auth.claims.zdb.org_id == $orgId && newRecord.owner == auth.uid",
  "can_update": "auth.authenticated && auth.claims.zdb.org_id == $orgId && (record.owner == auth.uid || auth.claims.zdb.role == 'admin')",
  "can_delete": "auth.authenticated && auth.claims.zdb.org_id == $orgId && auth.claims.zdb.role == 'admin'"
}
```

---

## 4. Supabase Auth

Supabase Auth supports both modern **asymmetric OIDC JWKS signing (`RS256` / `ES256` P-256)** (recommended) and legacy **shared `HS256` JWT secret** verification. ZDB supports both out of the box.

### Option A — Asymmetric JWKS (`RS256` / `ES256`, Recommended)

```bash
export ZDB_JWKS_URL="https://<project-ref>.supabase.co/auth/v1/.well-known/jwks.json"
export ZDB_JWT_ISSUER="https://<project-ref>.supabase.co/auth/v1"
export ZDB_JWT_AUDIENCE="authenticated"

./zig-out/bin/zdb-server --listen 0.0.0.0:7654 --data-dir /var/lib/zdb
```

### Option B — Legacy Shared `HS256` JWT Secret

Find your JWT Secret under **Supabase Dashboard → Project Settings → API → JWT Settings**:

```bash
export ZDB_JWT_HS256_SECRET="<your-supabase-jwt-secret>"
export ZDB_JWT_ISSUER="https://<project-ref>.supabase.co/auth/v1"
export ZDB_JWT_AUDIENCE="authenticated"

./zig-out/bin/zdb-server --listen 0.0.0.0:7654 --data-dir /var/lib/zdb
```

### Mapping `sub` → `auth.uid` and `app_metadata.role`

Supabase tokens include `"sub": "<user-uuid>"`, `"role": "authenticated"`, and `"app_metadata": { "role": "editor", "org_id": "acme" }`:

- `sub` is automatically mapped to `auth.uid` by ZDB (`uid_claim = "sub"`).
- `app_metadata.role` is accessed as `auth.claims.app_metadata.role`.
- Because Supabase sets top-level `role: "authenticated"` on normal user JWTs, regular Supabase users cannot accidentally access ZDB `/admin/*` endpoints. For admin migrations (`zdb apply`), mint a dedicated service JWT with top-level `"role": "admin"` (or set `"admin": true` via a Supabase Custom Access Token Hook for trusted operator accounts).

### Verified RLS Policies (Supabase Claims)

```json
{
  "pattern": "/users/$userId/notes/$noteId",
  "can_get": "auth.authenticated && (auth.uid == $userId || auth.claims.app_metadata.role == 'admin')",
  "can_list": "auth.authenticated && (auth.uid == $userId || auth.claims.app_metadata.role == 'admin')",
  "can_create": "auth.authenticated && auth.uid == $userId && newRecord.author_id == auth.uid",
  "can_update": "auth.authenticated && (auth.uid == $userId || auth.claims.app_metadata.role == 'admin')",
  "can_delete": "auth.authenticated && (auth.uid == $userId || auth.claims.app_metadata.role == 'admin')"
}
```

---

## 5. Firebase Auth

Firebase ID tokens are standard `RS256` JWTs signed by Google's `securetoken` service account JWKS endpoint.

### Server Environment

```bash
export ZDB_JWKS_URL="https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com"
export ZDB_JWT_ISSUER="https://securetoken.google.com/<your-firebase-project-id>"
export ZDB_JWT_AUDIENCE="<your-firebase-project-id>"

./zig-out/bin/zdb-server --listen 0.0.0.0:7654 --data-dir /var/lib/zdb
```

### Setting Custom Claims (Firebase Admin SDK)

Custom claims set via `setCustomUserClaims` appear directly at the top level of the decoded Firebase ID token payload:

```ts
import { getAuth } from "firebase-admin/auth";

await getAuth().setCustomUserClaims(uid, {
  org_id: "org_acme",
  role: "admin",   // also grants ZDB /admin/* access if role === "admin"
  tier: "pro",
});
```

### Client Authentication (`@zdb/sdk`)

```ts
import { getAuth } from "firebase/auth";
import { ZdbClient } from "@zdb/sdk";

const idToken = await getAuth().currentUser!.getIdToken();
const client = new ZdbClient({ url: "wss://db.example.com/ws", token: idToken });
await client.connect();
```

### Verified RLS Policies (Firebase Claims)

Firebase puts the UID in `sub` (`auth.uid`) and custom claims directly under `auth.claims.*`:

```json
{
  "pattern": "/orgs/$orgId/items/$itemId",
  "can_get": "auth.authenticated && (auth.claims.org_id == $orgId || record.visibility == 'public')",
  "can_list": "auth.authenticated && auth.claims.org_id == $orgId",
  "can_create": "auth.authenticated && auth.claims.org_id == $orgId && auth.claims.email_verified == true && newRecord.owner == auth.uid",
  "can_update": "auth.authenticated && auth.claims.org_id == $orgId && (record.owner == auth.uid || auth.claims.role == 'admin')",
  "can_delete": "auth.authenticated && auth.claims.org_id == $orgId && (auth.claims.role == 'admin' || auth.claims.admin == true)"
}
```

---

## 6. BetterAuth & Custom HS256 (Including Local Dev Token Workflow)

### BetterAuth (JWKS Plugin — `EdDSA` / `ES256` / `RS256`)

BetterAuth's built-in `jwt()` plugin exposes a standard OIDC JWKS endpoint at `/api/auth/jwks` (defaulting to `EdDSA` Ed25519, which ZDB verifies natively via `std.crypto.sign.Ed25519`!).

```ts
// BetterAuth server config (auth.ts)
import { betterAuth } from "better-auth";
import { jwt } from "better-auth/plugins";

export const auth = betterAuth({
  plugins: [
    jwt({
      jwks: { keyPairConfig: { alg: "EdDSA", crv: "Ed25519" } },
      jwt: {
        issuer: "https://app.example.com",
        audience: "zdb",
        definePayload: ({ user }) => ({
          sub: user.id,
          role: user.role ?? "member",
          org_id: user.orgId ?? "",
        }),
      },
    }),
  ],
});
```

Configure `zdb-server` to trust BetterAuth's JWKS endpoint:

```bash
export ZDB_JWKS_URL="https://app.example.com/api/auth/jwks"
export ZDB_JWT_ISSUER="https://app.example.com"
export ZDB_JWT_AUDIENCE="zdb"

./zig-out/bin/zdb-server --listen 0.0.0.0:7654 --data-dir /var/lib/zdb
```

### Custom HS256 & Local `dev-token` Workflow

For internal microservices, CI pipelines, or local development with real JWT + RLS enforcement (without `--dev` anonymous bypass):

> [!IMPORTANT]
> **`zdb dev-token` defaults to `role: "admin"`**: Running `node cli/zdb.mjs dev-token` without flags mints a token for `--sub alice --role admin` (which satisfies `isAdminClaims` for `/admin/*` endpoints) using `ZDB_JWT_HS256_SECRET` (or the local dev fallback secret when unset). Always pass `--role member` (or another non-admin role) when testing regular user RLS restrictions, and never reuse the fallback dev secret outside localhost.

```bash
# 1. Start zdb-server with a static HS256 secret (>= 32 random bytes, read from env or --jwt-hs256-secret-file)
export ZDB_JWT_HS256_SECRET="dev-local-hs256-secret-key-at-least-32-bytes"
export ZDB_JWT_ISSUER="https://auth.local"
export ZDB_JWT_AUDIENCE="zdb"

./zig-out/bin/zdb-server --listen 127.0.0.1:7654 --data-dir ./zdb_data
```

```bash
# 2. Mint a local admin HS256 JWT via the ZDB CLI `dev-token` command (reads ZDB_JWT_HS256_SECRET from env)
export ZDB_TOKEN="$(node cli/zdb.mjs dev-token \
  --sub admin_1 \
  --role admin \
  --iss https://auth.local \
  --aud zdb \
  --ttl 3600)"

# 3. Apply declarative indexes, RLS policies, and memberships using ZDB_TOKEN
node cli/zdb.mjs apply -f zdb.json

# 4. Mint a non-admin user token to verify RLS isolation (explicitly override default admin role)
export USER_TOKEN="$(node cli/zdb.mjs dev-token \
  --sub bob \
  --role member \
  --iss https://auth.local \
  --aud zdb \
  --ttl 3600)"
```

#### Zero-Dependency Node.js HS256 Minting Snippet (Backend / Custom Issuer)

If your backend mints ZDB tokens directly in Node.js without third-party JWT libraries:

```js
import crypto from "node:crypto";

export function signZdbHs256Token({ secret, sub, iss, aud, role = "member", extraClaims = {}, ttlSec = 3600 }) {
  const now = Math.floor(Date.now() / 1000);
  const header = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url");
  const payload = Buffer.from(
    JSON.stringify({
      sub,
      iss,
      aud,
      iat: now,
      exp: now + ttlSec,
      role,
      ...extraClaims,
    }),
  ).toString("base64url");
  const sig = crypto.createHmac("sha256", secret).update(`${header}.${payload}`).digest("base64url");
  return `${header}.${payload}.${sig}`;
}
```

### Combining JWT Auth with ZDB Org Memberships (`isMember`)

For multi-tenant SaaS apps where org membership changes more frequently than JWT TTLs, store memberships in ZDB (`/admin/memberships`) so revocation and role changes take effect immediately without waiting for token expiration:

```json
{
  "pattern": "/orgs/$orgId/docs/$docId",
  "can_get": "isMember($orgId) || auth.claims.role == 'admin'",
  "can_list": "isMember($orgId) && (record.visibility == 'team' || record.owner == auth.uid)",
  "can_create": "isMember($orgId, ['owner', 'admin', 'editor']) && newRecord.owner == auth.uid",
  "can_update": "isMember($orgId, ['owner', 'admin']) || (isMember($orgId) && record.owner == auth.uid)",
  "can_delete": "isMember($orgId, ['owner', 'admin']) || auth.claims.role == 'admin'"
}
```

---

## 7. Production Verification Checklist

1. **Test token rejection first**: Verify an unauthenticated WebSocket or missing `Bearer` token returns `PERMISSION_DENIED` / `401` (never run `--dev` or `ZDB_ALLOW_ANONYMOUS_DEV=true` in production).
2. **Verify `iss` & `aud` exact match**: Decode a real token from your provider (`header.payload.signature`) and confirm `iss` (including trailing `/` for Auth0) and `aud` match `ZDB_JWT_ISSUER` and `ZDB_JWT_AUDIENCE`.
3. **Confirm JWKS direct URL**: Run `curl -fsSI "$ZDB_JWKS_URL"` and verify it returns `200 OK` directly (no `301`/`302` redirect) with valid `{"keys":[...]}` JSON under 256 KiB.
4. **Apply RLS policies with an admin token**: Post your policy bundle via `ZDB_TOKEN=<admin_jwt> node cli/zdb.mjs apply -f zdb.json` and confirm `200 OK` (any unsupported CEL construct fails fast at compile time).
5. **Verify cross-tenant isolation**: Authenticate two test users from different orgs (`org_a` vs `org_b`) and assert that `org_a` receives `PERMISSION_DENIED` when reading or writing `/orgs/org_b/...`.
