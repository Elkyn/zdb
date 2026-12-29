# Security Policy

## Supported Versions

Security fixes and patches are actively maintained for the following ZDB release series:

| Version | Supported |
| :--- | :--- |
| `0.1.x` | Yes |
| `< 0.1.0` | No |

---

## Reporting a Vulnerability

**Please do not report security vulnerabilities via public GitHub issues, pull requests, or public discussions.**

Instead, report suspected vulnerabilities privately using **GitHub Security Advisories** (`Security` → `Advisories` → `Report a vulnerability` on this repository).

When submitting a report, please include:

- The affected ZDB version or commit SHA and server mode (`--mode=single-node`, `--mode=core`, or `--mode=gateway`).
- A clear description of the vulnerability and its security impact (e.g., auth bypass, RLS leak, privilege escalation, denial of service, backup/WAL integrity bypass).
- Minimal reproduction steps, configuration flags/environment variables, or a proof-of-concept test case.
- Any suggested mitigations or patches, if available.

### Disclosure & Response Targets

- **Initial acknowledgement**: within 48 hours.
- **Triage & severity assessment**: within 5 business days.
- **Coordinated disclosure**: we will work with you to validate a fix, publish a security advisory, and credit your discovery (if desired) once a patched release is available.

---

## Security Model Summary

ZDB is designed with defense-in-depth across client authentication, query execution, inter-node replication, backups, and operational endpoints:

### 1. Strict RFC 8725 JWT & OIDC JWKS Verification
- Supports `HS256`, `RS256`, `ES256`, and `EdDSA` tokens with strict RFC 8725 validation, including `exp` enforcement (supporting fractional `exp` timestamps) and `iss` / `aud` checks whenever `ZDB_JWT_ISSUER` or `ZDB_JWT_AUDIENCE` are configured.
- `JwksFetcher` retrieves OIDC key sets over `https://` (`ZDB_JWKS_URL`) with a 256 KiB response size cap, network timeouts, a 5-minute TTL cache, and a 10-second anti-DoS cooldown on unknown `kid` refreshes.
- In split Core + Gateway deployments, Core nodes independently verify forwarded client JWTs (defense-in-depth), and `--mode=gateway` refuses symmetric `ZDB_JWT_HS256_SECRET` by default (`error.UnsafeGatewayHs256`), requiring asymmetric public-key OIDC JWKS (`ZDB_JWKS_URL`: `RS256`, `ES256`, or `EdDSA`) so stateless Gateways hold zero client-signing authority (`--unsafe-gateway-hs256` / `ZDB_UNSAFE_GATEWAY_HS256=true` is a dev/testing-only escape hatch).

### 2. Compiled Pre-`LIMIT` Row-Level Security (RLS)
- Compiled V1 RLS predicates are injected and evaluated **before `LIMIT`** so unauthorized records are never counted toward pagination or result windows, preventing hidden-record count oracles.
- Non-admin query explain diagnostics (`EXPLAIN_REQ` / `.explain()`) are redacted so internal index cardinality and filtered row counts are not leaked to untrusted callers.

### 3. Role-Separated `ZDB-ENC2` AEAD Inter-Node Transport
- Inter-node channels use the forward-secret `ZDB-ENC2` handshake: ephemeral X25519 key exchange + HKDF-SHA256 key derivation + ChaCha20-Poly1305 AEAD, bound to peer role and node identity.
- Trust domains are strictly separated with distinct `>= 32`-byte secrets:
  - `ZDB_GATEWAY_SECRET` for Gateway↔Core RPC (`ZDB_GATEWAY_SECRET_PREV` for zero-downtime key rotation).
  - `ZDB_RAFT_SECRET` for Core↔Core Raft consensus (`ZDB_RAFT_SECRET_PREV` for zero-downtime key rotation).
- Stateless Gateways only ever receive `ZDB_GATEWAY_SECRET` and must never be given `ZDB_RAFT_SECRET` or network access to Raft peer port `9100`.

### 4. SHA-256 & Optional HMAC-SHA256 Verified Backups and PITR
- Backups use collision-resistant immutable IDs (`auto-{epoch}-{timestamp_ms}-{caller_seq}-{global_seq}-{rand_hex}`) and undergo per-file SHA-256 verification during `zdb-server restore`.
- Restores execute via an isolated staging directory swap (preventing post-backup WAL resurrection) and automatically increment `database_epoch` so stale offline clients are forced to resync.
- Optional HMAC-SHA256 authentication covers backup descriptors (`backup_meta.bin`) **and** archived WAL manifests & segments whenever a signing key is configured: pass `--archive-signing-key-file`, `ZDB_ARCHIVE_SIGNING_KEY_FILE`, or `ZDB_ARCHIVE_SIGNING_KEY` to `zdb-server`, and `--archive-signing-key-file` / `--signing-key-file`, `ZDB_ARCHIVE_SIGNING_KEY_FILE`, or `ZDB_ARCHIVE_SIGNING_KEY` to `zdb-server restore`. Prefer secret-file flags or environment variables over raw CLI flags to avoid exposing keys in `ps`.

### 5. Non-Loopback `--dev` Guard & Browser Origin Policy
- Across all server modes (`single-node`, `core`, and `gateway`), `--dev` / `--allow-anonymous-dev` binds to `127.0.0.1:7654` by default and **unconditionally refuses to start** (`UnsafeDevBind`) on any non-loopback address unless `--unsafe-dev-bind` (`ZDB_UNSAFE_DEV_BIND=true`) is explicitly provided.
- **Principal-scoped & anonymous receipt namespaces**: Post-upgrade mutation idempotency receipts are scoped by authenticated principal `sub` so authenticated principals cannot collide with or observe one another's post-upgrade receipts (a safe legacy fallback exists strictly for pre-upgrade raw-key receipts with `request_hash == null`). In `--dev` / `--allow-anonymous-dev` anonymous mode, unauthenticated callers share the single anonymous principal receipt namespace — never enable `--dev`, `--allow-anonymous-dev`, or `--unsafe-dev-bind` in multi-user production; always configure JWT/JWKS verification on production deployments.
- **Browser `Origin` Policy**: HTTP and WebSocket endpoints accept same-host `http://<Host>` and `https://<Host>` origins (supporting TLS-terminating reverse proxies). Cross-origin browser SPAs must be explicitly allowlisted via `--allowed-origins` / `ZDB_ALLOWED_ORIGINS`; wildcard `*` origins are rejected.

### 6. `/metrics` Authentication & Network Isolation
- `GET /metrics` and `GET /metrics?format=json` support unified application-level authentication across `single-node`, `core`, and `gateway` modes via `--metrics-require-auth` / `ZDB_METRICS_REQUIRE_AUTH=true`. When enabled, callers must present a verified monitoring (`role: "metrics"`) or admin bearer JWT; if enabled without a configured JWT verifier (`ZDB_JWKS_URL` / `ZDB_JWT_HS256_SECRET`), ZDB fails closed rather than serving unauthenticated metrics.
- In `gateway` mode, `GET /metrics` also requires an authenticated monitoring (`role: "metrics"`) or admin bearer JWT whenever JWT verification is configured and anonymous dev access is disabled.
- As defense-in-depth, restrict `/metrics` at the network boundary using loopback/VPC binding, Kubernetes `NetworkPolicy` (see `deploy/k8s-core-statefulset.yaml`), or an edge reverse proxy returning `403 Forbidden` to external clients (see `deploy/Caddyfile.example`).

---

## Threat Model & Trust Boundaries

ZDB enforces explicit security boundaries assuming adjacent infrastructure (edge gateways, object storage, local browsers, and untrusted network segments) may be partially compromised:

| # | Threat / Trust Boundary | Security Controls & Invariants |
| :--- | :--- | :--- |
| **1** | **Compromised Stateless Gateway** (`--mode=gateway`) | Core nodes treat Gateways as untrusted forwarders for user identity: Core independently re-verifies every forwarded client JWT (signature, `exp`, `iss`, `aud`, `sub`, admin/metrics claims) and evaluates compiled RLS rules locally. To prevent a compromised Gateway from minting Core admin JWTs via a shared symmetric key, `--mode=gateway` **fails closed** (`error.UnsafeGatewayHs256`) if `ZDB_JWT_HS256_SECRET` is configured, requiring asymmetric public-key `--jwks-url` (`RS256`/`ES256`/`EdDSA`) so Gateways hold zero client-signing authority (explicit `--unsafe-gateway-hs256` / `ZDB_UNSAFE_GATEWAY_HS256` opt-in is strictly for local dev/testing). Gateways receive only `ZDB_GATEWAY_SECRET` — never `ZDB_RAFT_SECRET` and never network reachability to Raft port `9100` — preventing a compromised edge replica from forging client claims, bypassing RLS, or injecting Raft entries. |
| **2** | **Compromised Object Store** (`ZDB_ARCHIVE_ENDPOINT`) | Per-file SHA-256 verification detects bit-rot or silent truncation on every restored SSTable and WAL segment. When `ZDB_ARCHIVE_SIGNING_KEY` (`ZDB_ARCHIVE_SIGNING_KEY_FILE` / `--archive-signing-key-file`) is configured, backup descriptors (`backup_meta.bin`) **and** archived WAL manifests & segments are HMAC-SHA256 authenticated and verified in constant time: tampered or unsigned backup descriptors, SSTables, and archived WAL manifests/segments are rejected (and restore refuses to ignore an HMAC-authenticated descriptor when no signing key is provided); rollback/freshness protection against an object-store attacker substituting an older validly-signed manifest requires bucket-level immutability / Object Lock. All artifacts are verified inside an isolated staging directory before atomic cutover so malicious archive contents never corrupt live data. |
| **3** | **Local `--dev` Loopback Confinement & Browser Origins** | `--dev` / `--allow-anonymous-dev` binds `127.0.0.1:7654` by default and fails closed (`UnsafeDevBind`) on any non-loopback listen address unless `--unsafe-dev-bind` is explicitly passed; unauthenticated callers in anonymous mode share the anonymous principal receipt namespace. HTTP/WebSocket request validation enforces strict loopback `Host` checking in `--dev`, RFC 6454 `Origin` validation (allowing same-host `http://<Host>` and `https://<Host>`, requiring explicit `--allowed-origins` / `ZDB_ALLOWED_ORIGINS` for cross-origin SPAs, and rejecting wildcard `*`), and CSRF guards on mutating/admin endpoints to defeat DNS rebinding and cross-site browser attacks. |
| **4** | **Shared-PSK Cluster Transport (`ZDB-ENC2`)** | Gateway↔Core (`ZDB_GATEWAY_SECRET`) and Core↔Core Raft (`ZDB_RAFT_SECRET`) links perform a forward-secret `ZDB-ENC2` handshake: ephemeral X25519 key exchange + HKDF-SHA256 session keys + ChaCha20-Poly1305 AEAD, bound to channel role and validated against the expected `peer_node_id`. A peer holding keys for another domain or presenting an unexpected `peer_node_id` is rejected before session establishment. |
| **5** | **ZDB Studio Browser Surface (`/studio`)** | Embedded Studio UI is served with a strict Content Security Policy (`script-src 'self'`, `object-src 'none'`, `base-uri 'none'`, `frame-ancestors 'none'`) alongside `X-Frame-Options: DENY` and `X-Content-Type-Options: nosniff`, blocking inline script injection, XSS pivoting, and clickjacking. |
| **6** | **Host Process & Secret Hygiene (`--*-secret-file`)** | Prefer `--*-secret-file` flags (e.g., `--jwt-hs256-secret-file`, `--gateway-secret-file`, `--gateway-secret-prev-file`, `--raft-secret-file`, `--raft-secret-prev-file`, `--cluster-secret-file`, `--archive-signing-key-file`, mounted from `0400` Kubernetes/host Secret files) or environment variables (`ZDB_*` / `ZDB_*_FILE`) over inline CLI arguments so secrets are never leaked via `ps`, `/proc/<pid>/cmdline`, or shell history. `ServerConfig` zeroes secret buffers on shutdown with `std.crypto.secureZero`. |
