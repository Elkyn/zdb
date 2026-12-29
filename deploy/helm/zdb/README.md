# ZDB Core Helm Chart

Starter Helm chart for deploying a **ZDB Core StatefulSet** (3-node Raft HA by default, single-group or Multi-Raft) with persistent storage, role-separated `ZDB-ENC2` cluster secrets, and Prometheus metrics annotations.

## Prerequisites

- Kubernetes `1.26+`
- Helm `3.12+`
- A pre-created Kubernetes `Secret` (default name: `zdb-cluster-secret`) holding role-separated `>= 32`-byte AEAD keys:

```bash
kubectl create namespace zdb
kubectl -n zdb create secret generic zdb-cluster-secret \
  --from-literal=gateway-secret="$(openssl rand -hex 32)" \
  --from-literal=raft-secret="$(openssl rand -hex 32)"
```

## Quick Install

```bash
helm upgrade --install zdb deploy/helm/zdb \
  --namespace zdb \
  --create-namespace \
  --set config.jwtIssuer="https://auth.example.com/" \
  --set config.jwtAudience="zdb-api" \
  --set config.jwksUrl="https://auth.example.com/.well-known/jwks.json"
```

## Metrics & Prometheus Scraping

- `prometheus.io/port` is derived automatically from `service.adminPort` (falling back to `service.ports.httpAdmin`, default `8080`).
- Override the scrape port via `metrics.prometheusPort` or any annotation directly via `podAnnotations`.
- `metrics.requireAuth` defaults to `false` (`ZDB_METRICS_REQUIRE_AUTH=false`, matching `values.yaml`) so out-of-the-box pod-annotation Prometheus scraping (`prometheus.io/scrape`) returns `200 OK` inside a `NetworkPolicy`-isolated cluster.
- **Production hardening**: enable application-level metrics authentication with `--set metrics.requireAuth=true` (requiring a `role: "metrics"` or admin bearer JWT — fails closed if no JWT verifier is configured) and configure an authenticated Prometheus `ServiceMonitor` supplying bearer token credentials.

## Rolling Cluster Secret Rotation

`zdb-server` supports dual-key grace windows via `ZDB_GATEWAY_SECRET_PREV` (Gateway↔Core RPC) and `ZDB_RAFT_SECRET_PREV` (Core↔Core Raft). Because outbound `ZDB-ENC2` peer dials (`handshakeInitiatorForRole` in `server/cluster_crypto.zig`) always sign `ZDB-ENC2-INIT` with the **primary** secret while inbound responders accept **both** primary and `*_PREV`, **Phase 1 must keep `primary=OLD` and add `prev=NEW`** before promoting `primary=NEW` in Phase 2 — otherwise restarted Raft pods would dial not-yet-restarted peers with `NEW` (rejected), creating one-way peer links.

Follow this **4-phase cluster-safe order**:

```bash
NEW_GATEWAY_SECRET="$(openssl rand -hex 32)"
NEW_RAFT_SECRET="$(openssl rand -hex 32)"

# Phase 1 — Accept NEW on Core/Raft first (primary=OLD, prev=NEW):
# Every Core node still dials Raft peers with OLD while already accepting NEW
# from any peer or Gateway once restarted.
kubectl -n zdb create secret generic zdb-cluster-secret \
  --from-literal=gateway-secret="$OLD_GATEWAY_SECRET" \
  --from-literal=gateway-secret-prev="$NEW_GATEWAY_SECRET" \
  --from-literal=raft-secret="$OLD_RAFT_SECRET" \
  --from-literal=raft-secret-prev="$NEW_RAFT_SECRET" \
  --dry-run=client -o yaml | kubectl apply -f -

helm upgrade zdb deploy/helm/zdb \
  --namespace zdb \
  --reuse-values \
  --set secrets.gatewaySecretPrevKey=gateway-secret-prev \
  --set secrets.raftSecretPrevKey=raft-secret-prev
kubectl -n zdb rollout status statefulset/zdb

# Phase 2 — Promote NEW to Primary on Core/Raft (primary=NEW, prev=OLD):
# All Core peers already accept NEW (from Phase 1) and restarted pods still
# accept OLD via *_PREV, preventing any one-way Raft peer links.
kubectl -n zdb create secret generic zdb-cluster-secret \
  --from-literal=gateway-secret="$NEW_GATEWAY_SECRET" \
  --from-literal=gateway-secret-prev="$OLD_GATEWAY_SECRET" \
  --from-literal=raft-secret="$NEW_RAFT_SECRET" \
  --from-literal=raft-secret-prev="$OLD_RAFT_SECRET" \
  --dry-run=client -o yaml | kubectl apply -f -

helm upgrade zdb deploy/helm/zdb \
  --namespace zdb \
  --reuse-values \
  --set secrets.gatewaySecretPrevKey=gateway-secret-prev \
  --set secrets.raftSecretPrevKey=raft-secret-prev \
  --set podAnnotations.zdb-secret-rotation=phase-2
kubectl -n zdb rollout status statefulset/zdb

# Phase 3 — Roll stateless Gateway replicas onto NEW_GATEWAY_SECRET:
# All Core nodes already accept NEW; update Gateways to ZDB_GATEWAY_SECRET=$NEW_GATEWAY_SECRET,
# roll Gateway pods, and verify /readyz across Core and Gateways before Phase 4.

# Phase 4 — Revoke OLD (*_PREV) from Core/Raft and prune retired Secret keys:
helm upgrade zdb deploy/helm/zdb \
  --namespace zdb \
  --reuse-values \
  --set secrets.gatewaySecretPrevKey="" \
  --set secrets.raftSecretPrevKey="" \
  --set podAnnotations.zdb-secret-rotation=null
kubectl -n zdb rollout status statefulset/zdb

kubectl -n zdb create secret generic zdb-cluster-secret \
  --from-literal=gateway-secret="$NEW_GATEWAY_SECRET" \
  --from-literal=raft-secret="$NEW_RAFT_SECRET" \
  --dry-run=client -o yaml | kubectl apply -f -
```

> See [`docs/DEPLOY_TOPOLOGIES.md`](../../../docs/DEPLOY_TOPOLOGIES.md) for the full 4-phase rotation runbook and `--*-secret-file` volume-mount pattern.

## Backups & Failure Domain Warning

> **Important — Local Backup Failure Domain**: When `config.archiveEndpoint` is empty (the chart default), ZDB writes backup artifacts only to the pod's local PersistentVolume under `config.dataDir`. Because those files share the same disk, node, and availability zone as primary data, **local backups do not protect against PVC corruption, accidental volume deletion, or zone loss**.

For production disaster recovery and Point-In-Time Recovery (PITR), point `config.archiveEndpoint` at an external S3- or GCS-compatible object store in a separate failure domain and wire the archive credentials (and optional HMAC signing key) from your Kubernetes `Secret`:

```bash
kubectl -n zdb create secret generic zdb-cluster-secret \
  --from-literal=gateway-secret="$(openssl rand -hex 32)" \
  --from-literal=raft-secret="$(openssl rand -hex 32)" \
  --from-literal=archive-access-key-id="$AWS_ACCESS_KEY_ID" \
  --from-literal=archive-secret-access-key="$AWS_SECRET_ACCESS_KEY" \
  --from-literal=archive-signing-key="$(openssl rand -hex 32)" \
  --dry-run=client -o yaml | kubectl apply -f -
```

```yaml
# values-prod.yaml
config:
  archiveEndpoint: "https://s3.eu-west-1.amazonaws.com"
  archiveBucket: "acme-zdb-prod-backups"
  archiveRegion: "eu-west-1"
  backupIntervalSec: 3600
  blockCacheMb: 512

secrets:
  existingSecret: "zdb-cluster-secret"
  archiveAccessKeyIdKey: "archive-access-key-id"
  archiveSecretAccessKeyKey: "archive-secret-access-key"
  # Optional: STS session token (`ZDB_ARCHIVE_SESSION_TOKEN`) or bearer token (`ZDB_ARCHIVE_BEARER_TOKEN`)
  # archiveSessionTokenKey: "archive-session-token"
  # Optional: HMAC-SHA256 signing key (`ZDB_ARCHIVE_SIGNING_KEY`) for backup_meta.bin and WAL PITR manifests
  archiveSigningKeyKey: "archive-signing-key"

persistence:
  enabled: true
  storageClass: "gp3"
  size: 200Gi
```

Install with your production overrides:

```bash
helm upgrade --install zdb deploy/helm/zdb \
  --namespace zdb \
  -f values-prod.yaml
```

> **Alternative**: If you use IRSA / Workload Identity or a separate Secret, pass additional environment variables or `envFrom` sources via `extraEnv` / `extraEnvFrom`.

## Key Values

| Parameter | Default | Description |
| :--- | :--- | :--- |
| `replicaCount` | `3` | Number of `zdb-core` StatefulSet replicas |
| `image.repository` | `ghcr.io/ludoviclafole/zdb-core` | Container image repository |
| `image.tag` | `"0.1.0"` | Container image tag |
| `podSecurityContext` | `runAsNonRoot: true`, `seccompProfile: RuntimeDefault` | Pod-level security context (`uid/gid/fsGroup: 10001`, `RuntimeDefault` seccomp) |
| `containerSecurityContext` | `readOnlyRootFilesystem: true`, `drop: [ALL]` | Hardened container security context (`allowPrivilegeEscalation: false`, `runAsNonRoot: true`, `RuntimeDefault` seccomp, paired with writable `/tmp` `emptyDir`) |
| `service.adminPort` | `""` | Optional override for admin HTTP port (defaults to `service.ports.httpAdmin`) |
| `service.ports.httpAdmin` | `8080` | Admin HTTP / health / metrics port |
| `service.ports.coreRpc` | `9090` | Internal binary RPC port for stateless gateways |
| `service.ports.raft` | `9100` | Raft peer consensus port |
| `metrics.requireAuth` | `false` | Sets `ZDB_METRICS_REQUIRE_AUTH` (set `true` in hardened production with authenticated Prometheus scraping) |
| `metrics.prometheusScrape` | `true` | Emit default `prometheus.io/*` pod annotations |
| `metrics.prometheusPort` | `""` | Optional override for `prometheus.io/port` (defaults to `service.adminPort` / `httpAdmin`) |
| `config.blockCacheMb` | `256` | SSTable block cache size in MiB |
| `config.archiveEndpoint` | `""` | External S3/GCS-compatible archive URL (empty = local PVC only; also accepts `archive.enabled=true` + `archive.endpoint`) |
| `config.archiveBucket` | `zdb-backups` | Archive bucket name |
| `config.archiveRegion` | `""` | Optional S3 region (`ZDB_ARCHIVE_REGION`) for AWS SigV4 signing |
| `secrets.existingSecret` | `zdb-cluster-secret` | Name of Kubernetes Secret with `gateway-secret` and `raft-secret` |
| `secrets.gatewaySecretPrevKey` | `""` | Optional Secret key injected as `ZDB_GATEWAY_SECRET_PREV` (`optional: true`) during rolling rotation |
| `secrets.raftSecretPrevKey` | `""` | Optional Secret key injected as `ZDB_RAFT_SECRET_PREV` (`optional: true`) during rolling rotation |
| `secrets.archiveAccessKeyIdKey` | `""` | Optional Secret key injected as `ZDB_ARCHIVE_ACCESS_KEY_ID` (AWS SigV4) |
| `secrets.archiveSecretAccessKeyKey` | `""` | Optional Secret key injected as `ZDB_ARCHIVE_SECRET_ACCESS_KEY` (AWS SigV4) |
| `secrets.archiveSessionTokenKey` | `""` | Optional Secret key injected as `ZDB_ARCHIVE_SESSION_TOKEN` (`optional: true`) |
| `secrets.archiveSigningKeyKey` | `""` | Optional Secret key injected as `ZDB_ARCHIVE_SIGNING_KEY` (HMAC-SHA256 backup & WAL PITR integrity) |
| `secrets.archiveBearerTokenKey` | `""` | Optional Secret key injected as `ZDB_ARCHIVE_BEARER_TOKEN` |
| `extraEnv` | `[]` | Additional container `env` entries appended to `zdb-core` |
| `extraEnvFrom` | `[]` | Additional container `envFrom` sources (`secretRef` / `configMapRef`) |
| `persistence.size` | `100Gi` | PersistentVolumeClaim size per replica |

## Validation

```bash
helm lint deploy/helm/zdb
helm template zdb deploy/helm/zdb
```
