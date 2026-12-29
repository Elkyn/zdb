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

## Zero-Downtime Cluster Secret Rotation

`zdb-server` supports dual-key grace windows via `ZDB_GATEWAY_SECRET_PREV` (Gateway↔Core RPC) and `ZDB_RAFT_SECRET_PREV` (Core↔Core Raft) so `ZDB-ENC2` transport secrets can be rotated with zero dropped connections:

```bash
# 1. Stage the new primary secrets alongside the previous keys in zdb-cluster-secret
kubectl -n zdb create secret generic zdb-cluster-secret \
  --from-literal=gateway-secret="$(openssl rand -hex 32)" \
  --from-literal=gateway-secret-prev="$OLD_GATEWAY_SECRET" \
  --from-literal=raft-secret="$(openssl rand -hex 32)" \
  --from-literal=raft-secret-prev="$OLD_RAFT_SECRET" \
  --dry-run=client -o yaml | kubectl apply -f -

# 2. Wire ZDB_GATEWAY_SECRET_PREV / ZDB_RAFT_SECRET_PREV into Core & Gateway pods and run a rolling restart
kubectl -n zdb rollout restart statefulset/zdb-core
kubectl -n zdb rollout status statefulset/zdb-core

# 3. After all Core and Gateway replicas have switched to the new primary keys, remove the *_PREV entries and roll once more
```

> See [`docs/DEPLOY_TOPOLOGIES.md`](../../../docs/DEPLOY_TOPOLOGIES.md) for the full 3-phase rotation runbook and `--*-secret-file` volume-mount pattern.

## Backups & Failure Domain Warning

> **Important — Local Backup Failure Domain**: When `config.archiveEndpoint` is empty (the chart default), ZDB writes backup artifacts only to the pod's local PersistentVolume under `config.dataDir`. Because those files share the same disk, node, and availability zone as primary data, **local backups do not protect against PVC corruption, accidental volume deletion, or zone loss**.

For production disaster recovery and Point-In-Time Recovery (PITR), point `config.archiveEndpoint` at an external S3- or GCS-compatible object store in a separate failure domain:

```yaml
# values-prod.yaml
config:
  archiveEndpoint: "https://s3.eu-west-1.amazonaws.com"
  archiveBucket: "acme-zdb-prod-backups"
  backupIntervalSec: 3600
  blockCacheMb: 512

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

## Key Values

| Parameter | Default | Description |
| :--- | :--- | :--- |
| `replicaCount` | `3` | Number of `zdb-core` StatefulSet replicas |
| `image.repository` | `ghcr.io/ludoviclafole/zdb-core` | Container image repository |
| `image.tag` | `"0.1.0"` | Container image tag |
| `service.adminPort` | `""` | Optional override for admin HTTP port (defaults to `service.ports.httpAdmin`) |
| `service.ports.httpAdmin` | `8080` | Admin HTTP / health / metrics port |
| `service.ports.coreRpc` | `9090` | Internal binary RPC port for stateless gateways |
| `service.ports.raft` | `9100` | Raft peer consensus port |
| `metrics.requireAuth` | `false` | Sets `ZDB_METRICS_REQUIRE_AUTH` (set `true` in hardened production with authenticated Prometheus scraping) |
| `metrics.prometheusScrape` | `true` | Emit default `prometheus.io/*` pod annotations |
| `metrics.prometheusPort` | `""` | Optional override for `prometheus.io/port` (defaults to `service.adminPort` / `httpAdmin`) |
| `config.blockCacheMb` | `256` | SSTable block cache size in MiB |
| `config.archiveEndpoint` | `""` | External S3/GCS-compatible archive URL (empty = local PVC only) |
| `config.archiveBucket` | `zdb-backups` | Archive bucket name |
| `secrets.existingSecret` | `zdb-cluster-secret` | Name of Kubernetes Secret with `gateway-secret` and `raft-secret` |
| `persistence.size` | `100Gi` | PersistentVolumeClaim size per replica |

## Validation

```bash
helm lint deploy/helm/zdb
helm template zdb deploy/helm/zdb
```
