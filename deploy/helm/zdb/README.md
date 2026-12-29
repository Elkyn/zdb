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
- `metrics.requireAuth` defaults to `true` (`ZDB_METRICS_REQUIRE_AUTH=true`), so Prometheus must supply a monitoring/admin bearer JWT when scraping `/metrics`.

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
| `metrics.requireAuth` | `true` | Sets `ZDB_METRICS_REQUIRE_AUTH` |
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
