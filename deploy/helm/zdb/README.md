# Hemefox cores on Kubernetes

The chart creates a StatefulSet, a service for private RPC and HTTP, and a headless service for Raft. The default cluster has three voting replicas. Each replica requests a 100 GiB persistent volume. Keep the RPC, Raft and administration ports private.

## Prepare a deployment

Use Kubernetes 1.26 or newer and Helm 3.12 or newer. Build an image from the repository root and make it available to your cluster. Replace the example registry, tag, identity provider and storage settings with your own.

```sh
docker build -f deploy/Dockerfile.core -t registry.example.org/hemefox-core:local .
```

Create a namespace and have your secret manager provision `hemefox-core-keys` there. The keys `gateway-secret` and `raft-secret` must be independent random values at least 32 bytes long. Only the cores receive the Raft secret. Keep the issuer and audience consistent between cores and gateways.

Save the following as `values-core.yaml` for a new cluster.

```yaml
fullnameOverride: hemefox-core
image:
  repository: registry.example.org/hemefox-core
  tag: local
config:
  jwtIssuer: "https://identity.example.org/"
  jwtAudience: "documents"
  jwksUrl: "https://identity.example.org/.well-known/jwks.json"
secrets:
  existingSecret: hemefox-core-keys
metrics:
  requireAuth: true
  prometheusScrape: false
```

```sh
helm lint deploy/helm/zdb -f values-core.yaml
helm template hemefox deploy/helm/zdb -n hemefox -f values-core.yaml
helm upgrade --install hemefox deploy/helm/zdb -n hemefox -f values-core.yaml
kubectl -n hemefox rollout status statefulset/hemefox-core
```

The chart derives peer addresses from the StatefulSet and namespace. Keep the release name, namespace, volume identity and Raft group count stable for existing data. Use the [deployment guide](../../../docs/DEPLOY_TOPOLOGIES.md) to verify readiness and replication.

## Monitoring

The default admin port is 8080. The chart enables annotation-based scraping by default with `metrics.requireAuth=false`. The example disables anonymous scraping and requires a token. Configure a private collector with a verified `metrics` or administrator token for `/metrics`. Use `/healthz` for liveness and `/readyz` before directing traffic to a pod.

## Rotate a key

Use `secrets.gatewaySecretPrevKey` or `secrets.raftSecretPrevKey` to name an additional entry in the Kubernetes Secret. Follow the [rotation sequence](../../../docs/DEPLOY_TOPOLOGIES.md#rotate-internal-secrets) for one role at a time. The previous-key entry holds the incoming key during the first rollout. Switch the primary and previous values only after all receivers accept both.

Secret values enter the pods as environment variables. When a Secret changes without a change to the pod template, trigger a rolling restart. Check readiness and the replication position of each core before continuing. After retiring the old key, clear the previous-key setting and remove the unused Secret entry.

## Backups

By default the archive endpoint is empty. A local backup shares its volume with the primary data. To recover from volume loss, choose a separate storage system and test a restore before relying on it. Add the following settings to the corresponding mappings in `values-core.yaml`. The named credentials must exist in the same Secret. Keep an independent copy of the archive signing key.

```yaml
config:
  archiveEndpoint: "https://s3.eu-west-1.amazonaws.com"
  archiveBucket: "example-documents-archive"
  archiveRegion: "eu-west-1"
  backupIntervalSec: 3600
secrets:
  archiveAccessKeyIdKey: archive-access-key-id
  archiveSecretAccessKeyKey: archive-secret-access-key
  archiveSigningKeyKey: archive-signing-key
```

See the [chart values](values.yaml) for resource limits, additional credential sources, service ports and persistence options. The [restore procedure](../../../docs/DEPLOY_TOPOLOGIES.md#back-up-and-restore) requires a separate destination.
