# Deploying Hemefox

Use a single node when one machine can own the data. Run a Raft cluster when the database must survive the loss of a core. A gateway accepts HTTP and WebSocket connections and forwards work to cores. Adding gateways increases connection capacity. It does not add storage replicas.

| Mode | Data ownership | Network |
| --- | --- | --- |
| Embedded | The application opens the engine and holds the directory lock | No listener |
| `single-node` | One server owns the directory | HTTP and WebSocket |
| `core` | Each replica has its own local directory | HTTP, private core RPC and optionally Raft |
| `gateway` | Cores own storage. Subscriptions and connections live in the gateway process | HTTP, WebSocket and outbound core RPC |

## Start a local server

Build with Blood 0.0.28 from the repository root.

```sh
scripts/build.sh server
build/bin/hemefox --dev --data-dir ./hemefox_data
```

Open [Studio](http://127.0.0.1:7654/studio) or call `curl -fsS http://127.0.0.1:7654/healthz` from another terminal. Development mode permits anonymous access and local administration. Use an empty directory for experiments. Keep this listener on loopback.

The server binds `127.0.0.1:7654` by default. The private core RPC and Raft defaults are `127.0.0.1:7655` and `127.0.0.1:7656`. Explicit flags override `HEMEFOX_` environment variables. With no explicit HTTP address, `PORT` selects a port and binds all interfaces outside anonymous or development mode. Set `--listen` or `HEMEFOX_HTTP_ADDR` to control the interface.

A gateway verifies a bearer token locally before contacting a core for the first policy version. An invalid token gets HTTP 401. If no core can supply the initial version, authenticated HTTP requests, including `/metrics`, get HTTP 503. Use `/healthz` for liveness and `/readyz` before routing traffic. A successful gateway readiness check covers one core. Monitor each core separately to see degraded replicas and individual Raft groups.

## Operate a single node

Use a dedicated directory on a filesystem with local file locks, durable file and directory sync, and atomic rename. Give the service account access to the directory and its parents. Keep free space for a temporary copy of the files involved in compaction and for accumulated WAL segments if the archive is unavailable. [Storage and recovery](STORAGE.md) describes the lock lifetime, sync modes, recovery diagnostics and capacity limits.

In this example, the TLS proxy runs on the same host. Set the issuer, audience and public key source to the values used by your [identity provider](AUTH_PROVIDERS.md). Configure read and write policies before granting clients access.

```sh
export HEMEFOX_DATA_DIR=/var/lib/hemefox
export HEMEFOX_HTTP_ADDR=127.0.0.1:7654
export HEMEFOX_JWKS_URL=https://identity.example.org/keys
export HEMEFOX_JWT_ISSUER=https://identity.example.org
export HEMEFOX_JWT_AUDIENCE=documents
export HEMEFOX_METRICS_REQUIRE_AUTH=true
build/bin/hemefox --mode=single-node
```

Terminate HTTPS and WSS at a trusted reverse proxy. Forward WebSocket upgrades and preserve the public `Host`. A browser origin matching the host over HTTP or HTTPS is accepted. List additional exact origins in `HEMEFOX_ALLOWED_ORIGINS`, separated by commas. A wildcard does not grant access. Restrict administration and monitoring routes at the proxy.

## Replicate across three cores

Assign each core a stable positive numeric ID, a persistent volume and a private address. Use the same peer list, group count and JWT settings on every core. Keep the RPC and Raft listeners off the public network. Prepare separate gateway and Raft secrets with at least 32 bytes each. Mount them as read-only files accessible to the service account.

The example uses three DNS names on a private network. Repeat the command with the corresponding `--node-id` on each host. Reusing the same path on separate local disks is safe. Sharing one volume between processes is unsupported.

```sh
export HEMEFOX_PEERS=1=core1:7656,2=core2:7656,3=core3:7656
build/bin/hemefox --mode=core --node-id=1 --raft-enabled \
  --data-dir=/var/lib/hemefox --listen=127.0.0.1:7654 \
  --core-rpc-listen=0.0.0.0:7655 --raft-listen=0.0.0.0:7656 \
  --raft-secret-file=/run/secrets/raft \
  --gateway-secret-file=/run/secrets/gateway
```

A three-replica group needs two voting replicas for a majority. The default is one group. Set `--raft-groups` at creation to use multiple groups. Each group elects its own leader. Do not change the group count on an existing data set. Before taking another replica down, verify that every group has a leader and that the restarted replica has caught up.

On the gateway hosts, configure the JWT issuer, audience and JWKS source as above. Point the proxy at the gateway HTTP listener. Mount only the gateway secret there.

```sh
build/bin/hemefox --mode=gateway --node-id=gateway-1 \
  --listen=127.0.0.1:7654 \
  --core-endpoints=core1:7655,core2:7655,core3:7655 \
  --gateway-secret-file=/run/secrets/gateway
```

A gateway restart disconnects its clients. Clients must authenticate again and follow the [subscription recovery procedure](REALTIME.md#subscribe-and-resume). Use a rolling restart and leave enough connection capacity for reconnects on the remaining gateways.

For a Kubernetes deployment, the [Helm guide](../deploy/helm/zdb/README.md) covers the three-core StatefulSet, private services and secret references. Set the image to a build you have made available to your cluster.

### Rotate internal secrets

The gateway and Raft key files have corresponding `--gateway-secret-prev-file` and `--raft-secret-prev-file` options. During a rotation the receiver can accept either key. The sender uses its primary key.

1. Install the new value in the previous-key slot on every core, leaving the old primary active. Restart and verify one core at a time.
2. Once every core accepts both values, make the new key primary and put the old value in the previous-key slot. Roll the cores again.
3. For a gateway key change, restart the gateways with the new primary. Check reconnection, reads and an authorized write through each gateway.
4. Remove the old value and previous-key setting from every core. Verify each replica before continuing.

## Monitor the service

| Endpoint | Use |
| --- | --- |
| `GET /healthz` | Process liveness |
| `GET /readyz` | A gateway needs at least one core reporting ready. A failed storage barrier or a halted Raft apply takes the affected core out of service. |
| `GET /metrics` | Prometheus text |
| `GET /metrics?format=json` | JSON metrics |

In single-node, Core, and Gateway modes, an unauthenticated readiness response contains only `{"ready":true}` or `{"ready":false}`. Check the HTTP status too. A ready service returns 200 and an unavailable service returns 503.

With `--metrics-require-auth`, use a verified metrics or administrator token. Monitor write stalls, commit latency, WAL retention, disk use, archive errors and slow subscribers. A successful liveness probe alone says nothing about the recovery point of a backup. Periodically restore a backup on an isolated host and check a known record and its permissions.

Read storage counters from each core. `file_fullfsync_total` and `file_fdatasync_total` count successful primary file syncs. `file_fsync_fallback_total` counts successful fallback syncs. Investigate any increase in `file_barrier_failures_total`. Directory syncs are separate. The WAL counters `wal_segment_syncs_total` and `wal_watermark_syncs_total` track segment and separate watermark barriers. The default `wal_separate_watermark=0` keeps the watermark inline. Compare samples from the same process lifetime.

## Back up and restore

Use an archive endpoint outside the data volume. A directory path, a `file://` URL or an HTTP object-store endpoint selects the backend. Set `--archive-bucket` explicitly when several services share an endpoint. Use a separate namespace for each database. Replicas of a database use distinct node IDs. Preserve the signing key separately from the archive.

```sh
build/bin/hemefox --data-dir=/var/lib/hemefox \
  --archive-endpoint=/mnt/archive --archive-bucket=documents \
  --archive-signing-key-file=/run/secrets/archive \
  --backup-interval-sec=3600
```

An explicit archive endpoint enables continuous WAL uploads. `--backup-interval-sec` schedules checkpoints. Its default of zero disables periodic checkpoints. The maximum is 9,223,372,036 seconds. If a write stall prevents capture, the scheduler tries again after 50 ms, 200 ms and 800 ms, checking leadership before each attempt. This retry policy applies only before capture. `zdb_backup_deferrals_total` counts each stall before capture, including manual HTTP and RPC requests. A manual stall returns a busy response and leaves `zdb_backup_failures_total` unchanged. A scheduled run adds one to `zdb_backup_failures_total` if it exhausts all three retries or fails for another reason. A successful retry or a leadership change adds no failure. A failed upload waits for the next scheduled run. A local archive beneath the data directory shares the same disk failure risk. An administrator can also request a checkpoint with `POST /admin/backup` and a JSON body such as `{"backup_id":"nightly-20270101"}`.

Use a new checkpoint name on each attempt. Reserve a separate bucket or namespace per database and require conditional PUT support on HTTP backends. A partial upload can reserve its name without publishing a backup. Check for `backup_meta.bin` and perform a test restore before counting a checkpoint as usable. See [backup publication and upload volume](STORAGE.md#backup-names-and-publication) for the storage requirements, monitoring counters and `--archive-min-bytes` setting.

Restore to an unused directory outside the local archive. Keep the archive outside the destination too. For a backup ID, supply `--endpoint` or `HEMEFOX_BACKUP_ENDPOINT`. You can also give a local checkpoint path such as `/mnt/archive/documents/backups/nightly-20270101` in place of the ID and omit the endpoint.

Select the archive node that produced the checkpoint if it differs from the default. Use `--target-seq` for an inclusive sequence bound, `--target-time` for a UTC observation time, or `--replay-wal` for the available log. Omit all three for the checkpoint alone.

```sh
build/bin/hemefox restore nightly-20270101 \
  --data-dir=/var/lib/hemefox-recovered --endpoint=/mnt/archive \
  --bucket=documents --signing-key-file=/run/secrets/archive \
  --target-time=2027-01-01T12:00:00Z
```

Restore verifies the checkpoint and the selected log range, then advances the database epoch. Start the restored directory in isolation. Check the epoch, recovered sequence and application records before switching traffic. Keep the source directory intact until those checks succeed. For an interrupted replacement or a cleanup error, follow [the recovery procedure](STORAGE.md#interrupted-restore). HTTP restore requires a configured `--restore-root` and a separate eligible target.

## Local checks

```sh
scripts/build.sh tools
blood test --release --timeout 600 -k ServerConfig -k raft_net -k PITR
node bench/compare/run_gateway_load.mjs --raft --prebuilt
```

The last command starts three local cores and two gateways with temporary data. It measures client delivery on loopback. It cannot predict latency across zones, through a TLS proxy or under a physical machine failure.
