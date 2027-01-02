# Realtime subscriptions

Hemefox serves binary WebSocket requests on `/ws` and `/v1/ws`. Use a TLS terminator for connections outside a trusted host. With an `Authorization: Bearer …` header, subscribe as soon as the HTTP upgrade succeeds. The server sends no separate acknowledgement for that token. If you connect without a token, send `AuthReq` and wait for a successful `AuthResp` before subscribing.

## Subscribe and resume

A subscription follows one document, the direct children of a collection, or a query. Send a `SubscribeReq` with the path and kind. For a query, include its filters, order and limit. Read the initial records and any replayed changes from `SubscribeAck`. Match live `SubscribeDelta` messages by the returned subscription ID. The server holds new events in its bounded queue until it writes the acknowledgement. A gateway keeps each route tied to one core connection. A core reconnect requires fresh routes, even if the endpoint stays the same.

Each subscription reads one partition and follows its journal. Collection-group, aggregate, geographic, vector, hybrid and scored searches use the query API. A query page cursor cannot resume a subscription. Live queries support counts and full-text filters. A refill scans up to 1,000 authorized records per branch for a page or 100,000 for a count. A positive fallback scan threshold can lower those limits. It cannot raise them.

Save a cursor only after applying its data. Keep the entire cursor, including the partition, database epoch, revision, query hash and security version. Reuse it with the same principal and query. Revisions belong to a partition. Two changes in one transaction can have the same revision and different ordinals.

| What the client receives | What to do |
| --- | --- |
| A delta with several changes | Apply them in order. Advance the saved position after the whole batch succeeds. |
| An invalidation | Run the query again. An invalidation does not contain a complete result set. |
| `SubscribeResync` | Stop accepting events on the old ID. Unsubscribe that ID, discard its cursor and cached result, then request a fresh snapshot. |
| Connection closed | Reconnect, authenticate and resume each subscription. Handle a resync if the server cannot replay a cursor. |
| Permission denied | Stop using the cached result. Check the principal and the read policy before trying again. |

The TypeScript client detaches a resynced watch and sends an unsubscribe before calling the handler. Start a new watch in response to `resync`. An old unsubscribe handle cannot cancel a new subscription, even if a replacement socket reuses its numeric ID. When using the wire protocol directly, handle an already removed ID as successful cleanup. If the initial request returns `FORCE_RESYNC`, retry without the cursor.

An authorized empty result can have revision zero. A missing document and a document hidden by policy can look identical. A cursor is unsuitable as a measure of another user's activity.

## Token refresh

Send a new token before the current token expires. Hemefox keeps an active subscription when the principal, tenant, policy version and all claims used for authorization still match. For example, a change to `jti` matters when a read rule checks `auth.claims.jti`. Before accepting its first token, a gateway obtains the current policy version from a core over the encrypted RPC link. A gateway asks the owning core to check each subscription during refresh. If the gateway cannot confirm equivalence, it retires the routes.

After switching identity or changing an authorization claim, clear the previous user's local data and subscribe again. The TypeScript client retires local watches when authentication changes. Recreate them after authentication succeeds. A successful authentication response confirms the new identity. It does not list the subscriptions retained by a refresh.

The server stops routing the old subscriptions, increments a per-connection generation and clears pending frames. Writers check the generation, token expiry and observed policy version under the socket write lock. A changed policy can close a connection with an older response pending. Gateways learn policy changes from core responses and notifications. They cannot retract bytes already sent or enforce a change before learning about it. An in-flight write must finish before the new identity is installed. On a direct connection the server also transfers the quota registration before publishing the new credentials. A gateway can release subscriptions on their original core connection even after a token expires. A failed cleanup closes that core connection.

To invalidate existing authorization state without changing a rule, send `POST /admin/security` with an administrator credential and the JSON body `{"action":"bump_security_version"}`. This persists a new policy version. In a cluster, the leader replicates the change through Raft. A client with an older cursor must request a fresh snapshot.

## Delivery and limits

A durable write enters the change stream after its WAL sync completes. A failed sync that poisons the storage engine stops dispatch. Concurrent publishers drain in order. A slow reader can be disconnected, so clients should tolerate replay after reconnecting.

| Limit | Default |
| --- | ---: |
| Authentication deadline, `--ws-auth-deadline-ms` | 5,000 ms |
| Pre-authentication WebSocket message | 64 KiB |
| Authenticated WebSocket message | 8 MiB |
| Subscriptions per socket, `--ws-max-subs-per-conn` | 256 |
| Pending outbound payloads, `--ws-max-pending-bytes` | 1 MiB |
| Idle timeout, `--ws-idle-timeout-sec` | 3,600 s |

For `In` and `ArrayContainsAny`, every value must support an equality lookup before routing can use that filter. A mixed list can require checking another filter or every subscriber to the collection. That increases the number of candidates per write. Each candidate still has to pass the query and authorization checks.

Only inbound traffic resets the idle timer. A client that only listens should send a WebSocket ping well before the timeout. Ping frames do not extend a token's lifetime or the authentication deadline.

Each WebSocket uses a reader and a writer. The Blood runtime sets a thread budget that varies by host. For a budget of `C` carriers, the server reserves `max(1, min(64, floor(C/3)))` for requests and `min(48, floor(C/4))` for other work. A core reserves two more for each of its `max(1, min(32, floor(C/8)))` possible RPC peers. A gateway with `N` configured endpoints reserves `N + min(8, 3N)` readers, counting at least one endpoint. Half the remaining carriers, rounded down, can serve WebSockets, up to 128 and subject to configured quotas.

| Carriers | Single node | Gateway with one endpoint | Core WebSockets | Core RPC peers |
| ---: | ---: | ---: | ---: | ---: |
| 254 | 71 | 69 | 40 | 31 |
| 286 | 87 | 85 | 55 | 32 |

Each gateway reserves a primary connection to each core for subscription traffic, including refresh and cleanup. A core processes requests in order on each connection. Per endpoint, the gateway uses up to two additional connections for ordinary requests and one for index administration, backup and garbage collection. The gateway limits these additional connections to eight in total. Ordinary requests can occupy at most seven. The pool retires idle connections after 30 seconds, or sooner when another endpoint needs a slot. The maintenance slot stays reserved from the readiness probe through the final response. An overlapping command for the same core receives HTTP 503 `maintenance_busy` or wire `WRITE_BUSY` (26) before submission. Requests to another core use separate slots. Allow four RPC slots on each core per gateway that can reach it. On a 32-slot core, seven such gateways leave four slots for reconnects or maintenance. A core closes excess RPC connections at admission.

An encrypted core handshake has a single five-second deadline for reads and writes. After sending a request, a gateway waits up to ten seconds for a reply, or sixty seconds for maintenance. Those budgets exclude connection setup, socket writes and retries. A timed-out request on a separate connection leaves the primary available for subscriptions. If a subscribe request itself times out on the primary, the gateway closes that connection. Other subscriptions on the same connection must resync.

The TypeScript client retires a subscription if the acknowledgement arrives after the local timeout. It retains the request number until a reply or disconnect. If 4,096 timed-out subscriptions still await cleanup, the next timeout closes the socket. A timeout or disconnect while a mutation or transaction is awaiting its receipt returns `OUTCOME_UNKNOWN`.

An upgrade over the WebSocket limit gets HTTP 503. The gateway counts peers in a single source bucket and allows 64 unauthenticated sockets by default. Send credentials on upgrade if many clients connect at once. Check capacity at both layers before adding gateways.

Direct HTTP requests have a 16 KiB header limit and a 16 MiB body limit. A gateway accepts headers up to 32 KiB and bodies up to 4 MiB. Header sizes include the final blank line. Each header and body has a separate 15-second deadline by default. A subsequent header on a persistent connection has five seconds. Partial reads do not renew these deadlines. Fragmented messages share one message budget. A WebSocket upgrade must have an empty HTTP body. Outside anonymous development mode, HTTP bodies larger than 64 KiB require valid credentials before the server reads the body.

The subscription engine shares one immutable payload across recipients allowed to see the same fields. If an update needs its previous value removed for some recipients, they receive a separate copy with that value stripped. Each queue pays the full logical byte cost. The engine checks access again when draining the queue, including any change in policy or token expiry.

The outbound byte limit covers queued subscription payloads and the batch being written. The writer groups up to 32 frames, normally up to 64 KiB. A larger individual frame is sent alone. If a single subscription fills the queue, the server can replace pending updates with a resync message. If the message cannot fit, several subscriptions could lose updates, or the queue overflows again before it drains, the socket closes. A lost event in an internal delivery channel also invalidates the affected streams.

Each core connection has a separate 16 MiB outbound queue shared by the gateway sessions it carries. The core reserves 1 MiB of that capacity for resync and policy messages. When data fills the remaining space, the affected subscription receives a resync. Exhausting the reserve or missing the 500 ms push write deadline closes the core connection. While subscriptions are starting, the gateway can hold up to 256 early updates per core session, up to the smaller of the socket limit and 1 MiB. If a queue loses an update, activation returns `FORCE_RESYNC` for the affected subscription. If the table reaches its limit of 256 pending IDs and a new ID arrives, the gateway discards the staged updates and requires those pending subscriptions to restart. A new request can start immediately. Other established routes remain active while the shared connection stays healthy. A gateway resync ends the affected route. On a direct WebSocket, unsubscribe the old ID, ignore any subsequent frames for it and subscribe again for a new snapshot. The core suppresses further updates for that route so repeated overflow cannot fill the reserve with duplicate notifications.

## Recovery during failover

A client connected to a follower can receive HTTP 503 with `not_leader`. A gateway with one endpoint forwards the core's reply, including a redirect. If the connection fails after sending a write, the gateway reports an unknown outcome. With several endpoints the gateway probes readiness before forwarding a write and retries explicit redirects during an election. Its budget for starting new rounds is three seconds after a redirect and one second for connection failures. Each attempt has its own socket deadline, so a request can take longer.

Hemefox checks authorization again after serializing a response, before writing it. If permission changes or a token expires during a read, the JSON API can return HTTP 403. Binary requests on `/v1/rpc` and WebSockets receive an `ErrorResp` with the original request ID when the connection is still usable. Explicit rejections before append retain their permission or leader error.

If a mutation may already have been appended when authorization changes, a request times out or leadership changes, a write can return wire code `OUTCOME_UNKNOWN` (25) or HTTP 504 with `outcome_unknown`. It may already have committed. For retryable JSON writes, set `clientId` and `mutationId` on the first request and reuse both on retries. If you omit `mutationId`, the server generates a fresh random ID on each submission. Resubmitting that request can apply the mutation twice. For schema, index, boundary, policy, membership and retention commands, check the current state before repeating the change. Coordinate retries with other administrators to avoid undoing a later update. The gateway can follow a leader redirect when a core rejected the request before append.

The TypeScript client allows 75 seconds for index calls and 15 seconds for ordinary requests. An explicit `requestTimeoutMs` overrides both, and `maintenanceTimeoutMs` overrides the index deadline. If an index change loses its reply, `registerIndex` and `ensureIndex` report `OUTCOME_UNKNOWN`. Check `listIndexes()` before retrying. A lost catalog read has no side effects.

Stop gateways before restoring a backup. Start them again after the cores are ready. A running gateway remembers the highest policy version it has seen and can reject results from a restore with a lower version. Discard cursors from the previous database epoch.

Run the same release on all peers. For an upgrade, back up and verify the cluster, drain client traffic, stop all gateways and peers, replace all binaries, then restart peers before gateways. Do not operate a mixed-version cluster. Receipt sweep positions affect the replicated interpretation of a cleanup command.

## Retention and index cleanup

On a single node, the retention cutoff and first cleanup page share one durable batch. In Raft, the cutoff commits with a bounded receipt sweep. Each replica then removes journal entries and tombstones up to that committed cutoff. Each physical page records its progress with the deletions, including progress through retained keys. A leader may need to propose the same cutoff again to finish receipt cleanup.

By default a local cleanup step for one partition scans at most 4,096 entries and deletes at most 500. Revision timestamps, journal entries, local receipts, tombstones and dropped index keys share that scan budget. Checking an entry that stays on disk consumes a scan. Raft applies its own receipt sweep on each replica, bounded by 4,096 keys and 4 MiB per command. Its progress is independent of the local cleanup page.

A cursor after a **complete** revision can resume when its revision equals the cutoff. A cursor with an ordinal still needs part of that revision and must be strictly above a positive cutoff. At cutoff 42, a completed revision 42 resumes at revision 43. A cursor partway through 42 requires a fresh snapshot even when some entries for 42 remain on disk.

### Manual and scheduled cleanup

Set `--gc-interval-sec` to a positive value **on every core** to enable scheduled cleanup. The default is zero. The GC interval, GC retention and WebSocket idle timeout each accept at most 9,223,372,036 seconds, so the configured duration fits in signed nanoseconds. Raft replicates retention cutoffs. Physical cleanup of journals, tombstones and dropped index keys runs separately on each member. A successful request to one member says nothing about how much disk space its peers have reclaimed.

For manual cleanup, send `POST /admin/gc` with an administrator credential. Include `partition_id` to route the request to the leader for that partition. A follower returns HTTP 503 with `not_leader` before doing any work. An explicit `target_floor` requires `partition_id` on a cluster.

An unscoped request covers at most 32 partitions. The response identifies the serving member in `node_id`. If the member leads only some of the groups, HTTP 200 can carry `"ok":false` and `"status":"partial"`. The response lists each partition whose cutoff it could not advance in `skipped_partitions`.

1. Send a separate request for each skipped partition, keeping the same retention settings and adding its `partition_id`. Finish each of those requests on its leader.
2. If `page_has_more` is true, repeat the original request for the remaining work on that page.
3. When the page finishes, pass `next_after_partition` as `after_partition` with the same settings. Omit `partition_id` when using this field.
4. Finish when there is no next page and no outstanding work on the last page. `has_more` includes skipped partitions. Start a new pass to include partitions added behind the cursor.

### Online indexes

On a standalone server, specify `"online":true` at creation. Cluster requests always create the index online. While the state is `building`, writes continue and queries cannot select that index. Each member checks the catalog every second and resumes its own durable checkpoints. Discovery visits up to 32 partitions per page. The worker scans a snapshot and replays subsequent changes. For a stored secondary index, it checks the resulting keys against current records. It also checks each secondary key against its source record to remove obsolete ordering keys. The default validation page stops after 100 records, 1,000 keys or 4 MiB of corrections, finishing the current record first.

A full-text or vector build keeps a private in-memory index for each partition. The worker adds a page at a time and yields between pages. It installs the index after catching up with the journal. On restart, a failed page or an expired journal, the worker discards the unfinished in-memory index and starts from a fresh snapshot. Allow memory for both the active and pending index during a build.

If journal retention overtakes a stored secondary index build, the worker compares current records and keys directly. After an interruption during validation, both checks restart. A failed check keeps the index unavailable. Inspect `index_jobs` on `GET /admin/schema` and the server log. Resolve storage failures before retrying. For a persistent mismatch, drop the unfinished definition and create a new index.

Before publishing, the worker checks partition coverage in pages of up to 32 prefixes at a pinned snapshot. Writers continue during the scan. When the worker takes the write lock it checks the database epoch and the generation of the partition and index catalog. A new partition, a rebuilt job or a definition change requires another check.

Once coverage is complete, a standalone server publishes `ready`. A cluster leader proposes the change through Raft. Each replica records that decision with its applied log position. A replica that is still building keeps the index hidden until it completes its own validation. Queries on that member can return `INDEX_REQUIRED` in the meantime.

After a successful durable commit, the server refreshes full-text and vector indexes for changed partitions whose writes match an active search definition. It checks each transaction operation and skips replayed receipts. Each index tracks its own revision. Queries catch up to the requested snapshot if necessary. Check `search_partitions_total`, `fulltext_catchup_errors_total` and `vector_catchup_errors_total` in `/metrics?format=json`. The partition counter increases once per distinct partition visited within each commit group, even when both search indexes are enabled.

Dropping an index makes it unavailable for new queries and marks it `dropping` until cleanup finishes across partitions. Its numeric ID remains retired because it identifies a physical key prefix. Reuse the name with a new ID or request automatic allocation. Cleanup reclaims interrupted build checkpoints and removes the definition after the last page of secondary keys.

## Verification

Run the following tests from the repository root with the Blood toolchain. They exercise both direct and gateway delivery, a blocked writer, a detached WAL ticket, policy-dependent token refresh and recovery from a slow reader.

```sh
blood test --release -k 'WS revocation' -k 'Concurrent WS broadcasts' \
  -k 'WS queue' -k 'isolates stalled peer' -k 'gateway' \
  -k 'subscription activation' -k 'Core RPC' -k 'durable GC page' -k 'GC shares one' -k 'JWT refresh' \
  -k 'policy and expiry' -k 'index retirement' -k 'GC resumes pages' -k 'index checkpoint' \
  -k '3-node TCP Raft Core cluster' -k 'online builder' -k 'reply guard'
```

## Measuring subscription latency

The load driver starts two gateways and a standalone core or three Raft replicas. Each client watches the same document. During each round, every client reads a second document, subscribes to it and unsubscribes. A writer updates the watched document and the driver checks the payload received by each client. The next round waits for all replies, callbacks and health checks. This measures latency at a fixed concurrency. It does not measure maximum throughput.

```sh
node bench/compare/build_release.mjs
node bench/compare/run_gateway_load.mjs --check-resync
export CLIENTS_PER_GATEWAY=24 ROUNDS=100 WARMUP=10 SEED_RECORDS=512
node bench/compare/run_gateway_load.mjs > build/gateway-48.json
CLIENTS_PER_GATEWAY=48 ROUNDS=300 WARMUP=20 node bench/compare/run_gateway_load.mjs > build/gateway-96.json
node bench/compare/run_gateway_load.mjs --raft --prebuilt > build/gateway-raft-prebuilt.json
node bench/compare/run_gateway_load.mjs --raft --maintenance > build/gateway-raft-maintenance.json
node bench/compare/check_gateway_load.mjs build/gateway*.json
```

Measured at `75d2d9162671` with Node.js v26.13.0 on Apple M5 Max, Darwin 25.4.0, arm64, APFS, SSD. Across all storage processes the measured intervals recorded 1,712 `F_FULLFSYNC` calls, 0 `fdatasync` calls, 0 `fsync` fallbacks and 0 failed file barriers. The WAL used an inline watermark with 1,712 segment syncs and 0 separate watermark syncs. These counts include background I/O.

The client and all servers shared one machine with 48 GiB of RAM and an internal SSD. Each write included a 256-byte text field. The driver generates temporary HS256 credentials and uses owner-based policies, encrypted core RPC and plain WebSockets on loopback. Keep these listeners local.

Each link opens the raw measurements, including the build record, binary hash and checkout digest. Times are nearest-rank p99 in milliseconds. The two rightmost columns start when the client sends the write. Resync runs separately, outside the timed rounds.

| Topology | Clients | Rounds | Deliveries | Subscribe ACK | Write reply | Last callback |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| [Standalone](../bench/results/gateway-48.json) | 48 | 100 | 4,800 | 7.615 | 6.061 | 8.308 |
| [Standalone](../bench/results/gateway-96.json) | 96 | 300 | 28,800 | 9.766 | 8.091 | 11.311 |
| [Raft, indexes ready](../bench/results/gateway-raft-prebuilt.json) | 48 | 100 | 4,800 | 26.491 | 21.265 | 28.672 |
| [Raft, building indexes](../bench/results/gateway-raft-maintenance.json) | 48 | 100 | 4,800 | 45.667 | 36.348 | 45.489 |

Both Raft runs use two groups, 512 seed records and two probe documents. The full-text index covers the text field. The vector index uses 16 dimensions, cosine distance, `m=8` and `ef_construction=32`. The standalone runs omit the seed records and vectors. Compare index overhead only within the Raft pair.

The first Raft run waited for both indexes before warmup. The second submitted both builds at the start of measurement. A write overlaps a build if part of it falls between the create request and observed readiness on all three cores. Polls are 50 ms apart plus request time. The driver checks that every replica indexed 514 records per index.

Times below are milliseconds. Medians cover only overlapping writes. Maximums cover all 100 writes. With 100 rounds the nearest-rank p99 omits the largest sample.

| Raft indexes | Writes during builds | Median reply | Median last callback | Max reply | Max last callback | Peak RSS KiB | RSS samples |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Ready | 0 | — | — | 23.457 | 29.155 | 90,176 | 17 |
| Online | 7 | 26.611 | 37.852 | 229.294 | 282.814 | 90,608 | 19 |

RSS is the largest sampled sum across the five server processes. The driver reads `ps` before the first round, between rounds at intervals of at least 150 ms and after completion. Samples exclude the client, can miss short peaks and can count shared pages more than once.
