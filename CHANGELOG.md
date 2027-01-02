# Hemefox release notes

## Unreleased

### Indexes and recovery

- Snapshot installation checks index metadata, schema history, access policies and partition assignments before replacing records. Moves and splits preserve stored geographic index layouts. Each migrated record and its secondary keys share a WAL frame during delta replay.
- Full-text and vector validation checks the physical definition and partition revision. With `repair=false` a mismatch returns `ValidationMismatch` and leaves the image untouched. Direct searches return `IndexNotFound` until the image is loaded.
- Index builders log repeated delays when a busy partition prevents publication. See [publication and catalog recovery](docs/STORAGE.md#full-text-and-vector-indexes).
- New geographic indexes accept up to eight equality fields followed by an ascending point field. Levels range from 1 to 30. Existing descending layouts remain readable.
- Restore returns HTTP 404 with `wal_not_found` for missing WAL history and HTTP 400 with `target_not_reached` when the available log ends before the requested sequence or time.

### Deployment and clients

- The server checks authorization before returning private revision or receipt information. A change of WebSocket identity revokes subscriptions and queued deliveries. Clients must subscribe again.
- The gateway requires asymmetric token verification. Restrict the administration listener and protect the connection to the core. See [deployment topologies](docs/DEPLOY_TOPOLOGIES.md).
- Reverse proxies serving Studio must route `/studio.js` and `/studio.css` alongside `/studio`.
- Native callers should use the [C header](ffi/include/zdb.h) for status values and ownership rules. `ZdbStatus` uses the C `int` return convention.
- See the [query limits](docs/SPEC_SEMANTIC_CONTRACT.md) before sizing filters, aggregate groups and included records.
