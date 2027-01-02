// SPDX-License-Identifier: Apache-2.0
#ifndef ZDB_H
#define ZDB_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Hemefox embedded status codes. Values 0 through 255 use the wire codes.
 */
typedef enum ZdbStatus {
    ZDB_STATUS_OK = 0,
    ZDB_STATUS_GENERATION_MISMATCH = 1,
    ZDB_STATUS_RECORD_DELETED = 2,
    ZDB_STATUS_CAS_CONFLICT = 3,
    ZDB_STATUS_TX_CONFLICT = 4,
    ZDB_STATUS_CROSS_PARTITION_TX_NOT_SUPPORTED = 5,
    ZDB_STATUS_TYPE_MISMATCH = 6,
    ZDB_STATUS_NUMERIC_OVERFLOW = 7,
    ZDB_STATUS_RECEIPT_EXPIRED = 8,
    ZDB_STATUS_BATCH_LIMIT_EXCEEDED = 9,
    ZDB_STATUS_INDEX_REQUIRED = 10,
    ZDB_STATUS_QUERY_TOO_EXPENSIVE = 11,
    ZDB_STATUS_TOO_MANY_PARTITIONS = 12,
    ZDB_STATUS_PERMISSION_DENIED = 13,
    ZDB_STATUS_CURSOR_EXPIRED = 14,
    ZDB_STATUS_FORCE_RESYNC = 15,
    ZDB_STATUS_RECORD_TOO_LARGE = 16,
    ZDB_STATUS_SCHEMA_VALIDATION_FAILED = 17,
    ZDB_STATUS_ARRAY_INDEX_LIMIT_EXCEEDED = 18,
    ZDB_STATUS_INVALID_PATH = 19,
    ZDB_STATUS_INVALID_ARGUMENT = 20,
    ZDB_STATUS_NOT_FOUND = 21,
    ZDB_STATUS_NOT_LEADER = 22,
    ZDB_STATUS_PARTITION_MOVED = 23,
    ZDB_STATUS_PARTITION_SPLIT = 24,
    ZDB_STATUS_OUTCOME_UNKNOWN = 25,
    ZDB_STATUS_WRITE_BUSY = 26,
    ZDB_STATUS_INTERNAL_ERROR = 255,
    ZDB_STATUS_DIRECTORY_BUSY = 256,
    ZDB_STATUS_INTERRUPTED_RESTORE = 257,
    ZDB_STATUS_CORRUPT_WAL = 258,
    ZDB_STATUS_CORRUPT_STORAGE = 259
} ZdbStatus;

/**
 * Heap buffer returned by Hemefox. The capacity and arena_handle are private.
 * Must be released via `zdb_buffer_free(&buf)`.
 */
typedef struct ZdbBuffer {
    uint8_t* ptr;
    size_t len;
    size_t cap;
    void* arena_handle;
} ZdbBuffer;

/** Opaque handle to an open local Hemefox database. */
typedef struct ZdbHandle ZdbHandle;

/** Returns the C-ABI version number (currently 1). */
uint32_t zdb_abi_version(void);

/** Run a checksum self-test. Returns -1 on failure, 0 for portable, 1 for ARM CRC32C or 2 for SSE4.2. */
int32_t zdb_crc32c_provider(void);

/** Releases a buffer returned by the C API, including error responses.
 * Every buffer-returning call initializes a valid output slot even on failure.
 * Free the previous result before reusing its slot. A cleared slot is safe to free. */
void zdb_buffer_free(ZdbBuffer* buf);

/**
 * Opens an embedded Hemefox database at `data_dir`. On failure a valid
 * output slot receives NULL. Only DIRECTORY_BUSY suggests retrying.
 * INTERRUPTED_RESTORE, CORRUPT_WAL and CORRUPT_STORAGE require operator recovery.
 * Anonymous access and synchronous WAL writes both default to true. Use the
 * defaults only with trusted local callers. Without an HS256 secret the caller
 * can supply JSON identities. To require a token set allow_anonymous to false,
 * supply a secret, and configure the expected issuer and audience.
 * Unknown or duplicate keys, wrong types and empty JWT strings are rejected.
 * HS256 secrets require at least 32 bytes. Issuer and audience require a secret.
 * Configuration, auth, path and policy strings allow 64 KiB each.
 * A change pull requires a partition ID of 1 to 256 bytes.
 * Wire requests, encoded values and index definitions allow 16 MiB each.
 * max_payload_bytes must be between 1 and 16777216, inclusive. The entire
 * request including metadata and framing still has to fit the wire limit.
 * `config_json_or_null` may be NULL or a UTF-8 JSON object string supporting:
 *   { "allow_anonymous": true, "sync_wal": true,
 *     "max_payload_bytes": 262144, "jwt_hs256_secret": "...",
 *     "jwt_issuer": "...", "jwt_audience": "..." }
 */
ZdbStatus zdb_open(const char* data_dir, const char* config_json_or_null, ZdbHandle** out);

/**
 * Retires the handle. NULL is safe. Calls that have already acquired the
 * engine can finish and keep its directory busy until they release it.
 * Do not start new calls with a retired handle. Readers can run together.
 * A write, policy update or index change waits for active readers.
 */
void zdb_close(ZdbHandle* handle);

/**
 * Validate an authenticated identity and return an AuthResp or ErrorResp frame.
 * Does not install an identity on the handle. Pass the same bytes on each
 * operation so expiry and current authorization rules are enforced.
 */
ZdbStatus zdb_validate_auth(
    ZdbHandle* handle, const uint8_t* auth_ctx, size_t auth_len, ZdbBuffer* out
);

/**
 * Executes a Wire Codec mutation (`MutateReq` or `TxReq`, with 16-byte `FrameHeader`).
 * Writes a Wire Codec response frame (`MutateResp`, `TxResp`, or `ErrorResp`) to `out`.
 */
ZdbStatus zdb_mutate(ZdbHandle* handle, const uint8_t* wire_req, size_t req_len, ZdbBuffer* out);

/**
 * Authenticated variant of `zdb_mutate`. `auth_ctx_or_null` accepts either a JSON
 * auth object (e.g. `{"uid":"u1","authenticated":true,"claims":{...}}`) or a raw JWT.
 */
ZdbStatus zdb_mutate_auth(
    ZdbHandle* handle,
    const uint8_t* wire_req,
    size_t req_len,
    const uint8_t* auth_ctx_or_null,
    size_t auth_len,
    ZdbBuffer* out
);

/**
 * Executes a Wire Codec query (`QueryReq` with 16-byte `FrameHeader`).
 * Writes a Wire Codec response frame (`QueryResp` or `ErrorResp`) to `out`.
 */
ZdbStatus zdb_query(ZdbHandle* handle, const uint8_t* wire_req, size_t req_len, ZdbBuffer* out);

/**
 * Authenticated variant of `zdb_query`.
 */
ZdbStatus zdb_query_auth(
    ZdbHandle* handle,
    const uint8_t* wire_req,
    size_t req_len,
    const uint8_t* auth_ctx_or_null,
    size_t auth_len,
    ZdbBuffer* out
);

/**
 * Reads a record or subpath directly at `path`.
 * `auth_ctx_or_null` may be NULL, a UTF-8 JSON AuthContext object
 * (`{"uid":"alice","authenticated":true}`), or a compact JWT string.
 * On ZDB_STATUS_OK, `out` receives the canonical Wire-encoded `Value`
 * (where tag 0x00 represents `absent`).
 */
ZdbStatus zdb_get(
    ZdbHandle* handle,
    const char* path,
    const uint8_t* auth_ctx_or_null,
    size_t auth_len,
    ZdbBuffer* out
);

/**
 * Registers a secondary index definition or advances an existing build or drop.
 * `index_def_wire_or_json` may be either a UTF-8 JSON object:
 *   {"id":1,"name":"...","collection_pattern":"/orgs/$orgId/posts/$postId",
 *    "kind":"scalar|composite|array_contains|fulltext|vector|geo",
 *    "state":"ready|building|dropping",
 *    "fields":[{"name":"score","direction":"desc"}]}
 * or a Wire Codec `AdminIndexReq` payload. At most 16 fields are
 * accepted, with tighter limits for particular index kinds. JSON keys
 * must be unique and valid for the selected kind. Omit unused options.
 * Dropping an unknown ID is a no-op. For an existing index, wire action 2
 * or state "dropping" retires the ID permanently and
 * advances one bounded page of index cleanup. Repeat the same drop
 * to reclaim remaining keys. Each call scans at most 4096 index keys
 * and deletes up to 500 entries, including build checkpoints.
 * OK confirms the step succeeded. WRITE_BUSY can follow durable
 * retirement if a cleanup write was refused. Retry the same ID.
 * Use zdb_drop_index_page to observe completion.
 * On OUTCOME_UNKNOWN reopen and check the catalog before retrying.
 */
ZdbStatus zdb_register_index(
    ZdbHandle* handle,
    const uint8_t* index_def_wire_or_json,
    size_t def_len
);

/**
 * Retires a nonzero ID and advances one bounded cleanup page.
 * Supply a writable byte for has_more. On OK, repeat for the same ID
 * while *has_more == 1. A zero means cleanup is complete or the ID
 * was unknown. On WRITE_BUSY, back off and retry the same ID. Ignore
 * the output byte for every non-OK status. On OUTCOME_UNKNOWN reopen
 * and check the catalog before retrying.
 */
ZdbStatus zdb_drop_index_page(ZdbHandle* handle, uint32_t index_id, uint8_t* has_more);

/**
 * Registers a compiled RLS policy and any initial memberships in one
 * synchronous transaction. Unknown and duplicate JSON keys are rejected.
 * If supplied, memberships is an array of objects
 * with org_id, uid and role strings. WRITE_BUSY means nothing was submitted.
 * On OUTCOME_UNKNOWN reopen and check the catalog before retrying.
 * `rules_json` is a UTF-8 JSON object with optional fields:
 *   {"can_get":"...","can_list":"...","can_create":"...","can_update":"...","can_delete":"..."}
 */
ZdbStatus zdb_register_policy(
    ZdbHandle* handle,
    const char* pattern,
    const char* rules_json
);

/**
 * Pulls changes as an anonymous reader strictly after `after_rev`.
 * All pull functions return a SyncPullResp frame or an ErrorResp.
 * The base response ends with has_more (u8), last_ordinal (u32 LE),
 * then an optional snapshot_required byte. A final 1 after the ordinal
 * calls for a fresh authorized snapshot, even when has_more is zero.
 * For CURSOR_EXPIRED also discard the old cursor and refresh.
 */
ZdbStatus zdb_pull_changes(
    ZdbHandle* handle,
    const char* partition_id,
    uint64_t after_rev,
    ZdbBuffer* out
);

/**
 * Pull strictly after a complete revision. Identity bytes use the same
 * encoding as zdb_mutate_auth. Authenticated empty pages always request
 * a fresh snapshot, echo the normalized cursor and mask the retention floor.
 * For UINT64_MAX, that cursor is revision 0 with ordinal UINT32_MAX.
 */
ZdbStatus zdb_pull_changes_auth(
    ZdbHandle* handle,
    const char* partition_id,
    uint64_t after_rev,
    const uint8_t* auth_ctx_or_null,
    size_t auth_len,
    ZdbBuffer* out
);

/**
 * Resume a bounded SyncPullResp using its revision and last ordinal when
 * has_more is set. Copy both fields from the response, even if the final
 * visible event differs. UINT32_MAX marks a completed revision.
 * All pull functions treat UINT64_MAX as revision zero, ignoring the ordinal.
 * Pass NULL and zero for anonymous access where enabled.
 */
ZdbStatus zdb_pull_changes_cursor(
    ZdbHandle* handle,
    const char* partition_id,
    uint64_t after_rev,
    uint32_t after_ordinal,
    const uint8_t* auth_ctx_or_null,
    size_t auth_len,
    ZdbBuffer* out
);

/** Check the epoch under the same read lease, before retention checks.
 * Returns ZDB_STATUS_FORCE_RESYNC when the database epoch has changed.
 * Pass NULL for expected_epoch_or_null to omit the epoch check.
 */
ZdbStatus zdb_pull_changes_checked(
    ZdbHandle* handle,
    const char* partition_id,
    uint64_t after_rev,
    uint32_t after_ordinal,
    const uint64_t* expected_epoch_or_null,
    const uint8_t* auth_ctx_or_null,
    size_t auth_len,
    ZdbBuffer* out
);

/**
 * Set flags to 1 for per-event generations or 0 for the base format.
 * With flag 1 a nonempty response appends 0x02 after last_ordinal, then
 * one little-endian uint64_t per event. Zero means unknown.
 * Empty pages retain the checked layout. Other flags are invalid.
 */
ZdbStatus zdb_pull_changes_ex(
    ZdbHandle* handle,
    const char* partition_id,
    uint64_t after_rev,
    uint32_t after_ordinal,
    const uint64_t* expected_epoch_or_null,
    const uint8_t* auth_ctx_or_null,
    size_t auth_len,
    uint32_t flags,
    ZdbBuffer* out
);

/**
 * Explains a Wire Codec `QueryReq` / `ExplainReq` (with 16-byte `FrameHeader`).
 * Writes a Wire Codec `ExplainResp` (or `ErrorResp`) frame to `out`.
 */
ZdbStatus zdb_explain(ZdbHandle* handle, const uint8_t* wire_req, size_t req_len, ZdbBuffer* out);

/**
 * Authenticated variant of `zdb_explain`.
 */
ZdbStatus zdb_explain_auth(
    ZdbHandle* handle,
    const uint8_t* wire_req,
    size_t req_len,
    const uint8_t* auth_ctx_or_null,
    size_t auth_len,
    ZdbBuffer* out
);

/**
 * Emits engine & storage statistics as UTF-8 JSON into `out`.
 */
ZdbStatus zdb_stats_json(ZdbHandle* handle, ZdbBuffer* out);

/**
 * Compares two canonical Wire-encoded `Value` buffers using ZDB's strict total order.
 * Sets `*out_cmp` to -1, 0, or +1.
 */
ZdbStatus zdb_value_compare(
    const uint8_t* a_enc,
    size_t a_len,
    const uint8_t* b_enc,
    size_t b_len,
    int32_t* out_cmp
);

/**
 * Deterministic 64-bit FNV-1a bucket hash modulo `n`, shared by the engine and client libraries.
 */
uint32_t zdb_bucket_fnv1a(const char* id, size_t id_len, uint32_t n);

#ifdef __cplusplus
}
#endif

#endif /* ZDB_H */
