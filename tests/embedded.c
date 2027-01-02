// SPDX-License-Identifier: Apache-2.0
#include "zdb.h"

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void invalid_open(const char *dir, const char *json) {
    ZdbHandle *handle = (ZdbHandle *)(uintptr_t)1;
    assert(zdb_open(dir, json, &handle) == ZDB_STATUS_INVALID_ARGUMENT);
    assert(handle == NULL);
}

#define CHECK_EMPTY(call) do { \
    ZdbBuffer out = { (uint8_t *)(uintptr_t)1, 1, 1, (void *)(uintptr_t)1 }; \
    assert((call) == ZDB_STATUS_INVALID_ARGUMENT); \
    assert(!out.ptr && !out.len && !out.cap && !out.arena_handle); \
    zdb_buffer_free(&out); \
} while (0)

int main(int argc, char **argv) {
    if (argc != 3) return 2;
    int32_t provider = zdb_crc32c_provider();
    if (provider < 0 || provider != atoi(argv[1])) return 3;
    printf("Embedded CRC32C self-test passed (provider=%d)\n", (int)provider);
    invalid_open(NULL, NULL);
    invalid_open("tests/embedded.c", NULL);
    invalid_open(argv[2], "{\"max_payload_bytes\":16777217}");
    invalid_open(argv[2], "{\"jwt_hs256_secret\":\"too-short\"}");
    char excessive[65538];
    memset(excessive, ' ', sizeof(excessive));
    excessive[0] = '{';
    excessive[1] = '}';
    excessive[65537] = '\0';
    invalid_open(argv[2], excessive);
    invalid_open(argv[2], "");
    invalid_open(argv[2], "{\"allow_anonymous\":\"false\"}");
    invalid_open(argv[2], "{\"allow_anonymous\":false,\"allow_anonymous\":true}");
    invalid_open(argv[2], "{\"allow_anonymus\":false}");
    invalid_open(argv[2], "{\"sync_wal\":1}");
    invalid_open(argv[2], "{\"jwt_hs256_secret\":true}");
    invalid_open(argv[2], "{\"jwt_hs256_secret\":\"\"}");
    invalid_open(argv[2], "{\"jwt_issuer\":\"issuer\"}");
    invalid_open(argv[2], "{\"jwt_issuer\":{},\"jwt_hs256_secret\":\"secret\"}");
    invalid_open(argv[2], "{\"jwt_audience\":[],\"jwt_hs256_secret\":\"secret\"}");
    invalid_open(argv[2], "{\"max_payload_bytes\":0}");
    CHECK_EMPTY(zdb_mutate(NULL, NULL, 0, &out));
    CHECK_EMPTY(zdb_query(NULL, NULL, 0, &out));
    CHECK_EMPTY(zdb_explain(NULL, NULL, 0, &out));
    CHECK_EMPTY(zdb_get(NULL, NULL, NULL, 0, &out));
    CHECK_EMPTY(zdb_pull_changes(NULL, NULL, 0, &out));
    CHECK_EMPTY(zdb_stats_json(NULL, &out));
    int32_t cmp = 77;
    assert(zdb_value_compare(NULL, 0, NULL, 0, &cmp) == ZDB_STATUS_INVALID_ARGUMENT);
    assert(cmp == 0);
    ZdbHandle *first = NULL;
    ZdbHandle *second = NULL;
    if (zdb_open(argv[2], NULL, &first) != ZDB_STATUS_OK || !first) return 4;
    CHECK_EMPTY(zdb_mutate(first, NULL, 0, &out));
    CHECK_EMPTY(zdb_query(first, NULL, 0, &out));
    CHECK_EMPTY(zdb_explain(first, NULL, 0, &out));
    CHECK_EMPTY(zdb_get(first, NULL, NULL, 0, &out));
    CHECK_EMPTY(zdb_get(first, "/org/a", NULL, 1, &out));
    CHECK_EMPTY(zdb_pull_changes(first, NULL, 0, &out));
    CHECK_EMPTY(zdb_pull_changes_auth(first, "tenant", 0, NULL, 1, &out));
    CHECK_EMPTY(zdb_pull_changes_auth(first, "tenant", 0, (const uint8_t *)excessive, 65537, &out));
    assert(zdb_register_policy(first, "/orgs", excessive) == ZDB_STATUS_INVALID_ARGUMENT);
    assert(zdb_register_index(first, (const uint8_t *)excessive, 16777217) == ZDB_STATUS_INVALID_ARGUMENT);
    if (zdb_open(argv[2], NULL, &second) != ZDB_STATUS_DIRECTORY_BUSY || second) return 5;
    zdb_close(first);
    if (zdb_open(argv[2], NULL, &second) != ZDB_STATUS_OK || !second) return 6;
    zdb_close(second);
    ZdbHandle *secured = NULL;
    assert(zdb_open(argv[2], "{\"allow_anonymous\":false}", &secured) == ZDB_STATUS_OK);
    ZdbBuffer response = {0};
    assert(zdb_pull_changes(secured, "tenant", 0, &response) == ZDB_STATUS_PERMISSION_DENIED);
    zdb_buffer_free(&response);
    const char identity[] = "{\"uid\":\"reader\",\"authenticated\":true}";
    assert(zdb_pull_changes_auth(secured, "tenant", 0, (const uint8_t *)identity,
                                 sizeof(identity) - 1, &response) == ZDB_STATUS_OK);
    assert(response.ptr && response.len > 16);
    zdb_buffer_free(&response);
    zdb_close(secured);
    return 0;
}
