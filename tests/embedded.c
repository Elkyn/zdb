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

static uint32_t le32(const uint8_t *p) {
    return p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void check_paging(const char *dir) {
    ZdbHandle *db = NULL;
    assert(zdb_open(dir, "{\"allow_anonymous\":true}", &db) == ZDB_STATUS_OK);
    ZdbBuffer out = {0};
    assert(zdb_pull_changes(db, "notes", 0, &out) == ZDB_STATUS_OK);
    assert(out.len >= 57 && out.ptr[3] == 15 && le32(out.ptr + 48) == 20);
    assert(le32(out.ptr + 24) == 1 && le32(out.ptr + 28) == 0);
    assert(out.ptr[out.len - 5] == 1 && le32(out.ptr + out.len - 4) == 19);
    uint32_t ordinal = le32(out.ptr + out.len - 4);
    uint64_t epoch = le32(out.ptr + 16) | ((uint64_t)le32(out.ptr + 20) << 32);
    zdb_buffer_free(&out);
    assert(zdb_pull_changes_checked(db, "notes", UINT64_MAX, 7, &epoch, NULL, 0, &out) == ZDB_STATUS_OK);
    assert(le32(out.ptr + 48) == 20 && le32(out.ptr + out.len - 4) == ordinal);
    zdb_buffer_free(&out);
    assert(zdb_pull_changes_ex(db, "notes", 1, ordinal, &epoch, NULL, 0, 1, &out) == ZDB_STATUS_OK);
    assert(out.len >= 66 && le32(out.ptr + 48) == 1 && out.ptr[out.len - 9] == 2);
    assert(le32(out.ptr + out.len - 8) == 1 && le32(out.ptr + out.len - 4) == 0);
    zdb_buffer_free(&out);
    assert(zdb_pull_changes_ex(db, "notes", 1, ordinal, &epoch, NULL, 0, 2, &out) == ZDB_STATUS_INVALID_ARGUMENT);
    assert(!out.ptr && !out.len);
    epoch++;
    assert(zdb_pull_changes_checked(db, "notes", 0, UINT32_MAX, &epoch, NULL, 0, &out) == ZDB_STATUS_FORCE_RESYNC);
    assert(out.len > 17 && out.ptr[16] == ZDB_STATUS_FORCE_RESYNC);
    zdb_buffer_free(&out);
    assert(zdb_pull_changes_cursor(db, "notes", 1, ordinal, NULL, 0, &out) == ZDB_STATUS_OK);
    assert(out.len >= 57 && le32(out.ptr + 48) == 1 && out.ptr[out.len - 5] == 0);
    assert(le32(out.ptr + out.len - 4) == UINT32_MAX);
    zdb_buffer_free(&out);
    const uint8_t auth[] = "{\"uid\":\"reader\",\"authenticated\":true}";
    assert(zdb_pull_changes_auth(db, "hidden", 0, auth, sizeof(auth) - 1, &out) == ZDB_STATUS_OK);
    assert(out.len == 58 && !le32(out.ptr + 48) && !out.ptr[52] && out.ptr[57] == 1);
    assert(!le32(out.ptr + 24) && !le32(out.ptr + 28) && !le32(out.ptr + 32) && !le32(out.ptr + 36));
    zdb_buffer_free(&out);
    assert(zdb_pull_changes_ex(db, "hidden", UINT64_MAX, 7, NULL, auth, sizeof(auth) - 1, 1, &out) == ZDB_STATUS_OK);
    assert(out.len == 58 && !le32(out.ptr + 24) && !le32(out.ptr + 28) && !le32(out.ptr + 48));
    assert(!out.ptr[52] && le32(out.ptr + 53) == UINT32_MAX && out.ptr[57] == 1);
    zdb_buffer_free(&out);
    assert(zdb_pull_changes_auth(db, "hidden", 4, auth, sizeof(auth) - 1, &out) == ZDB_STATUS_OK);
    assert(out.len >= 57 && le32(out.ptr + 48) == 1 && le32(out.ptr + 24) == 5);
    zdb_buffer_free(&out);
    zdb_close(db);
    puts("Embedded C continuation and masked refresh checks passed");
}

int main(int argc, char **argv) {
    if (argc != 3) return 2;
    if (!strcmp(argv[1], "--paging")) { check_paging(argv[2]); return 0; }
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
    CHECK_EMPTY(zdb_pull_changes(first, "", 0, &out));
    char pid[258];
    memset(pid, 'x', 257);
    pid[257] = '\0';
    CHECK_EMPTY(zdb_pull_changes(first, pid, 0, &out));
    pid[256] = '\0';
    ZdbBuffer last_valid = {0};
    assert(zdb_pull_changes(first, pid, 0, &last_valid) == ZDB_STATUS_OK);
    zdb_buffer_free(&last_valid);
    CHECK_EMPTY(zdb_pull_changes_auth(first, "tenant", 0, NULL, 1, &out));
    CHECK_EMPTY(zdb_pull_changes_auth(first, "tenant", 0, (const uint8_t *)excessive, 65537, &out));
    assert(zdb_register_policy(first, "/orgs", excessive) == ZDB_STATUS_INVALID_ARGUMENT);
    assert(zdb_register_index(first, (const uint8_t *)excessive, 16777217) == ZDB_STATUS_INVALID_ARGUMENT);
    uint8_t more = 9;
    assert(zdb_drop_index_page(first, 0, &more) == ZDB_STATUS_INVALID_ARGUMENT);
    assert(zdb_drop_index_page(first, 42, NULL) == ZDB_STATUS_INVALID_ARGUMENT);
    assert(zdb_drop_index_page(first, 42, &more) == ZDB_STATUS_OK && more == 0);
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
    assert(zdb_validate_auth(secured, (const uint8_t *)identity, sizeof(identity) - 1, &response) == ZDB_STATUS_OK);
    assert(response.len > 17 && response.ptr[3] == 2 && response.ptr[16] == 1);
    zdb_buffer_free(&response);
    assert(zdb_pull_changes(secured, "tenant", 0, &response) == ZDB_STATUS_PERMISSION_DENIED);
    zdb_buffer_free(&response);
    assert(zdb_pull_changes_auth(secured, "tenant", 0, (const uint8_t *)identity,
                                 sizeof(identity) - 1, &response) == ZDB_STATUS_OK);
    assert(response.ptr && response.len > 16);
    zdb_buffer_free(&response);
    zdb_close(secured);
    return 0;
}
