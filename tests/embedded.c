// SPDX-License-Identifier: Apache-2.0
#include "zdb.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

int main(int argc, char **argv) {
    if (argc != 3) return 2;
    int32_t provider = zdb_crc32c_provider();
    if (provider < 0 || provider != atoi(argv[1])) return 3;
    printf("Embedded CRC32C self-test passed (provider=%d)\n", (int)provider);
    ZdbHandle *first = NULL;
    ZdbHandle *second = NULL;
    if (zdb_open(argv[2], NULL, &first) != ZDB_STATUS_OK || !first) return 4;
    if (zdb_open(argv[2], NULL, &second) != ZDB_STATUS_DIRECTORY_BUSY || second) return 5;
    zdb_close(first);
    if (zdb_open(argv[2], NULL, &second) != ZDB_STATUS_OK || !second) return 6;
    zdb_close(second);
    return 0;
}
