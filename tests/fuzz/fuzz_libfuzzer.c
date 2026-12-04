/* fuzz_libfuzzer.c - libFuzzer harness for the Doorman parser and
 * decision pipeline. Built only with DOORMAN_ENABLE_FUZZ=ON on a
 * toolchain that ships -fsanitize=fuzzer (Clang).
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include "doorman/doorman.h"

#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* The library API takes NUL-terminated strings; copy into a bounded
     * buffer so the contract is respected for any fuzzer input. */
    char buf[8192];
    size_t len = size > sizeof(buf) - 1 ? sizeof(buf) - 1 : size;
    dm_engine *e;
    dm_result r;

    memcpy(buf, data, len);
    buf[len] = 0;
    if (memchr(buf, 0, len) != NULL) return 0; /* embedded NUL is invalid input */

    e = dm_engine_create();
    if (e == NULL) return 0;

    (void)dm_engine_load_policy_json(e, "{\"policy_version\":\"1\","
        "\"tools\":[{\"name\":\"filesystem.read_file\",\"args\":"
        "{\"path\":{\"type\":\"string\",\"required\":true}}}]}");

    (void)dm_engine_decide_json(e, buf, len, &r);

    /* policy loading must never fail open */
    if (dm_engine_load_policy_json(e, buf) < 0) {
        int rc = dm_engine_decide_json(e, "{\"protocol_version\":1,"
            "\"request_id\":\"x\",\"tool\":\"t\"}", 56, &r);
        if (rc != 2 || r.decision != DM_DECISION_ERROR) abort();
    }

    dm_engine_destroy(e);
    return 0;
}
