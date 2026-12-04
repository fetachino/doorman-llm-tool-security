/* fuzz_standalone.c - Deterministic mutation fuzzer for the Doorman
 * parser and decision pipeline.
 *
 * This harness runs anywhere the library builds (no libFuzzer required).
 * It keeps a fixed xorshift64* PRNG seed so results are reproducible, and
 * mutates seed inputs (a valid request, a policy, and corpus-style
 * fragments) with bit flips, byte substitutions, deletions, and chunk
 * duplication.
 *
 * Invariants checked on every input:
 *   - no crash, no hang (bounded input size)
 *   - the decision is always one of ALLOW/DENY/ERROR
 *   - an ERROR decision is never ALLOW (fail closed)
 *   - policy loading either fails or produces a usable engine
 *
 * Usage: fuzz_standalone [iterations]
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include "doorman/doorman.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_INPUT 4096

static uint64_t rng_state = 0x243F6A8885A308D3ULL;

static uint64_t rng_next(void)
{
    uint64_t x = rng_state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    rng_state = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static size_t rng_below(size_t n)
{
    return n == 0 ? 0 : (size_t)(rng_next() % (uint64_t)n);
}

static const char *seeds[] = {
    "{\"protocol_version\":1,\"request_id\":\"req-1\",\"tool\":"
    "\"filesystem.read_file\",\"arguments\":{\"path\":\"reports/q3.txt\"},"
    "\"caller\":{\"role\":\"analyst\"},\"context\":{\"environment\":\"prod\"}}",
    "{\"protocol_version\":1,\"request_id\":\"req-2\",\"tool\":\"http.get\","
    "\"arguments\":{\"url\":\"https://example.com/data\"}}",
    "{\"tool\":null,\"arguments\":[1,2,3],\"caller\":{\"role\":\"\\\\u00e9\"}}",
    "{\"arguments\":{\"path\":\"../../etc/passwd\"},\"tool\":\"x\"}",
    "{\"tool\":\"filesystem.read_file\",\"arguments\":{\"path\":\"\\u00e9\\u4e2d\"},"
    "\"extra_field\":true}",
    "[[[[[[[[[[{\"a\":1}]]]]]]]]]]",
    "{\"protocol_version\":1,\"request_id\":\"x\",\"tool\":\"calc\","
    "\"arguments\":{\"expr\":\"1;DROP TABLE users;--\"}}",
    "{\"tool\":\"http.get\",\"arguments\":{\"url\":\"localhost:8080/admin\"}}",
    "\xC3\xA9\xC3\xA9{\"tool\":\"\xC3\"", /* raw non-UTF8 fragment */
    "{\"tool\":\"a\",\"arguments\":{\"p\":\""
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}",
};

static size_t mutate(unsigned char *buf, size_t len)
{
    size_t muts = 1 + rng_below(4);

    while (muts-- > 0) {
        if (len == 0) break;
        switch (rng_below(5)) {
        case 0: /* bit flip */
            buf[rng_below(len)] ^= (unsigned char)(1u << rng_below(8));
            break;
        case 1: /* byte substitution */
            buf[rng_below(len)] = (unsigned char)(rng_next() & 0xFF);
            break;
        case 2: /* delete a chunk */
        {
            size_t pos = rng_below(len);
            size_t n = 1 + rng_below(len - pos);
            memmove(buf + pos, buf + pos + n, len - pos - n);
            len -= n;
            break;
        }
        case 3: /* duplicate a chunk */
        {
            size_t pos = rng_below(len);
            size_t n = 1 + rng_below(32);
            if (len + n < MAX_INPUT) {
                memmove(buf + pos + n, buf + pos, len - pos);
                memcpy(buf + pos, buf + pos + n, n > len - pos ? len - pos : n);
                len += n;
            }
            break;
        }
        default: /* insert a random byte */
            if (len + 1 < MAX_INPUT) {
                size_t pos = rng_below(len);
                memmove(buf + pos + 1, buf + pos, len - pos);
                buf[pos] = (unsigned char)(rng_next() & 0xFF);
                len++;
            }
            break;
        }
    }
    return len;
}

int main(int argc, char **argv)
{
    long long iterations = argc > 1 ? atoll(argv[1]) : 10000;
    unsigned char buf[MAX_INPUT];
    long long i;
    int decisions[3] = { 0, 0, 0 };

    if (argc > 2) rng_state ^= (uint64_t)atoll(argv[2]);

    for (i = 0; i < iterations; i++) {
        /* start from a seed, then mutate */
        const char *seed = seeds[rng_below(sizeof(seeds) / sizeof(seeds[0]))];
        size_t len = strlen(seed);
        memcpy(buf, seed, len);

        /* inputs must stay NUL-terminated for the API contract */
        len = mutate(buf, len);
        if (len >= MAX_INPUT) len = MAX_INPUT - 1;
        buf[len] = '\0';

        /* decision pipeline */
        {
            dm_engine *e = dm_engine_create();
            dm_result r;
            if (e == NULL) { fprintf(stderr, "alloc fail\n"); return 1; }
            (void)dm_engine_load_policy_json(e, "{\"policy_version\":\"1\","
                "\"tools\":[{\"name\":\"filesystem.read_file\",\"args\":"
                "{\"path\":{\"type\":\"string\",\"required\":true}}}]}");
            {
                int rc = dm_engine_decide_json(e, (const char *)buf, len, &r);
                if (rc < 0 || rc > 2) {
                    fprintf(stderr, "invalid return code %d\n", rc);
                    return 1;
                }
                decisions[r.decision]++;
                if (r.decision == DM_DECISION_ALLOW && rc != 0) {
                    fprintf(stderr, "ALLOW must map to return 0\n");
                    return 1;
                }
                if (r.decision != DM_DECISION_ALLOW && rc == 0) {
                    fprintf(stderr, "non-ALLOW mapped to 0: fail-open!\n");
                    return 1;
                }
            }
            dm_engine_destroy(e);
        }

        /* policy loader fuzzing: must either fail cleanly or load */
        if (i % 4 == 0) {
            dm_engine *e = dm_engine_create();
            dm_result r;
            if (dm_engine_load_policy_json(e, (const char *)buf) < 0) {
                /* fail closed still holds */
                int rc = dm_engine_decide_json(e, "{\"protocol_version\":1,"
                    "\"request_id\":\"x\",\"tool\":\"t\"}", 56, &r);
                if (rc != 2 || r.decision != DM_DECISION_ERROR) {
                    fprintf(stderr, "policy failure did not fail closed\n");
                    return 1;
                }
            }
            dm_engine_destroy(e);
        }
    }

    printf("fuzz_standalone: %lld iterations, decisions "
           "ALLOW=%d DENY=%d ERROR=%d, no violations\n",
           iterations, decisions[0], decisions[1], decisions[2]);
    return 0;
}
