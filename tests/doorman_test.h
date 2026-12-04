/* doorman_test.h - Minimal test framework for the Doorman suite.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef DOORMAN_TEST_H
#define DOORMAN_TEST_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define DMTEST_TEST(name) \
    static void name(void); \
    static void name(void)

#define DMTEST_RUN(name) \
    do { \
        dmtest_current = #name; \
        dmtest_pre = dmtest_failures; \
        name(); \
        printf("[%s] %s\n", dmtest_failures == dmtest_pre ? "PASS" : "FAIL", #name); \
        dmtest_pass += (dmtest_failures == dmtest_pre) ? 1 : 0; \
        dmtest_total++; \
    } while (0)

/* Counters are per-TU; files that include the header without using every
 * macro would trigger -Wunused-variable, hence the unused annotation. */
#if defined(__GNUC__) || defined(__clang__)
#define DMTEST_UNUSED __attribute__((unused))
#else
#define DMTEST_UNUSED
#endif

static DMTEST_UNUSED int dmtest_failures = 0;
static DMTEST_UNUSED int dmtest_checks = 0;
static DMTEST_UNUSED int dmtest_pre = 0;
static DMTEST_UNUSED int dmtest_pass = 0;
static DMTEST_UNUSED int dmtest_total = 0;
static DMTEST_UNUSED const char *dmtest_current = "";

#define DMTEST_CHECK(cond) \
    do { \
        dmtest_checks++; \
        if (!(cond)) { \
            dmtest_failures++; \
            fprintf(stderr, "  FAIL %s:%d (%s): %s\n", dmtest_current, \
                    __LINE__, __func__, #cond); \
        } \
    } while (0)

#define DMTEST_CHECK_EQ_INT(a, b) \
    do { \
        dmtest_checks++; \
        if ((long long)(a) != (long long)(b)) { \
            dmtest_failures++; \
            fprintf(stderr, "  FAIL %s:%d: %s == %lld (got %lld)\n", \
                    dmtest_current, __LINE__, #a "==" #b, \
                    (long long)(b), (long long)(a)); \
        } \
    } while (0)

#define DMTEST_CHECK_STR(a, b) \
    do { \
        dmtest_checks++; \
        if (strcmp((a), (b)) != 0) { \
            dmtest_failures++; \
            fprintf(stderr, "  FAIL %s:%d: %s == \"%s\" (got \"%s\")\n", \
                    dmtest_current, __LINE__, #a, (b), (a)); \
        } \
    } while (0)

#define DMTEST_SUMMARY() \
    do { \
        printf("tests: %d/%d passed, %d checks, %d failures\n", \
               dmtest_pass, dmtest_total, dmtest_checks, dmtest_failures); \
        return dmtest_failures == 0 ? 0 : 1; \
    } while (0)

#endif /* DOORMAN_TEST_H */
