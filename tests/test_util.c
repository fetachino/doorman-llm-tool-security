/* test_util.c - UTF-8 validation, wildcard matching, and string helpers.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include "doorman_test.h"
#include "internal.h"

DMTEST_TEST(utf8_valid_ascii)
{
    DMTEST_CHECK_EQ_INT(dm_utf8_valid((const unsigned char *)"hello world", 11), 1);
    DMTEST_CHECK_EQ_INT(dm_utf8_valid((const unsigned char *)"", 0), 1);
    DMTEST_CHECK_EQ_INT(dm_utf8_valid((const unsigned char *)"a\nb", 3), 1);
}

DMTEST_TEST(utf8_valid_multibyte)
{
    /* U+00E9 = C3 A9 */
    const unsigned char e_acute[] = { 0xC3, 0xA9 };
    /* U+20AC euro = E2 82 AC */
    const unsigned char euro[] = { 0xE2, 0x82, 0xAC };
    /* U+1F600 = F0 9F 98 80 */
    const unsigned char emoji[] = { 0xF0, 0x9F, 0x98, 0x80 };
    /* U+10FFFF max = F4 8F BF BF */
    const unsigned char max_cp[] = { 0xF4, 0x8F, 0xBF, 0xBF };

    DMTEST_CHECK_EQ_INT(dm_utf8_valid(e_acute, 2), 1);
    DMTEST_CHECK_EQ_INT(dm_utf8_valid(euro, 3), 1);
    DMTEST_CHECK_EQ_INT(dm_utf8_valid(emoji, 4), 1);
    DMTEST_CHECK_EQ_INT(dm_utf8_valid(max_cp, 4), 1);
}

DMTEST_TEST(utf8_rejects_invalid)
{
    /* invalid continuation */
    const unsigned char bad1[] = { 0xC3, 0x28 };
    /* truncated 3-byte */
    const unsigned char bad2[] = { 0xE2, 0x82 };
    /* overlong 'A' = C1 81 */
    const unsigned char bad3[] = { 0xC1, 0x81 };
    /* overlong U+00A9 = C0 A9 */
    const unsigned char bad4[] = { 0xC0, 0xA9 };
    /* surrogate D800 encoded = ED A0 80 */
    const unsigned char bad5[] = { 0xED, 0xA0, 0x80 };
    /* above U+10FFFF = F4 90 80 80 */
    const unsigned char bad6[] = { 0xF4, 0x90, 0x80, 0x80 };
    /* 0xFE lead byte */
    const unsigned char bad7[] = { 0xFE, 0xFE, 0xFE };
    /* bare continuation byte */
    const unsigned char bad8[] = { 0x80 };
    /* overlong 3-byte NUL = E0 80 80 */
    const unsigned char bad9[] = { 0xE0, 0x80, 0x80 };
    /* overlong 4-byte U+0080 = F0 80 80 80 */
    const unsigned char bad10[] = { 0xF0, 0x80, 0x80, 0x80 };

    DMTEST_CHECK_EQ_INT(dm_utf8_valid(bad1, 2), 0);
    DMTEST_CHECK_EQ_INT(dm_utf8_valid(bad2, 2), 0);
    DMTEST_CHECK_EQ_INT(dm_utf8_valid(bad3, 2), 0);
    DMTEST_CHECK_EQ_INT(dm_utf8_valid(bad4, 2), 0);
    DMTEST_CHECK_EQ_INT(dm_utf8_valid(bad5, 3), 0);
    DMTEST_CHECK_EQ_INT(dm_utf8_valid(bad6, 4), 0);
    DMTEST_CHECK_EQ_INT(dm_utf8_valid(bad7, 3), 0);
    DMTEST_CHECK_EQ_INT(dm_utf8_valid(bad8, 1), 0);
    DMTEST_CHECK_EQ_INT(dm_utf8_valid(bad9, 3), 0);
    DMTEST_CHECK_EQ_INT(dm_utf8_valid(bad10, 4), 0);
    /* full document with a single bad byte anywhere */
    const unsigned char doc[] = "ok text \xC3 garbage";
    DMTEST_CHECK_EQ_INT(dm_utf8_valid(doc, sizeof(doc) - 1), 0);
}

DMTEST_TEST(wildcard_match)
{
    DMTEST_CHECK_EQ_INT(dm_wildcard_match("shell.*", "shell.execute"), 1);
    DMTEST_CHECK_EQ_INT(dm_wildcard_match("shell.*", "shellx.execute"), 0);
    DMTEST_CHECK_EQ_INT(dm_wildcard_match("*", "anything"), 1);
    DMTEST_CHECK_EQ_INT(dm_wildcard_match("*", ""), 1);
    DMTEST_CHECK_EQ_INT(dm_wildcard_match("exact", "exact"), 1);
    DMTEST_CHECK_EQ_INT(dm_wildcard_match("exact", "exact2"), 0);
    DMTEST_CHECK_EQ_INT(dm_wildcard_match("a*b*c", "aXbYc"), 1);
    DMTEST_CHECK_EQ_INT(dm_wildcard_match("a*b*c", "abc"), 1);
    DMTEST_CHECK_EQ_INT(dm_wildcard_match("a*b*c", "aXc"), 0);
    DMTEST_CHECK_EQ_INT(dm_wildcard_match("", "a"), 0);
    DMTEST_CHECK_EQ_INT(dm_wildcard_match("", ""), 1);
    DMTEST_CHECK_EQ_INT(dm_wildcard_match("*.*", "a.b"), 1);
}

DMTEST_TEST(strcasestr)
{
    DMTEST_CHECK(dm_strcasestr("Hello World", "world") != NULL);
    DMTEST_CHECK(dm_strcasestr("Hello World", "WORLD") != NULL);
    DMTEST_CHECK(dm_strcasestr("short", "shorter") == NULL);
    DMTEST_CHECK(dm_strcasestr("needle in", "needle") != NULL);
    DMTEST_CHECK_EQ_INT(dm_strcasestr("abc", "") == (const char *)"abc", 1);
    DMTEST_CHECK(dm_strcasestr("", "a") == NULL);
}

DMTEST_TEST(strlcpy)
{
    char buf[8];

    DMTEST_CHECK_EQ_INT(dm_strlcpy(buf, "abc", sizeof(buf)), 0);
    DMTEST_CHECK_STR(buf, "abc");
    DMTEST_CHECK_EQ_INT(dm_strlcpy(buf, "0123456789", sizeof(buf)), -1);
    DMTEST_CHECK_STR(buf, "0123456"); /* truncated but terminated */
    DMTEST_CHECK_EQ_INT(dm_strlcpy(buf, "", sizeof(buf)), 0);
    DMTEST_CHECK_STR(buf, "");
}

int main(void)
{
    DMTEST_RUN(utf8_valid_ascii);
    DMTEST_RUN(utf8_valid_multibyte);
    DMTEST_RUN(utf8_rejects_invalid);
    DMTEST_RUN(wildcard_match);
    DMTEST_RUN(strcasestr);
    DMTEST_RUN(strlcpy);
    DMTEST_SUMMARY();
}
