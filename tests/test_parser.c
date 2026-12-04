/* test_parser.c - Structural validation of request envelopes.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include "doorman_test.h"
#include "internal.h"
#include "cJSON.h"

/* Build a policy engine with only limits configured (no tools needed for
 * parser tests). */
static dm_engine *eng_with_limits(void)
{
    dm_engine *e = dm_engine_create();
    const char *policy =
        "{\"policy_version\":\"1.0.0\",\"tools\":[],"
        "\"limits\":{\"max_request_bytes\":512,\"max_depth\":8,"
        "\"max_args\":4,\"max_string_length\":64}}";
    if (dm_engine_load_policy_json(e, policy) != DM_POLICY_ERR_NONE) {
        fprintf(stderr, "internal: limit policy failed to load\n");
        exit(1);
    }
    return e;
}

static int parse(dm_engine *e, const char *json, dm_request *req, cJSON **doc)
{
    return dm_parse_request(e, json, strlen(json), req, doc);
}

DMTEST_TEST(parse_ok_full_envelope)
{
    dm_engine *e = eng_with_limits();
    dm_request req;
    cJSON *doc = NULL;
    int rc;

    rc = parse(e,
        "{\"protocol_version\":1,\"request_id\":\"req-1\",\"tool\":\"a.b\","
        "\"arguments\":{\"x\":\"1\"},"
        "\"caller\":{\"role\":\"analyst\",\"agent_id\":\"ag\",\"session_id\":\"s\"},"
        "\"context\":{\"environment\":\"prod\"},\"timestamp_ms\":1764850000000}",
        &req, &doc);
    DMTEST_CHECK_EQ_INT(rc, DM_REASON_OK);
    DMTEST_CHECK_STR(req.request_id, "req-1");
    DMTEST_CHECK_STR(req.tool, "a.b");
    DMTEST_CHECK_STR(req.caller_role, "analyst");
    DMTEST_CHECK_STR(req.agent_id, "ag");
    DMTEST_CHECK_STR(req.session_id, "s");
    DMTEST_CHECK_STR(req.environment, "prod");
    DMTEST_CHECK_EQ_INT(req.arg_count, 1);
    DMTEST_CHECK_EQ_INT((long long)req.timestamp_ms, 1764850000000LL);
    cJSON_Delete(doc);
    dm_engine_destroy(e);
}

DMTEST_TEST(parse_missing_required_fields)
{
    dm_engine *e = eng_with_limits();
    dm_request req;
    cJSON *doc = NULL;

    /* no tool */
    DMTEST_CHECK_EQ_INT(parse(e, "{\"protocol_version\":1,\"request_id\":\"r\"}",
                              &req, &doc), DM_REASON_ERR_MALFORMED);
    /* no request_id */
    DMTEST_CHECK_EQ_INT(parse(e, "{\"protocol_version\":1,\"tool\":\"a\"}",
                              &req, &doc), DM_REASON_ERR_MALFORMED);
    /* no protocol_version */
    DMTEST_CHECK_EQ_INT(parse(e, "{\"request_id\":\"r\",\"tool\":\"a\"}",
                              &req, &doc), DM_REASON_ERR_PROTOCOL);
    /* null tool */
    DMTEST_CHECK_EQ_INT(parse(e,
        "{\"protocol_version\":1,\"request_id\":\"r\",\"tool\":null}",
        &req, &doc), DM_REASON_ERR_MALFORMED);
    /* wrong protocol version */
    DMTEST_CHECK_EQ_INT(parse(e,
        "{\"protocol_version\":2,\"request_id\":\"r\",\"tool\":\"a\"}",
        &req, &doc), DM_REASON_ERR_PROTOCOL);
    dm_engine_destroy(e);
}

DMTEST_TEST(parse_rejects_unknown_fields)
{
    dm_engine *e = eng_with_limits();
    dm_request req;
    cJSON *doc = NULL;

    DMTEST_CHECK_EQ_INT(parse(e,
        "{\"protocol_version\":1,\"request_id\":\"r\",\"tool\":\"a\",\"extra\":1}",
        &req, &doc), DM_REASON_ERR_MALFORMED);
    DMTEST_CHECK_EQ_INT(parse(e,
        "{\"protocol_version\":1,\"request_id\":\"r\",\"tool\":\"a\","
        "\"caller\":{\"role\":\"x\",\"boom\":1}}",
        &req, &doc), DM_REASON_ERR_MALFORMED);
    DMTEST_CHECK_EQ_INT(parse(e,
        "{\"protocol_version\":1,\"request_id\":\"r\",\"tool\":\"a\","
        "\"context\":{\"env\":\"x\"}}",
        &req, &doc), DM_REASON_ERR_MALFORMED);
    dm_engine_destroy(e);
}

DMTEST_TEST(parse_rejects_bad_types)
{
    dm_engine *e = eng_with_limits();
    dm_request req;
    cJSON *doc = NULL;

    /* arguments not an object */
    DMTEST_CHECK_EQ_INT(parse(e,
        "{\"protocol_version\":1,\"request_id\":\"r\",\"tool\":\"a\",\"arguments\":[]}",
        &req, &doc), DM_REASON_ERR_MALFORMED);
    /* arguments null */
    DMTEST_CHECK_EQ_INT(parse(e,
        "{\"protocol_version\":1,\"request_id\":\"r\",\"tool\":\"a\",\"arguments\":null}",
        &req, &doc), DM_REASON_ERR_MALFORMED);
    /* caller not object */
    DMTEST_CHECK_EQ_INT(parse(e,
        "{\"protocol_version\":1,\"request_id\":\"r\",\"tool\":\"a\",\"caller\":\"x\"}",
        &req, &doc), DM_REASON_ERR_MALFORMED);
    /* timestamp negative / fractional */
    DMTEST_CHECK_EQ_INT(parse(e,
        "{\"protocol_version\":1,\"request_id\":\"r\",\"tool\":\"a\",\"timestamp_ms\":-1}",
        &req, &doc), DM_REASON_ERR_MALFORMED);
    DMTEST_CHECK_EQ_INT(parse(e,
        "{\"protocol_version\":1,\"request_id\":\"r\",\"tool\":\"a\",\"timestamp_ms\":1.5}",
        &req, &doc), DM_REASON_ERR_MALFORMED);
    dm_engine_destroy(e);
}

DMTEST_TEST(parse_rejects_name_charset)
{
    dm_engine *e = eng_with_limits();
    dm_request req;
    cJSON *doc = NULL;

    /* tool with whitespace */
    DMTEST_CHECK_EQ_INT(parse(e,
        "{\"protocol_version\":1,\"request_id\":\"r\",\"tool\":\"a b\"}",
        &req, &doc), DM_REASON_ERR_MALFORMED);
    /* tool with slash */
    DMTEST_CHECK_EQ_INT(parse(e,
        "{\"protocol_version\":1,\"request_id\":\"r\",\"tool\":\"a/b\"}",
        &req, &doc), DM_REASON_ERR_MALFORMED);
    /* unicode tool name */
    DMTEST_CHECK_EQ_INT(parse(e,
        "{\"protocol_version\":1,\"request_id\":\"r\",\"tool\":\"\\u00e9vil\"}",
        &req, &doc), DM_REASON_ERR_MALFORMED);
    /* request_id with control-ish chars */
    DMTEST_CHECK_EQ_INT(parse(e,
        "{\"protocol_version\":1,\"request_id\":\"r\\u0000\",\"tool\":\"a\"}",
        &req, &doc), DM_REASON_ERR_MALFORMED);
    dm_engine_destroy(e);
}

DMTEST_TEST(parse_rejects_size_depth_nul_utf8)
{
    dm_engine *e = eng_with_limits();
    dm_request req;
    cJSON *doc = NULL;
    char big[600];
    char deep[200];
    size_t i;

    memset(big, 'x', sizeof(big));
    big[0] = '{';
    big[sizeof(big) - 1] = '}';
    /* oversized input is checked before parsing; no NUL terminator needed */
    DMTEST_CHECK_EQ_INT(dm_parse_request(e, big, sizeof(big), &req, &doc),
                        DM_REASON_ERR_SIZE);

    for (i = 0; i < sizeof(deep) - 1; i++) deep[i] = '[';
    deep[sizeof(deep) - 1] = '\0';
    DMTEST_CHECK_EQ_INT(parse(e, deep, &req, &doc), DM_REASON_ERR_DEPTH);

    /* NUL byte in the middle */
    DMTEST_CHECK_EQ_INT(
        dm_parse_request(e, "{\"a\":1\0X", 10, &req, &doc),
        DM_REASON_ERR_PARSE);
    /* invalid UTF-8 */
    DMTEST_CHECK_EQ_INT(
        dm_parse_request(e, "\xC3\x28", 2, &req, &doc),
        DM_REASON_ERR_UTF8);
    /* empty */
    DMTEST_CHECK_EQ_INT(dm_parse_request(e, "", 0, &req, &doc),
                        DM_REASON_ERR_PARSE);
    /* NULL */
    DMTEST_CHECK_EQ_INT(dm_parse_request(e, NULL, 4, &req, &doc),
                        DM_REASON_ERR_NULL);
    dm_engine_destroy(e);
}

DMTEST_TEST(parse_rejects_trailing_garbage)
{
    dm_engine *e = eng_with_limits();
    dm_request req;
    cJSON *doc = NULL;

    DMTEST_CHECK_EQ_INT(parse(e, "{\"protocol_version\":1} {}",
                              &req, &doc), DM_REASON_ERR_PARSE);
    DMTEST_CHECK_EQ_INT(parse(e, "{\"protocol_version\":1} xx",
                              &req, &doc), DM_REASON_ERR_PARSE);
    /* but trailing whitespace is fine */
    DMTEST_CHECK_EQ_INT(parse(e, "{\"protocol_version\":1}  \n",
                              &req, &doc), DM_REASON_ERR_MALFORMED);
    dm_engine_destroy(e);
}

int main(void)
{
    DMTEST_RUN(parse_ok_full_envelope);
    DMTEST_RUN(parse_missing_required_fields);
    DMTEST_RUN(parse_rejects_unknown_fields);
    DMTEST_RUN(parse_rejects_bad_types);
    DMTEST_RUN(parse_rejects_name_charset);
    DMTEST_RUN(parse_rejects_size_depth_nul_utf8);
    DMTEST_RUN(parse_rejects_trailing_garbage);
    DMTEST_SUMMARY();
}
