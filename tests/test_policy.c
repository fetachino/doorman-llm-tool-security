/* test_policy.c - Policy loading, validation, versioning, fail-closed state.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include "doorman_test.h"
#include "internal.h"

DMTEST_TEST(policy_load_minimal)
{
    dm_engine *e = dm_engine_create();
    dm_policy_meta meta;

    DMTEST_CHECK_EQ_INT(dm_engine_load_policy_json(e,
        "{\"policy_version\":\"1.0.0\",\"tools\":[]}"
    ), DM_POLICY_ERR_NONE);
    DMTEST_CHECK_EQ_INT(dm_engine_policy_meta(e, &meta), 0);
    DMTEST_CHECK_STR(meta.policy_version, "1.0.0");
    DMTEST_CHECK_EQ_INT(meta.tool_count, 0);
    dm_engine_destroy(e);
}

DMTEST_TEST(policy_rejects_invalid_documents)
{
    dm_engine *e = dm_engine_create();
    const char *cases[] = {
        /* not JSON */
        "nope",
        /* not an object */
        "[1,2,3]",
        /* missing version */
        "{\"tools\":[]}",
        /* bad version charset */
        "{\"policy_version\":\"bad version!\",\"tools\":[]}",
        /* unsupported protocol */
        "{\"policy_version\":\"1\",\"protocol_version\":2,\"tools\":[]}",
        /* fractional protocol */
        "{\"policy_version\":\"1\",\"protocol_version\":1.5,\"tools\":[]}",
        /* unknown top-level field */
        "{\"policy_version\":\"1\",\"tools\":[],\"evil\":true}",
        /* limits out of range */
        "{\"policy_version\":\"1\",\"tools\":[],"
        "\"limits\":{\"max_request_bytes\":10}}",
        "{\"policy_version\":\"1\",\"tools\":[],"
        "\"limits\":{\"max_depth\":1000}}",
        "{\"policy_version\":\"1\",\"tools\":[],"
        "\"limits\":{\"max_args\":-1}}",
        /* limits wrong type */
        "{\"policy_version\":\"1\",\"tools\":[],"
        "\"limits\":{\"max_depth\":\"8\"}}",
        /* tools not array */
        "{\"policy_version\":\"1\",\"tools\":{}}",
        /* missing tools */
        "{\"policy_version\":\"1\"}",
        /* tool entry missing name */
        "{\"policy_version\":\"1\",\"tools\":[{}]}",
        /* tool name bad charset */
        "{\"policy_version\":\"1\",\"tools\":[{\"name\":\"a b\"}]}",
        /* unknown tool field */
        "{\"policy_version\":\"1\",\"tools\":[{\"name\":\"a\",\"nope\":1}]}",
        /* bad role type */
        "{\"policy_version\":\"1\",\"tools\":[{\"name\":\"a\",\"roles\":\"x\"}]}",
        /* arg spec unknown field */
        "{\"policy_version\":\"1\",\"tools\":[{\"name\":\"a\",\"args\":"
        "{\"p\":{\"type\":\"string\",\"wild\":1}}}]}",
        /* arg spec bad type name */
        "{\"policy_version\":\"1\",\"tools\":[{\"name\":\"a\",\"args\":"
        "{\"p\":{\"type\":\"function\"}}}]}",
        /* arg missing type */
        "{\"policy_version\":\"1\",\"tools\":[{\"name\":\"a\",\"args\":"
        "{\"p\":{\"required\":true}}}]}",
        /* arg min > max */
        "{\"policy_version\":\"1\",\"tools\":[{\"name\":\"a\",\"args\":"
        "{\"n\":{\"type\":\"integer\",\"min\":5,\"max\":1}}}]}",
        /* max_length out of range */
        "{\"policy_version\":\"1\",\"tools\":[{\"name\":\"a\",\"args\":"
        "{\"p\":{\"type\":\"string\",\"max_length\":0}}}]}",
        /* one_of too large */
        "{\"policy_version\":\"1\",\"tools\":[{\"name\":\"a\",\"args\":"
        "{\"p\":{\"type\":\"string\",\"one_of\":[\"aaaaaaaaaa\","
        "\"bbbbbbbbbb\",\"cccccccccc\",\"dddddddddd\",\"eeeeeeeeee\","
        "\"ffffffffff\",\"gggggggggg\",\"hhhhhhhhhh\",\"iiiiiiiiii\"]}}]}",
        /* deny_rules not array */
        "{\"policy_version\":\"1\",\"tools\":[],\"deny_rules\":\"x\"}",
        /* rule without matcher */
        "{\"policy_version\":\"1\",\"tools\":[],\"deny_rules\":[{\"reason\":\"x\"}]}",
        /* arg without contains */
        "{\"policy_version\":\"1\",\"tools\":[],\"deny_rules\":[{\"arg\":\"p\"}]}",
        /* rule code out of range */
        "{\"policy_version\":\"1\",\"tools\":[],\"deny_rules\":[{\"tool\":\"a\",\"code\":50}]}",
        /* content_scan bad action */
        "{\"policy_version\":\"1\",\"tools\":[],"
        "\"content_scan\":{\"enabled\":true,\"action\":\"nuke\"}}",
        /* content_scan unknown field */
        "{\"policy_version\":\"1\",\"tools\":[],"
        "\"content_scan\":{\"enabled\":true,\"mode\":1}}",
        /* too many scan patterns */
        "{\"policy_version\":\"1\",\"tools\":[],\"content_scan\":"
        "{\"enabled\":true,\"patterns\":[\"a\",\"b\",\"c\",\"d\",\"e\","
        "\"f\",\"g\",\"h\",\"i\",\"j\",\"k\",\"l\",\"m\",\"n\",\"o\",\"p\",\"q\"]}}",
        NULL
    };

    for (int i = 0; cases[i] != NULL; i++) {
        int rc = dm_engine_load_policy_json(e, cases[i]);
        DMTEST_CHECK_EQ_INT(rc < 0, 1);
    }
    dm_engine_destroy(e);
}

DMTEST_TEST(policy_rejects_duplicate_tool_names)
{
    dm_engine *e = dm_engine_create();

    /* first-match lookup would let the later entry shadow the first */
    DMTEST_CHECK_EQ_INT(dm_engine_load_policy_json(e,
        "{\"policy_version\":\"1\",\"tools\":["
        "{\"name\":\"t\",\"roles\":[\"nobody\"]},"
        "{\"name\":\"t\",\"roles\":[]}]}"
    ), DM_POLICY_ERR_TOOL_ENTRY);
    dm_engine_destroy(e);
}

DMTEST_TEST(policy_accepts_valid_extras)
{
    dm_engine *e = dm_engine_create();
    dm_policy_meta meta;
    const char *policy =
        "{\"policy_version\":\"2.3.1\",\"protocol_version\":1,"
        "\"limits\":{\"max_request_bytes\":1024,\"max_depth\":4,"
        "\"max_args\":8,\"max_string_length\":128},"
        "\"tools\":[{\"name\":\"a.b\",\"enabled\":false,"
        "\"roles\":[\"x\"],\"environments\":[\"dev\"],\"max_args\":2,"
        "\"args\":{\"p\":{\"type\":\"string\",\"required\":true,"
        "\"max_length\":16,\"one_of\":[\"ok\"],\"forbid\":[\"..\"]},"
        "\"n\":{\"type\":\"integer\",\"min\":0,\"max\":9},"
        "\"z\":{\"type\":\"null\"},\"b\":{\"type\":\"boolean\"}}}],"
        "\"deny_rules\":[{\"tool\":\"shell.*\",\"code\":150,\"reason\":\"no\"},"
        "{\"arg\":\"*\",\"contains\":\"DROP\"}],"
        "\"content_scan\":{\"enabled\":true,\"action\":\"flag\"}}";

    DMTEST_CHECK_EQ_INT(dm_engine_load_policy_json(e, policy), DM_POLICY_ERR_NONE);
    DMTEST_CHECK_EQ_INT(dm_engine_policy_meta(e, &meta), 0);
    DMTEST_CHECK_STR(meta.policy_version, "2.3.1");
    DMTEST_CHECK_EQ_INT(meta.tool_count, 1);
    DMTEST_CHECK_EQ_INT(meta.deny_rule_count, 2);
    DMTEST_CHECK_EQ_INT(meta.limit_max_request_bytes, 1024);
    DMTEST_CHECK_EQ_INT(meta.limit_max_depth, 4);
    DMTEST_CHECK_EQ_INT(meta.limit_max_args, 8);
    DMTEST_CHECK_EQ_INT(meta.limit_max_string_length, 128);
    dm_engine_destroy(e);
}

DMTEST_TEST(policy_atomic_replace)
{
    static const char req_t1[] =
        "{\"protocol_version\":1,\"request_id\":\"r\",\"tool\":\"t1\"}";
    static const char req_t2[] =
        "{\"protocol_version\":1,\"request_id\":\"r\",\"tool\":\"t2\"}";
    dm_engine *e = dm_engine_create();
    dm_policy_meta meta;
    dm_result r;

    DMTEST_CHECK_EQ_INT(dm_engine_load_policy_json(e,
        "{\"policy_version\":\"1\",\"tools\":[{\"name\":\"t1\"}]}"
    ), DM_POLICY_ERR_NONE);
    /* A failed reload keeps the previous policy. */
    DMTEST_CHECK(dm_engine_load_policy_json(e,
        "{broken json") < 0);
    DMTEST_CHECK_EQ_INT(dm_engine_policy_meta(e, &meta), 0);
    DMTEST_CHECK_STR(meta.policy_version, "1");
    /* The old policy still works. */
    DMTEST_CHECK_EQ_INT(dm_engine_decide_json(e, req_t1, strlen(req_t1), &r), 0);
    /* And a successful reload replaces it wholesale. */
    DMTEST_CHECK_EQ_INT(dm_engine_load_policy_json(e,
        "{\"policy_version\":\"2\",\"tools\":[{\"name\":\"t2\"}]}"
    ), DM_POLICY_ERR_NONE);
    DMTEST_CHECK_EQ_INT(dm_engine_decide_json(e, req_t2, strlen(req_t2), &r), 0);
    DMTEST_CHECK_EQ_INT(dm_engine_decide_json(e, req_t1, strlen(req_t1), &r), 1);
    DMTEST_CHECK_STR(r.policy_version, "2");
    dm_engine_destroy(e);
}

DMTEST_TEST(policy_not_loaded_fails_closed)
{
    static const char req[] =
        "{\"protocol_version\":1,\"request_id\":\"r\",\"tool\":\"t\"}";
    dm_engine *e = dm_engine_create();
    dm_result r;

    DMTEST_CHECK_EQ_INT(dm_engine_decide_json(e, req, strlen(req), &r), 2);
    DMTEST_CHECK_EQ_INT(r.decision, DM_DECISION_ERROR);
    DMTEST_CHECK_EQ_INT(r.reason, DM_REASON_ERR_NOT_LOADED);
    /* Structured convenience API too. */
    DMTEST_CHECK_EQ_INT(dm_engine_decide_args(e, "t", "role", "dev", NULL, 0, &r), 2);
    DMTEST_CHECK_EQ_INT(r.reason, DM_REASON_ERR_NOT_LOADED);
    dm_engine_destroy(e);
}

DMTEST_TEST(policy_null_and_bad_args)
{
    dm_engine *e = dm_engine_create();
    dm_result r;

    DMTEST_CHECK_EQ_INT(dm_engine_load_policy_json(e,
        "{\"policy_version\":\"1\",\"tools\":[]}"), DM_POLICY_ERR_NONE);
    DMTEST_CHECK(dm_engine_load_policy_json(e, NULL) != 0);
    DMTEST_CHECK(dm_engine_load_policy_file(e, NULL) != 0);
    DMTEST_CHECK_EQ_INT(dm_engine_load_policy_file(e, "does/not/exist.json"),
                        DM_POLICY_ERR_IO);
    /* decide with NULL tool name via the structured API */
    DMTEST_CHECK_EQ_INT(dm_engine_decide_args(e, NULL, "role", "dev", NULL, 0, &r), 2);
    DMTEST_CHECK_EQ_INT(r.reason, DM_REASON_ERR_NULL);
    dm_engine_destroy(e);
}

int main(void)
{
    DMTEST_RUN(policy_load_minimal);
    DMTEST_RUN(policy_rejects_invalid_documents);
    DMTEST_RUN(policy_rejects_duplicate_tool_names);
    DMTEST_RUN(policy_accepts_valid_extras);
    DMTEST_RUN(policy_atomic_replace);
    DMTEST_RUN(policy_not_loaded_fails_closed);
    DMTEST_RUN(policy_null_and_bad_args);
    DMTEST_SUMMARY();
}
