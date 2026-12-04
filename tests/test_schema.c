/* test_schema.c - Argument schema validation, bounds, and limits.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include "doorman_test.h"
#include "internal.h"
#include "cJSON.h"

static dm_engine *eng;
static dm_tool_policy tool;
static cJSON *doc;

static void load(const char *policy, const char *args_json)
{
    dm_engine *tmp = dm_engine_create();

    DMTEST_CHECK_EQ_INT(dm_engine_load_policy_json(tmp, policy),
                        DM_POLICY_ERR_NONE);
    eng = tmp;
    /* fetch the single tool */
    memcpy(&tool, eng->tools, sizeof(tool));
    doc = args_json ? cJSON_Parse(args_json) : NULL;
}

static void teardown(void)
{
    /* eng owns tool memory; tool is a shallow copy, so only destroy eng */
    dm_engine_destroy(eng);
    eng = NULL;
    if (doc != NULL) { cJSON_Delete(doc); doc = NULL; }
}

static int check(char *detail, size_t n)
{
    return dm_validate_args(&tool, doc, doc ? (size_t)cJSON_GetArraySize(doc) : 0,
                            4, 1024, detail, n);
}

DMTEST_TEST(schema_string_ok)
{
    char detail[128];
    load("{\"policy_version\":\"1\",\"tools\":[{\"name\":\"t\",\"args\":"
         "{\"p\":{\"type\":\"string\",\"required\":true,\"max_length\":32,"
         "\"forbid\":[\"..\"],\"one_of\":[\"a\",\"b\"]}}}]}",
         "{\"p\":\"b\"}");
    DMTEST_CHECK_EQ_INT(check(detail, sizeof(detail)), DM_REASON_OK);
    teardown();
}

DMTEST_TEST(schema_required_missing)
{
    char detail[128];
    load("{\"policy_version\":\"1\",\"tools\":[{\"name\":\"t\",\"args\":"
         "{\"p\":{\"type\":\"string\",\"required\":true}}}]}",
         "{\"other\":\"x\"}");
    /* strict schema wins: the undeclared argument is reported first */
    DMTEST_CHECK_EQ_INT(check(detail, sizeof(detail)), DM_DENY_SCHEMA_UNKNOWN);
    teardown();

    load("{\"policy_version\":\"1\",\"tools\":[{\"name\":\"t\",\"args\":"
         "{\"p\":{\"type\":\"string\",\"required\":true}}}]}",
         NULL);
    DMTEST_CHECK_EQ_INT(check(detail, sizeof(detail)), DM_DENY_SCHEMA_MISSING);
    teardown();
}

DMTEST_TEST(schema_unknown_argument)
{
    char detail[128];
    load("{\"policy_version\":\"1\",\"tools\":[{\"name\":\"t\",\"args\":"
         "{\"p\":{\"type\":\"string\"}}}]}",
         "{\"undeclared\":\"x\"}");
    DMTEST_CHECK_EQ_INT(check(detail, sizeof(detail)), DM_DENY_SCHEMA_UNKNOWN);
    teardown();
}

DMTEST_TEST(schema_type_mismatches)
{
    char detail[128];
    load("{\"policy_version\":\"1\",\"tools\":[{\"name\":\"t\",\"args\":"
         "{\"s\":{\"type\":\"string\"},\"i\":{\"type\":\"integer\"},"
         "\"n\":{\"type\":\"number\"},\"b\":{\"type\":\"boolean\"},"
         "\"z\":{\"type\":\"null\"}}}]}",
         "{\"s\":1,\"i\":\"x\",\"n\":\"y\",\"b\":1,\"z\":0}");
    /* more than max_args (4): the limit is reported first */
    DMTEST_CHECK_EQ_INT(check(detail, sizeof(detail)), DM_DENY_LIMIT_ARGS);
    teardown();

    load("{\"policy_version\":\"1\",\"tools\":[{\"name\":\"t\",\"args\":"
         "{\"s\":{\"type\":\"string\"},\"i\":{\"type\":\"integer\"}}}]}",
         "{\"s\":1}");
    DMTEST_CHECK_EQ_INT(check(detail, sizeof(detail)), DM_DENY_SCHEMA_TYPE);
    teardown();

    load("{\"policy_version\":\"1\",\"tools\":[{\"name\":\"t\",\"args\":"
         "{\"i\":{\"type\":\"integer\"}}}]}",
         "{\"i\":\"x\"}");
    DMTEST_CHECK_EQ_INT(check(detail, sizeof(detail)), DM_DENY_SCHEMA_TYPE);
    teardown();

    load("{\"policy_version\":\"1\",\"tools\":[{\"name\":\"t\",\"args\":"
         "{\"b\":{\"type\":\"boolean\"}}}]}",
         "{\"b\":1}");
    DMTEST_CHECK_EQ_INT(check(detail, sizeof(detail)), DM_DENY_SCHEMA_TYPE);
    teardown();

    load("{\"policy_version\":\"1\",\"tools\":[{\"name\":\"t\",\"args\":"
         "{\"s\":{\"type\":\"string\"}}}]}",
         "{\"s\":null}");
    DMTEST_CHECK_EQ_INT(check(detail, sizeof(detail)), DM_DENY_SCHEMA_TYPE);
    teardown();
}

DMTEST_TEST(schema_integer_bounds)
{
    char detail[128];
    load("{\"policy_version\":\"1\",\"tools\":[{\"name\":\"t\",\"args\":"
         "{\"n\":{\"type\":\"integer\",\"min\":0,\"max\":100}}}]}",
         "{\"n\":101}");
    DMTEST_CHECK_EQ_INT(check(detail, sizeof(detail)), DM_DENY_SCHEMA_BOUNDS);
    teardown();

    load("{\"policy_version\":\"1\",\"tools\":[{\"name\":\"t\",\"args\":"
         "{\"n\":{\"type\":\"integer\",\"min\":0,\"max\":100}}}]}",
         "{\"n\":-1}");
    DMTEST_CHECK_EQ_INT(check(detail, sizeof(detail)), DM_DENY_SCHEMA_BOUNDS);
    teardown();

    /* fractional value for integer type */
    load("{\"policy_version\":\"1\",\"tools\":[{\"name\":\"t\",\"args\":"
         "{\"n\":{\"type\":\"integer\",\"min\":0,\"max\":100}}}]}",
         "{\"n\":1.5}");
    DMTEST_CHECK_EQ_INT(check(detail, sizeof(detail)), DM_DENY_SCHEMA_TYPE);
    teardown();

    /* boundary values are inclusive */
    load("{\"policy_version\":\"1\",\"tools\":[{\"name\":\"t\",\"args\":"
         "{\"n\":{\"type\":\"integer\",\"min\":0,\"max\":100}}}]}",
         "{\"n\":100}");
    DMTEST_CHECK_EQ_INT(check(detail, sizeof(detail)), DM_REASON_OK);
    DMTEST_CHECK_EQ_INT(check(detail, sizeof(detail)), DM_REASON_OK);
    teardown();

    /* huge and non-finite values */
    load("{\"policy_version\":\"1\",\"tools\":[{\"name\":\"t\",\"args\":"
         "{\"n\":{\"type\":\"number\",\"min\":0,\"max\":100}}}]}",
         "{\"n\":1e400}");
    DMTEST_CHECK_EQ_INT(check(detail, sizeof(detail)), DM_DENY_SCHEMA_BOUNDS);
    teardown();

    load("{\"policy_version\":\"1\",\"tools\":[{\"name\":\"t\",\"args\":"
         "{\"n\":{\"type\":\"number\",\"min\":0,\"max\":100}}}]}",
         "{\"n\":-1e400}");
    DMTEST_CHECK_EQ_INT(check(detail, sizeof(detail)), DM_DENY_SCHEMA_BOUNDS);
    teardown();
}

DMTEST_TEST(schema_string_length_and_forbid)
{
    char detail[128];
    /* 200 chars of 'x' */
    char big[201];
    memset(big, 'x', 200);
    big[200] = '\0';

    load("{\"policy_version\":\"1\",\"tools\":[{\"name\":\"t\",\"args\":"
         "{\"p\":{\"type\":\"string\",\"max_length\":64}}}]}",
         NULL);
    {
        char args[260];
        snprintf(args, sizeof(args), "{\"p\":\"%s\"}", big);
        cJSON_Delete(doc);
        doc = cJSON_Parse(args);
        DMTEST_CHECK_EQ_INT(check(detail, sizeof(detail)), DM_DENY_LIMIT_STRING);
    }
    teardown();

    load("{\"policy_version\":\"1\",\"tools\":[{\"name\":\"t\",\"args\":"
         "{\"p\":{\"type\":\"string\",\"forbid\":[\"..\",\"~\"]}}}]}",
         "{\"p\":\"a/../etc\"}");
    DMTEST_CHECK_EQ_INT(check(detail, sizeof(detail)), DM_DENY_SCHEMA_PATTERN);
    teardown();

    load("{\"policy_version\":\"1\",\"tools\":[{\"name\":\"t\",\"args\":"
         "{\"p\":{\"type\":\"string\",\"one_of\":[\"r\",\"w\"]}}}]}",
         "{\"p\":\"x\"}");
    DMTEST_CHECK_EQ_INT(check(detail, sizeof(detail)), DM_DENY_SCHEMA_PATTERN);
    teardown();

    load("{\"policy_version\":\"1\",\"tools\":[{\"name\":\"t\",\"args\":"
         "{\"p\":{\"type\":\"string\",\"require_ascii\":true}}}]}",
         "{\"p\":\"caf\\u00e9\"}");
    DMTEST_CHECK_EQ_INT(check(detail, sizeof(detail)), DM_DENY_SCHEMA_PATTERN);
    teardown();
}

DMTEST_TEST(schema_max_args)
{
    char detail[128];
    load("{\"policy_version\":\"1\",\"tools\":[{\"name\":\"t\",\"args\":"
         "{\"a\":{\"type\":\"integer\"},\"b\":{\"type\":\"integer\"},"
         "\"c\":{\"type\":\"integer\"},\"d\":{\"type\":\"integer\"},"
         "\"e\":{\"type\":\"integer\"}}}]}",
         "{\"a\":1,\"b\":2,\"c\":3,\"d\":4,\"e\":5}");
    DMTEST_CHECK_EQ_INT(check(detail, sizeof(detail)), DM_DENY_LIMIT_ARGS);
    teardown();
}

DMTEST_TEST(schema_boolean_and_null_ok)
{
    char detail[128];
    load("{\"policy_version\":\"1\",\"tools\":[{\"name\":\"t\",\"args\":"
         "{\"b\":{\"type\":\"boolean\"},\"z\":{\"type\":\"null\"}}}]}",
         "{\"b\":false,\"z\":null}");
    DMTEST_CHECK_EQ_INT(check(detail, sizeof(detail)), DM_REASON_OK);
    teardown();
}

DMTEST_TEST(schema_no_arguments_ok)
{
    char detail[128];
    load("{\"policy_version\":\"1\",\"tools\":[{\"name\":\"t\"}]}", NULL);
    DMTEST_CHECK_EQ_INT(check(detail, sizeof(detail)), DM_REASON_OK);
    teardown();
}

int main(void)
{
    DMTEST_RUN(schema_string_ok);
    DMTEST_RUN(schema_required_missing);
    DMTEST_RUN(schema_unknown_argument);
    DMTEST_RUN(schema_type_mismatches);
    DMTEST_RUN(schema_integer_bounds);
    DMTEST_RUN(schema_string_length_and_forbid);
    DMTEST_RUN(schema_max_args);
    DMTEST_RUN(schema_boolean_and_null_ok);
    DMTEST_RUN(schema_no_arguments_ok);
    DMTEST_SUMMARY();
}
