/* schema.c - Argument schema validation.
 *
 * Every argument of a tool request is validated against the schema declared
 * in the policy: type, required-ness, numeric bounds, string length,
 * character-set restrictions, exact-value lists, and forbidden substrings.
 * Arguments not declared in the schema are rejected (strict schema).
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include "internal.h"

#include <math.h>
#include <string.h>

static int arg_key_ok(const char *s)
{
    size_t n = 0;

    for (; s[n] != '\0'; n++) {
        unsigned char c = (unsigned char)s[n];
        int ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                 (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.';
        if (!ok) return 0;
    }
    return n >= 1 && n <= 64;
}

static const dm_arg_schema *find_schema(const dm_tool_policy *tool,
                                        const char *key)
{
    unsigned i;

    for (i = 0; i < tool->arg_count; i++) {
        if (strcmp(tool->args[i].name, key) == 0) return &tool->args[i];
    }
    return NULL;
}

static int string_arg_check(const dm_arg_schema *a, const char *value,
                            size_t max_string_len, char *detail,
                            size_t detail_size)
{
    size_t len = strlen(value);
    size_t limit = a->max_length > 0 ? a->max_length : max_string_len;
    unsigned i;

    if (limit > max_string_len) limit = max_string_len;
    if (len > limit) {
        if (detail != NULL)
            snprintf(detail, detail_size, "string length %zu exceeds limit %zu",
                     len, limit);
        return DM_DENY_LIMIT_STRING;
    }

    if (a->require_ascii) {
        size_t k;
        for (k = 0; k < len; k++) {
            if ((unsigned char)value[k] > 0x7Eu) {
                if (detail != NULL)
                    snprintf(detail, detail_size,
                             "argument requires ASCII-only characters");
                return DM_DENY_SCHEMA_PATTERN;
            }
        }
    }

    for (i = 0; i < a->one_of_count; i++) {
        if (strcmp(a->one_of[i], value) == 0) break;
    }
    if (a->one_of_count > 0 && i == a->one_of_count) {
        if (detail != NULL)
            snprintf(detail, detail_size, "value not in allowed set");
        return DM_DENY_SCHEMA_PATTERN;
    }

    for (i = 0; i < a->forbid_count; i++) {
        if (strstr(value, a->forbid[i]) != NULL) {
            if (detail != NULL)
                snprintf(detail, detail_size, "value contains forbidden substring '%s'",
                         a->forbid[i]);
            return DM_DENY_SCHEMA_PATTERN;
        }
    }
    return DM_REASON_OK;
}

static int number_arg_check(const dm_arg_schema *a, double v, int integral,
                            char *detail, size_t detail_size)
{
    if (!isfinite(v)) {
        if (detail != NULL)
            snprintf(detail, detail_size, "numeric value is not finite");
        return DM_DENY_SCHEMA_BOUNDS;
    }
    if (integral && v != floor(v)) {
        if (detail != NULL)
            snprintf(detail, detail_size, "integer argument has a fractional part");
        return DM_DENY_SCHEMA_TYPE;
    }
    if (a->has_min && v < a->min) {
        if (detail != NULL)
            snprintf(detail, detail_size, "value %g below minimum %g", v, a->min);
        return DM_DENY_SCHEMA_BOUNDS;
    }
    if (a->has_max && v > a->max) {
        if (detail != NULL)
            snprintf(detail, detail_size, "value %g above maximum %g", v, a->max);
        return DM_DENY_SCHEMA_BOUNDS;
    }
    return DM_REASON_OK;
}

int dm_validate_args(const dm_tool_policy *tool, const cJSON *arguments,
                     size_t arg_count, size_t max_args, size_t max_string_len,
                     char *detail, size_t detail_size)
{
    const cJSON *entry;
    unsigned i;
    int rc;

    if (detail != NULL && detail_size > 0) detail[0] = '\0';

    if (arg_count > max_args) {
        if (detail != NULL)
            snprintf(detail, detail_size, "%zu arguments exceed limit of %zu",
                     arg_count, max_args);
        return DM_DENY_LIMIT_ARGS;
    }

    /* Pass 1: every present argument must be declared and valid. */
    if (arguments != NULL) {
        cJSON_ArrayForEach(entry, arguments) {
            const dm_arg_schema *a;
            const char *key = entry->string;

            if (key == NULL) {
                if (detail != NULL)
                    snprintf(detail, detail_size, "malformed argument entry");
                return DM_DENY_SCHEMA_UNKNOWN;
            }
            if (!arg_key_ok(key)) {
                if (detail != NULL)
                    snprintf(detail, detail_size, "invalid argument name");
                return DM_DENY_SCHEMA_UNKNOWN;
            }
            a = find_schema(tool, key);
            if (a == NULL) {
                if (detail != NULL)
                    snprintf(detail, detail_size,
                             "argument '%s' is not in the tool schema", key);
                return DM_DENY_SCHEMA_UNKNOWN;
            }

            switch (a->type) {
            case DM_ARG_STRING:
                if (!cJSON_IsString(entry)) {
                    if (detail != NULL)
                        snprintf(detail, detail_size,
                                 "argument '%s' must be a string", key);
                    return DM_DENY_SCHEMA_TYPE;
                }
                rc = string_arg_check(a, entry->valuestring, max_string_len,
                                      detail, detail_size);
                if (rc != DM_REASON_OK) return rc;
                break;

            case DM_ARG_INTEGER:
                if (!cJSON_IsNumber(entry)) {
                    if (detail != NULL)
                        snprintf(detail, detail_size,
                                 "argument '%s' must be a number", key);
                    return DM_DENY_SCHEMA_TYPE;
                }
                rc = number_arg_check(a, entry->valuedouble, 1, detail, detail_size);
                if (rc != DM_REASON_OK) return rc;
                break;

            case DM_ARG_NUMBER:
                if (!cJSON_IsNumber(entry)) {
                    if (detail != NULL)
                        snprintf(detail, detail_size,
                                 "argument '%s' must be a number", key);
                    return DM_DENY_SCHEMA_TYPE;
                }
                rc = number_arg_check(a, entry->valuedouble, 0, detail, detail_size);
                if (rc != DM_REASON_OK) return rc;
                break;

            case DM_ARG_BOOLEAN:
                if (!cJSON_IsBool(entry)) {
                    if (detail != NULL)
                        snprintf(detail, detail_size,
                                 "argument '%s' must be a boolean", key);
                    return DM_DENY_SCHEMA_TYPE;
                }
                break;

            case DM_ARG_NULL:
                if (!cJSON_IsNull(entry)) {
                    if (detail != NULL)
                        snprintf(detail, detail_size,
                                 "argument '%s' must be null", key);
                    return DM_DENY_SCHEMA_TYPE;
                }
                break;

            default:
                return DM_REASON_ERR_INTERNAL;
            }
        }
    }

    /* Pass 2: required arguments must be present. */
    for (i = 0; i < tool->arg_count; i++) {
        if (!tool->args[i].required) continue;
        if (arguments == NULL ||
            cJSON_GetObjectItemCaseSensitive(arguments, tool->args[i].name) == NULL) {
            if (detail != NULL)
                snprintf(detail, detail_size,
                         "required argument '%s' is missing", tool->args[i].name);
            return DM_DENY_SCHEMA_MISSING;
        }
    }
    return DM_REASON_OK;
}
