/* policy.c - Load, validate, and manage the policy configuration.
 *
 * The policy document is the security configuration of the whole system, so
 * loading is deliberately strict: unknown fields, wrong types, missing
 * required values, or out-of-range limits are all rejected. A policy that
 * fails validation is never partially applied.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include "internal.h"

#include <math.h>
#include <stdlib.h>
#include <string.h>

/* Default limits; overridable inside the policy "limits" object. */
#define DM_DEFAULT_MAX_REQUEST_BYTES (64u * 1024u)
#define DM_DEFAULT_MAX_DEPTH         16u
#define DM_DEFAULT_MAX_ARGS          32u
#define DM_DEFAULT_MAX_STRING_LEN    4096u

/* Hard ceilings for policy-supplied limits (not attacker-controlled). */
#define DM_LIMIT_REQUEST_BYTES_MAX   (4u * 1024u * 1024u)
#define DM_LIMIT_REQUEST_BYTES_MIN   256u
#define DM_LIMIT_DEPTH_MAX           64u
#define DM_LIMIT_DEPTH_MIN           2u
#define DM_LIMIT_ARGS_MAX            256u
#define DM_LIMIT_STRING_LEN_MAX      (1024u * 1024u)
#define DM_LIMIT_STRING_LEN_MIN      8u

static int charset_ok(const char *s, size_t max_len)
{
    size_t n = 0;

    if (s == NULL) return 0;
    for (; s[n] != '\0'; n++) {
        unsigned char c = (unsigned char)s[n];
        int ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                 (c >= '0' && c <= '9') || c == '.' || c == '_' ||
                 c == '-' || c == ':';
        if (!ok) return 0;
    }
    return n >= 1 && n <= max_len;
}

static int key_charset_ok(const char *s, size_t max_len)
{
    size_t n = 0;

    if (s == NULL) return 0;
    for (; s[n] != '\0'; n++) {
        unsigned char c = (unsigned char)s[n];
        int ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                 (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.';
        if (!ok) return 0;
    }
    return n >= 1 && n <= max_len;
}

/* Verify that every key of `obj` appears in the NULL-terminated allowlist.
 * Unknown policy fields are rejected so that typos can never silently
 * disable a security control. Returns 1 when all fields are known. */
static int fields_known(const cJSON *obj, const char **allowed)
{
    const cJSON *child;

    if (!cJSON_IsObject(obj)) return 0;
    cJSON_ArrayForEach(child, obj) {
        int found = 0, j;
        if (child->string == NULL) return 0;
        for (j = 0; allowed[j] != NULL; j++) {
            if (strcmp(child->string, allowed[j]) == 0) { found = 1; break; }
        }
        if (!found) return 0;
    }
    return 1;
}

/* String-list field: validates entries and stores owned copies. */
static int load_string_list(const cJSON *parent, const char *field,
                            char ***out, unsigned *out_count,
                            size_t max_item)
{
    const cJSON *arr;
    unsigned count, i;

    *out = NULL;
    *out_count = 0;
    arr = cJSON_GetObjectItemCaseSensitive(parent, field);
    if (arr == NULL || cJSON_IsNull(arr)) return 1; /* absent = unrestricted */
    if (!cJSON_IsArray(arr)) return 0;

    count = (unsigned)cJSON_GetArraySize(arr);
    if (count == 0) return 1; /* empty array = unrestricted */
    *out = (char **)dm_calloc(count, sizeof(char *));
    if (*out == NULL) return -1;

    i = 0;
    {
        const cJSON *item;
        cJSON_ArrayForEach(item, arr) {
            if (!cJSON_IsString(item) || item->valuestring == NULL) goto bad;
            if (!charset_ok(item->valuestring, max_item)) goto bad;
            (*out)[i] = dm_strdup(item->valuestring);
            if ((*out)[i] == NULL) goto bad;
            i++;
        }
    }
    *out_count = count;
    return 1;

bad:
    for (; i > 0; i--) dm_free((*out)[i - 1]);
    dm_free(*out);
    *out = NULL;
    return 0;
}

/* Integer field that must be finite and integral. Returns 1 when present
 * and valid, 0 when present and invalid, -1 when absent. */
static int load_integral(const cJSON *parent, const char *field,
                         double *out)
{
    const cJSON *item = cJSON_GetObjectItemCaseSensitive(parent, field);

    if (item == NULL || cJSON_IsNull(item)) return -1;
    if (!cJSON_IsNumber(item)) return 0;
    if (!isfinite(item->valuedouble)) return 0;
    if (item->valuedouble != floor(item->valuedouble)) return 0;
    *out = item->valuedouble;
    return 1;
}

static int argtype_from_name(const char *name, dm_argtype *out)
{
    if (strcmp(name, "string") == 0)  { *out = DM_ARG_STRING;  return 1; }
    if (strcmp(name, "integer") == 0) { *out = DM_ARG_INTEGER; return 1; }
    if (strcmp(name, "number") == 0)  { *out = DM_ARG_NUMBER;  return 1; }
    if (strcmp(name, "boolean") == 0) { *out = DM_ARG_BOOLEAN; return 1; }
    if (strcmp(name, "null") == 0)    { *out = DM_ARG_NULL;    return 1; }
    return 0;
}

static void arg_schema_clear(dm_arg_schema *a)
{
    unsigned i;

    for (i = 0; i < a->forbid_count; i++) dm_free(a->forbid[i]);
    memset(a, 0, sizeof(*a));
}

/* Validate one argument-schema object. `key` is the object key of the
 * argument. Returns 1 on success, 0 on failure (with partial allocation
 * in *a cleared). */
static int load_arg_schema(const char *key, const cJSON *spec,
                           dm_arg_schema *a)
{
    const cJSON *type_item, *item;
    double v;
    int r;

    memset(a, 0, sizeof(*a));

    if (key == NULL || !key_charset_ok(key, 64)) return 0;
    if (dm_strlcpy(a->name, key, sizeof(a->name)) != 0)
        return 0;

    {
        static const char *allowed_arg[] = {
            "type", "required", "min", "max", "max_length",
            "require_ascii", "one_of", "forbid", NULL
        };
        if (!fields_known(spec, allowed_arg)) return 0;
    }
    if (!cJSON_IsObject(spec)) return 0;

    type_item = cJSON_GetObjectItemCaseSensitive(spec, "type");
    if (!cJSON_IsString(type_item) || type_item->valuestring == NULL) return 0;
    if (!argtype_from_name(type_item->valuestring, &a->type)) return 0;

    item = cJSON_GetObjectItemCaseSensitive(spec, "required");
    if (item != NULL && !cJSON_IsNull(item)) {
        if (!cJSON_IsBool(item)) return 0;
        a->required = cJSON_IsTrue(item) ? 1 : 0;
    }

    if (a->type == DM_ARG_INTEGER || a->type == DM_ARG_NUMBER) {
        r = load_integral(spec, "min", &v);
        if (r == 0) goto fail;
        if (r == 1) { a->min = v; a->has_min = 1; }
        r = load_integral(spec, "max", &v);
        if (r == 0) goto fail;
        if (r == 1) { a->max = v; a->has_max = 1; }
        if (a->has_min && a->has_max && a->min > a->max) goto fail;
    }

    if (a->type == DM_ARG_STRING) {
        r = load_integral(spec, "max_length", &v);
        if (r == 0) goto fail;
        if (r == 1) {
            if (v < 1.0 || v > (double)DM_LIMIT_STRING_LEN_MAX) goto fail;
            a->max_length = (size_t)v;
        }
        item = cJSON_GetObjectItemCaseSensitive(spec, "require_ascii");
        if (item != NULL && !cJSON_IsNull(item)) {
            if (!cJSON_IsBool(item)) goto fail;
            a->require_ascii = cJSON_IsTrue(item) ? 1 : 0;
        }

        {
            const cJSON *one = cJSON_GetObjectItemCaseSensitive(spec, "one_of");
            const cJSON *elem;
            if (one != NULL && !cJSON_IsNull(one)) {
                if (!cJSON_IsArray(one)) goto fail;
                if (cJSON_GetArraySize(one) > 8) goto fail;
                cJSON_ArrayForEach(elem, one) {
                    if (!cJSON_IsString(elem) || elem->valuestring == NULL)
                        goto fail;
                    if (strlen(elem->valuestring) == 0 ||
                        strlen(elem->valuestring) >= sizeof(a->one_of[0]))
                        goto fail;
                    if (a->one_of_count < 8) {
                        dm_strlcpy(a->one_of[a->one_of_count],
                                   elem->valuestring, sizeof(a->one_of[0]));
                        a->one_of_count++;
                    }
                }
            }
        }

        {
            const cJSON *forbid = cJSON_GetObjectItemCaseSensitive(spec, "forbid");
            const cJSON *elem;
            if (forbid != NULL && !cJSON_IsNull(forbid)) {
                if (!cJSON_IsArray(forbid)) goto fail;
                if (cJSON_GetArraySize(forbid) > DM_MAX_FORBID_SUBSTRINGS)
                    goto fail;
                cJSON_ArrayForEach(elem, forbid) {
                    if (!cJSON_IsString(elem) || elem->valuestring == NULL)
                        goto fail;
                    if (a->forbid_count < DM_MAX_FORBID_SUBSTRINGS) {
                        a->forbid[a->forbid_count] = dm_strdup(elem->valuestring);
                        if (a->forbid[a->forbid_count] == NULL) goto fail;
                        a->forbid_count++;
                    }
                }
            }
        }
    }
    return 1;

fail:
    arg_schema_clear(a);
    return 0;
}

static void tool_policy_clear(dm_tool_policy *t)
{
    unsigned i;

    for (i = 0; i < t->role_count; i++) dm_free(t->roles[i]);
    dm_free(t->roles);
    for (i = 0; i < t->env_count; i++) dm_free(t->environments[i]);
    dm_free(t->environments);
    for (i = 0; i < t->arg_count; i++) arg_schema_clear(&t->args[i]);
    dm_free(t->args);
    memset(t, 0, sizeof(*t));
}

static int load_tool(const cJSON *item, dm_tool_policy *t, int *is_alloc_err)
{
    const cJSON *args_obj, *entry;
    unsigned n_args;
    unsigned args_loaded = 0;

    static const char *allowed_tool[] = {
        "name", "enabled", "roles", "environments", "max_args", "args", NULL
    };
    *is_alloc_err = 0;
    memset(t, 0, sizeof(*t));
    t->enabled = 1;

    if (!cJSON_IsObject(item)) return 0;
    if (!fields_known(item, allowed_tool)) return 0;

    {
        const cJSON *name = cJSON_GetObjectItemCaseSensitive(item, "name");
        if (!cJSON_IsString(name) || name->valuestring == NULL) return 0;
        if (!charset_ok(name->valuestring, 64)) return 0;
        if (dm_strlcpy(t->name, name->valuestring, sizeof(t->name)) != 0)
            return 0;
    }

    {
        const cJSON *en = cJSON_GetObjectItemCaseSensitive(item, "enabled");
        if (en != NULL && !cJSON_IsNull(en)) {
            if (!cJSON_IsBool(en)) return 0;
            t->enabled = cJSON_IsTrue(en) ? 1 : 0;
        }
    }

    {
        int r = load_string_list(item, "roles", &t->roles, &t->role_count, 64);
        if (r == 0) return 0;
        if (r == -1) { *is_alloc_err = 1; return 0; }
    }
    {
        int r = load_string_list(item, "environments", &t->environments,
                                 &t->env_count, 64);
        if (r == 0) return 0;
        if (r == -1) { *is_alloc_err = 1; return 0; }
    }

    {
        double v;
        int r = load_integral(item, "max_args", &v);
        if (r == 0) return 0;
        if (r == 1) {
            if (v < 0.0 || v > (double)DM_LIMIT_ARGS_MAX) return 0;
            t->max_args = (size_t)v;
        }
    }

    args_obj = cJSON_GetObjectItemCaseSensitive(item, "args");
    if (args_obj != NULL && !cJSON_IsNull(args_obj)) {
        if (!cJSON_IsObject(args_obj)) return 0;
        n_args = (unsigned)cJSON_GetArraySize(args_obj);
        if (n_args > DM_LIMIT_ARGS_MAX) return 0;
        if (n_args > 0) {
            t->args = (dm_arg_schema *)dm_calloc(n_args, sizeof(dm_arg_schema));
            if (t->args == NULL) { *is_alloc_err = 1; return 0; }
            cJSON_ArrayForEach(entry, args_obj) {
                int ok;
                if (entry == NULL) break;
                /* cJSON object children carry their key in ->string. */
                ok = load_arg_schema(entry->string, entry, &t->args[args_loaded]);
                if (!ok) goto args_fail;
                args_loaded++;
            }
            t->arg_count = n_args;
        }
    }
    return 1;

args_fail:
    for (; args_loaded > 0; args_loaded--)
        arg_schema_clear(&t->args[args_loaded - 1]);
    dm_free(t->args);
    t->args = NULL;
    return 0;
}

static int load_rule(const cJSON *item, dm_deny_rule *r, int *is_alloc_err)
{
    const cJSON *v;
    double code;

    static const char *allowed_rule[] = {
        "tool", "arg", "contains", "code", "reason", NULL
    };
    *is_alloc_err = 0;
    memset(r, 0, sizeof(*r));
    r->reason_code = DM_DENY_RULE; /* default */

    if (!cJSON_IsObject(item)) return 0;
    if (!fields_known(item, allowed_rule)) return 0;

    v = cJSON_GetObjectItemCaseSensitive(item, "tool");
    if (v != NULL && !cJSON_IsNull(v)) {
        if (!cJSON_IsString(v) || v->valuestring == NULL) return 0;
        /* tool patterns may carry '*' wildcards */
        if (strcmp(v->valuestring, "*") != 0 &&
            strspn(v->valuestring, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-*") != strlen(v->valuestring)) return 0;
        r->tool_pattern = dm_strdup(v->valuestring);
        if (r->tool_pattern == NULL) { *is_alloc_err = 1; return 0; }
    }

    v = cJSON_GetObjectItemCaseSensitive(item, "arg");
    if (v != NULL && !cJSON_IsNull(v)) {
        if (!cJSON_IsString(v) || v->valuestring == NULL) return 0;
        /* "*" is the any-argument wildcard; otherwise normal key charset. */
        if (strcmp(v->valuestring, "*") != 0 &&
            !key_charset_ok(v->valuestring, 64)) return 0;
        r->arg_key = dm_strdup(v->valuestring);
        if (r->arg_key == NULL) { *is_alloc_err = 1; return 0; }
    }

    v = cJSON_GetObjectItemCaseSensitive(item, "contains");
    if (v != NULL && !cJSON_IsNull(v)) {
        if (!cJSON_IsString(v) || v->valuestring == NULL) return 0;
        if (strlen(v->valuestring) == 0) return 0;
        r->contains = dm_strdup(v->valuestring);
        if (r->contains == NULL) { *is_alloc_err = 1; return 0; }
    }

    /* A rule must have a tool pattern or a contains matcher. */
    if (r->tool_pattern == NULL && r->contains == NULL) return 0;
    /* arg without contains is meaningless. */
    if (r->arg_key != NULL && r->contains == NULL) return 0;

    v = cJSON_GetObjectItemCaseSensitive(item, "code");
    if (v != NULL && !cJSON_IsNull(v)) {
        int iv = load_integral(item, "code", &code);
        if (iv != 1) return 0;
        if (code < (double)DM_DENY_UNKNOWN_TOOL || code > 199.0) return 0;
        r->reason_code = (int)code;
    }

    v = cJSON_GetObjectItemCaseSensitive(item, "reason");
    if (v != NULL && !cJSON_IsNull(v)) {
        if (!cJSON_IsString(v) || v->valuestring == NULL) return 0;
        if (dm_strlcpy(r->explanation, v->valuestring,
                       sizeof(r->explanation)) != 0) return 0;
    }
    return 1;
}

static void rule_clear(dm_deny_rule *r)
{
    dm_free(r->tool_pattern);
    dm_free(r->arg_key);
    dm_free(r->contains);
    memset(r, 0, sizeof(*r));
}

static int load_scan(const cJSON *item, dm_scan_config *scan, int *is_alloc_err)
{
    const cJSON *v, *elem;
    unsigned n;

    *is_alloc_err = 0;
    memset(scan, 0, sizeof(*scan));
    scan->deny_on_signal = 0; /* default: flag only */
    scan->enabled = 0;

    static const char *allowed_scan[] = { "enabled", "action", "patterns", NULL };
    if (item == NULL || cJSON_IsNull(item)) return 1; /* scan disabled */
    if (!cJSON_IsObject(item)) return 0;
    if (!fields_known(item, allowed_scan)) return 0;

    v = cJSON_GetObjectItemCaseSensitive(item, "enabled");
    if (v != NULL && !cJSON_IsNull(v)) {
        if (!cJSON_IsBool(v)) return 0;
        scan->enabled = cJSON_IsTrue(v) ? 1 : 0;
        if (!scan->enabled) return 1;
    } else {
        return 1; /* enabled absent => scan disabled */
    }

    v = cJSON_GetObjectItemCaseSensitive(item, "action");
    if (v != NULL && !cJSON_IsNull(v)) {
        if (!cJSON_IsString(v) || v->valuestring == NULL) return 0;
        if (strcmp(v->valuestring, "deny") == 0) scan->deny_on_signal = 1;
        else if (strcmp(v->valuestring, "flag") == 0) scan->deny_on_signal = 0;
        else return 0;
    }

    v = cJSON_GetObjectItemCaseSensitive(item, "patterns");
    if (v != NULL && !cJSON_IsNull(v)) {
        if (!cJSON_IsArray(v)) return 0;
        n = (unsigned)cJSON_GetArraySize(v);
        if (n > DM_SCAN_PATTERN_MAX) return 0;
        cJSON_ArrayForEach(elem, v) {
            if (!cJSON_IsString(elem) || elem->valuestring == NULL) return 0;
            if (strlen(elem->valuestring) == 0 ||
                strlen(elem->valuestring) > 128) return 0;
            scan->patterns[scan->pattern_count] = dm_strdup(elem->valuestring);
            if (scan->patterns[scan->pattern_count] == NULL) {
                *is_alloc_err = 1;
                return 0;
            }
            scan->pattern_count++;
        }
    }
    /* pattern_count == 0 with scan enabled means the built-in default
     * pattern set from scan.c is used. */
    return 1;
}

static int load_limits(const cJSON *item, dm_policy_meta *meta, int *err)
{
    const cJSON *v;
    double x;
    int r;

    *err = DM_POLICY_ERR_NONE;
    meta->limit_max_request_bytes = DM_DEFAULT_MAX_REQUEST_BYTES;
    meta->limit_max_depth = DM_DEFAULT_MAX_DEPTH;
    meta->limit_max_args = DM_DEFAULT_MAX_ARGS;
    meta->limit_max_string_length = DM_DEFAULT_MAX_STRING_LEN;

    static const char *allowed_limits[] = {
        "max_request_bytes", "max_depth", "max_args", "max_string_length", NULL
    };
    if (item == NULL || cJSON_IsNull(item)) return 1;
    if (!cJSON_IsObject(item) || !fields_known(item, allowed_limits)) {
        *err = DM_POLICY_ERR_LIMITS; return 0;
    }

    v = cJSON_GetObjectItemCaseSensitive(item, "max_request_bytes");
    if (v != NULL && !cJSON_IsNull(v)) {
        r = load_integral(item, "max_request_bytes", &x);
        if (r != 1) { *err = DM_POLICY_ERR_LIMITS; return 0; }
        if (x < (double)DM_LIMIT_REQUEST_BYTES_MIN ||
            x > (double)DM_LIMIT_REQUEST_BYTES_MAX) {
            *err = DM_POLICY_ERR_LIMITS; return 0;
        }
        meta->limit_max_request_bytes = (unsigned)x;
    }

    v = cJSON_GetObjectItemCaseSensitive(item, "max_depth");
    if (v != NULL && !cJSON_IsNull(v)) {
        r = load_integral(item, "max_depth", &x);
        if (r != 1) { *err = DM_POLICY_ERR_LIMITS; return 0; }
        if (x < (double)DM_LIMIT_DEPTH_MIN || x > (double)DM_LIMIT_DEPTH_MAX) {
            *err = DM_POLICY_ERR_LIMITS; return 0;
        }
        meta->limit_max_depth = (unsigned)x;
    }

    v = cJSON_GetObjectItemCaseSensitive(item, "max_args");
    if (v != NULL && !cJSON_IsNull(v)) {
        r = load_integral(item, "max_args", &x);
        if (r != 1) { *err = DM_POLICY_ERR_LIMITS; return 0; }
        if (x < 0.0 || x > (double)DM_LIMIT_ARGS_MAX) {
            *err = DM_POLICY_ERR_LIMITS; return 0;
        }
        meta->limit_max_args = (unsigned)x;
    }

    v = cJSON_GetObjectItemCaseSensitive(item, "max_string_length");
    if (v != NULL && !cJSON_IsNull(v)) {
        r = load_integral(item, "max_string_length", &x);
        if (r != 1) { *err = DM_POLICY_ERR_LIMITS; return 0; }
        if (x < (double)DM_LIMIT_STRING_LEN_MIN ||
            x > (double)DM_LIMIT_STRING_LEN_MAX) {
            *err = DM_POLICY_ERR_LIMITS; return 0;
        }
        meta->limit_max_string_length = (unsigned)x;
    }
    return 1;
}

void dm_policy_clear(dm_engine *engine)
{
    unsigned i;

    if (engine == NULL) return;
    for (i = 0; i < engine->tool_count; i++) tool_policy_clear(&engine->tools[i]);
    dm_free(engine->tools);
    engine->tools = NULL;
    engine->tool_count = 0;

    for (i = 0; i < engine->rule_count; i++) rule_clear(&engine->rules[i]);
    dm_free(engine->rules);
    engine->rules = NULL;
    engine->rule_count = 0;

    for (i = 0; i < engine->scan.pattern_count; i++)
        dm_free(engine->scan.patterns[i]);
    memset(&engine->scan, 0, sizeof(engine->scan));

    dm_free(engine->policy_version);
    engine->policy_version = NULL;
    engine->loaded = 0;
    memset(&engine->meta, 0, sizeof(engine->meta));
}

static int load_policy_json_locked(dm_engine *engine, const char *json)
{
    cJSON *doc = NULL;
    const cJSON *root, *tools, *rules, *item;
    unsigned i, n_tools, n_rules;
    int is_alloc_err = 0;
    int rc = DM_POLICY_ERR_STRUCTURE;
    dm_tool_policy *new_tools = NULL;
    dm_deny_rule *new_rules = NULL;
    char *new_version = NULL;

    if (engine == NULL || json == NULL) return DM_POLICY_ERR_ARG;
    if (!dm_utf8_valid((const unsigned char *)json, strlen(json)))
        return DM_POLICY_ERR_PARSE;

    doc = cJSON_Parse(json);
    if (doc == NULL) return DM_POLICY_ERR_PARSE;
    root = doc;
    if (!cJSON_IsObject(root)) goto fail;

    /* Strict top-level field set. */
    {
        static const char *allowed_top[] = {
            "policy_version", "protocol_version", "limits", "tools",
            "deny_rules", "content_scan", NULL
        };
        const cJSON *child;
        cJSON_ArrayForEach(child, root) {
            int found = 0, j;
            if (child->string == NULL) goto fail;
            for (j = 0; allowed_top[j] != NULL; j++) {
                if (strcmp(child->string, allowed_top[j]) == 0) { found = 1; break; }
            }
            if (!found) goto fail;
        }
    }

    /* policy_version: required, string, charset */
    {
        const cJSON *v = cJSON_GetObjectItemCaseSensitive(root, "policy_version");
        if (!cJSON_IsString(v) || v->valuestring == NULL ||
            !charset_ok(v->valuestring, DM_MAX_VERSION_LEN - 1)) {
            rc = DM_POLICY_ERR_VERSION;
            goto fail;
        }
        new_version = dm_strdup(v->valuestring);
        if (new_version == NULL) { rc = DM_POLICY_ERR_ALLOC; goto fail; }
    }

    {
        const cJSON *pv = cJSON_GetObjectItemCaseSensitive(root, "protocol_version");
        if (pv != NULL && !cJSON_IsNull(pv)) {
            double d;
            if (load_integral(root, "protocol_version", &d) != 1 ||
                d != (double)DOORMAN_PROTOCOL_VERSION) {
                rc = DM_POLICY_ERR_VERSION;
                goto fail;
            }
        }
    }

    dm_policy_meta meta;
    if (!load_limits(cJSON_GetObjectItemCaseSensitive(root, "limits"),
                     &meta, &rc))
        goto fail;

    /* tools: required array */
    tools = cJSON_GetObjectItemCaseSensitive(root, "tools");
    if (!cJSON_IsArray(tools)) { rc = DM_POLICY_ERR_STRUCTURE; goto fail; }
    n_tools = (unsigned)cJSON_GetArraySize(tools);
    if (n_tools > 0) {
        new_tools = (dm_tool_policy *)dm_calloc(n_tools, sizeof(dm_tool_policy));
        if (new_tools == NULL) { rc = DM_POLICY_ERR_ALLOC; goto fail; }
        i = 0;
        cJSON_ArrayForEach(item, tools) {
            if (!load_tool(item, &new_tools[i], &is_alloc_err)) {
                rc = is_alloc_err ? DM_POLICY_ERR_ALLOC : DM_POLICY_ERR_TOOL_ENTRY;
                goto fail;
            }
            i++;
        }
    }

    /* Duplicate tool names are rejected: lookup is by first match, and a
     * duplicate would let a later (possibly broader) entry shadow the
     * intended definition. */
    for (i = 0; i < n_tools; i++) {
        unsigned j;
        for (j = (unsigned)(i + 1); j < n_tools; j++) {
            if (strcmp(new_tools[i].name, new_tools[j].name) == 0) {
                rc = DM_POLICY_ERR_TOOL_ENTRY;
                goto fail;
            }
        }
    }

    /* deny_rules: optional array */
    rules = cJSON_GetObjectItemCaseSensitive(root, "deny_rules");
    if (rules != NULL && !cJSON_IsNull(rules)) {
        if (!cJSON_IsArray(rules)) { rc = DM_POLICY_ERR_STRUCTURE; goto fail; }
        n_rules = (unsigned)cJSON_GetArraySize(rules);
    } else {
        n_rules = 0;
    }
    if (n_rules > 0) {
        new_rules = (dm_deny_rule *)dm_calloc(n_rules, sizeof(dm_deny_rule));
        if (new_rules == NULL) { rc = DM_POLICY_ERR_ALLOC; goto fail; }
        i = 0;
        cJSON_ArrayForEach(item, rules) {
            if (!load_rule(item, &new_rules[i], &is_alloc_err)) {
                rc = is_alloc_err ? DM_POLICY_ERR_ALLOC : DM_POLICY_ERR_RULE_ENTRY;
                goto fail;
            }
            i++;
        }
    }

    /* content_scan */
    {
        dm_scan_config scan;
        if (!load_scan(cJSON_GetObjectItemCaseSensitive(root, "content_scan"),
                       &scan, &is_alloc_err)) {
            unsigned k;
            for (k = 0; k < scan.pattern_count; k++) dm_free(scan.patterns[k]);
            rc = is_alloc_err ? DM_POLICY_ERR_ALLOC : DM_POLICY_ERR_STRUCTURE;
            goto fail;
        }
        /* Commit: replace previous policy atomically. dm_policy_clear
         * frees the previous scan config together with tools and rules,
         * so the new scan config must be assigned after the clear. */
        dm_policy_clear(engine);
        engine->meta = meta;
        engine->scan = scan;
        engine->tools = new_tools;
        engine->tool_count = n_tools;
        engine->rules = new_rules;
        engine->rule_count = n_rules;
        engine->policy_version = new_version;
        engine->meta.tool_count = n_tools;
        engine->meta.deny_rule_count = n_rules;
        dm_strlcpy(engine->meta.policy_version, new_version,
                   sizeof(engine->meta.policy_version));
        engine->loaded = 1;

        cJSON_Delete(doc);
        return DM_POLICY_ERR_NONE;
    }

fail:
    /* Free everything allocated for the candidate policy. The commit
     * path returns before this label, so ownership has already moved to
     * the engine and these pointers are still local here. */
    if (new_tools != NULL) {
        for (i = 0; i < n_tools; i++) tool_policy_clear(&new_tools[i]);
        dm_free(new_tools);
    }
    if (new_rules != NULL) {
        for (i = 0; i < n_rules; i++) rule_clear(&new_rules[i]);
        dm_free(new_rules);
    }
    dm_free(new_version);
    cJSON_Delete(doc);
    return rc;
}

int dm_engine_load_policy_json(dm_engine *engine, const char *json)
{
    int rc;

    if (engine == NULL || json == NULL) return DM_POLICY_ERR_ARG;
    dm_mutex_lock(engine->lock);
    rc = load_policy_json_locked(engine, json);
    dm_mutex_unlock(engine->lock);
    return rc;
}

int dm_engine_load_policy_file(dm_engine *engine, const char *path)
{
    FILE *f;
    long size;
    char *buf;
    int rc;

    if (engine == NULL || path == NULL) return DM_POLICY_ERR_ARG;
    f = fopen(path, "rb");
    if (f == NULL) return DM_POLICY_ERR_IO;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return DM_POLICY_ERR_IO; }
    size = ftell(f);
    if (size < 0 || (unsigned long)size > DM_LIMIT_REQUEST_BYTES_MAX * 4u) {
        fclose(f);
        return DM_POLICY_ERR_IO;
    }
    rewind(f);
    buf = (char *)dm_malloc((size_t)size + 1);
    if (buf == NULL) { fclose(f); return DM_POLICY_ERR_ALLOC; }
    if (fread(buf, 1, (size_t)size, f) != (size_t)size) {
        dm_free(buf);
        fclose(f);
        return DM_POLICY_ERR_IO;
    }
    buf[size] = '\0';
    fclose(f);
    rc = dm_engine_load_policy_json(engine, buf);
    dm_free(buf);
    return rc;
}

int dm_engine_policy_meta(const dm_engine *engine, dm_policy_meta *meta)
{
    if (engine == NULL || meta == NULL) return -1;
    dm_mutex_lock(engine->lock);
    if (!engine->loaded) {
        dm_mutex_unlock(engine->lock);
        return -1;
    }
    *meta = engine->meta;
    dm_mutex_unlock(engine->lock);
    return 0;
}
