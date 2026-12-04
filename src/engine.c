/* engine.c - The decision pipeline.
 *
 * Order of evaluation (each step can only narrow access):
 *
 *   1.  Byte-limit, UTF-8, NUL, and depth prechecks        -> ERROR/DENY
 *   2.  JSON parse + strict envelope structure             -> ERROR/DENY
 *   3.  Tool lookup in the policy allowlist                -> DENY
 *   4.  Explicit deny rules (tool pattern / arg content)   -> DENY
 *   5.  Caller role authorization                          -> DENY
 *   6.  Context environment authorization                  -> DENY
 *   7.  Argument schema validation                         -> DENY
 *   8.  Injection-pattern content scan (signal)            -> DENY or flag
 *   9.  ALLOW
 *
 * An engine with no policy loaded errors on every request (fail closed).
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include "internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

const char *dm_reason_text(int reason)
{
    switch (reason) {
    case DM_REASON_OK:             return "allowed by policy";
    case DM_REASON_ERR_INTERNAL:   return "internal error";
    case DM_REASON_ERR_NULL:       return "null input";
    case DM_REASON_ERR_PARSE:      return "request is not valid JSON";
    case DM_REASON_ERR_DEPTH:      return "nesting depth exceeds limit";
    case DM_REASON_ERR_UTF8:       return "request is not valid UTF-8";
    case DM_REASON_ERR_SIZE:       return "request exceeds byte limit";
    case DM_REASON_ERR_MALFORMED:  return "request structure is malformed";
    case DM_REASON_ERR_PROTOCOL:   return "unsupported protocol version";
    case DM_REASON_ERR_POLICY:     return "policy configuration is invalid";
    case DM_REASON_ERR_NOT_LOADED: return "no policy loaded";
    case DM_DENY_UNKNOWN_TOOL:     return "tool is not in the policy allowlist";
    case DM_DENY_TOOL_DISABLED:    return "tool is present but disabled";
    case DM_DENY_NAME_INVALID:     return "tool name fails character restrictions";
    case DM_DENY_ROLE:             return "caller role is not authorized for this tool";
    case DM_DENY_ENVIRONMENT:      return "environment is not authorized for this tool";
    case DM_DENY_RULE:             return "request matched a deny rule";
    case DM_DENY_SCHEMA_TYPE:      return "argument type violates the schema";
    case DM_DENY_SCHEMA_MISSING:   return "required argument is missing";
    case DM_DENY_SCHEMA_BOUNDS:    return "argument value out of bounds";
    case DM_DENY_SCHEMA_PATTERN:   return "argument value violates pattern constraints";
    case DM_DENY_SCHEMA_UNKNOWN:   return "argument not declared in the tool schema";
    case DM_DENY_LIMIT_SIZE:       return "request over configured byte limit";
    case DM_DENY_LIMIT_STRING:     return "string argument over configured length";
    case DM_DENY_LIMIT_ARGS:       return "too many arguments";
    case DM_DENY_INJECTION_SIGNAL: return "argument matches an injection pattern";
    case DM_DENY_FIELD_INVALID:    return "envelope field fails validation";
    default:                       return "unknown reason";
    }
}

void dm_result_init(dm_result *out)
{
    memset(out, 0, sizeof(*out));
    out->decision = DM_DECISION_ERROR;
    out->reason = DM_REASON_ERR_INTERNAL;
    dm_strlcpy(out->reason_text, dm_reason_text(DM_REASON_ERR_INTERNAL),
               sizeof(out->reason_text));
}

dm_engine *dm_engine_create(void)
{
    dm_engine *e = (dm_engine *)dm_calloc(1, sizeof(dm_engine));

    if (e == NULL) return NULL;
    e->lock = dm_mutex_create();
    if (e->lock == NULL) {
        dm_free(e);
        return NULL;
    }
    e->audit_format = DM_AUDIT_FORMAT_JSONL;
    e->loaded = 0;
    return e;
}

void dm_engine_destroy(dm_engine *engine)
{
    if (engine == NULL) return;
    dm_mutex_lock(engine->lock);
    dm_policy_clear(engine);
    if (engine->audit_file != NULL) {
        fclose(engine->audit_file);
        engine->audit_file = NULL;
    }
    dm_mutex_unlock(engine->lock);
    dm_mutex_destroy(engine->lock);
    dm_free(engine);
}

/* Record a final decision, emit audit, and return the caller-facing code:
 * 0 for allow, 1 for deny, 2 for error. The caller measures the wall time
 * and passes it in so audit events carry the true decision latency. */
static int finish(dm_engine *engine, dm_result *out, dm_decision decision,
                  int reason, const char *detail, uint64_t start_ns)
{
    uint64_t end_ns = 0, latency_ns = 0;

    if (start_ns != 0) {
        dm_time_now_ns(&end_ns);
        latency_ns = end_ns > start_ns ? end_ns - start_ns : 0;
    }
    /* dm_result_init(out) was already called by both decide entry points,
     * so identity fields (request_id, tool, input_bytes) filled before
     * finish() are preserved. */
    out->decision = decision;
    out->reason = reason;
    out->latency_ns = latency_ns;
    if (engine != NULL && engine->loaded) {
        dm_strlcpy(out->policy_version, engine->policy_version,
                   sizeof(out->policy_version));
    }

    if (detail != NULL && detail[0] != '\0') {
        /* Prefer the specific explanation over the generic one; fall back
         * to the generic text when the detail does not fit. */
        if (dm_strlcpy(out->reason_text, detail,
                       sizeof(out->reason_text)) != 0) {
            dm_strlcpy(out->reason_text, dm_reason_text(reason),
                       sizeof(out->reason_text));
        }
    } else {
        dm_strlcpy(out->reason_text, dm_reason_text(reason),
                   sizeof(out->reason_text));
    }

    dm_audit_emit(engine, out);

    return decision == DM_DECISION_ALLOW ? 0
         : decision == DM_DECISION_DENY ? 1
         : 2;
}

static const dm_tool_policy *find_tool(const dm_engine *e, const char *name)
{
    unsigned i;

    for (i = 0; i < e->tool_count; i++) {
        if (strcmp(e->tools[i].name, name) == 0) return &e->tools[i];
    }
    return NULL;
}

static int role_allowed(const dm_tool_policy *t, const char *role)
{
    unsigned i;

    if (t->role_count == 0) return 1; /* unrestricted */
    if (role[0] == '\0') return 0;    /* roles required, none supplied */
    for (i = 0; i < t->role_count; i++) {
        if (strcmp(t->roles[i], role) == 0) return 1;
    }
    return 0;
}

static int env_allowed(const dm_tool_policy *t, const char *env)
{
    unsigned i;

    if (t->env_count == 0) return 1;
    if (env[0] == '\0') return 0;
    for (i = 0; i < t->env_count; i++) {
        if (strcmp(t->environments[i], env) == 0) return 1;
    }
    return 0;
}

static int rules_match(dm_engine *e, const char *tool, const cJSON *arguments)
{
    unsigned i;

    for (i = 0; i < e->rule_count; i++) {
        dm_deny_rule *r = &e->rules[i];

        if (r->tool_pattern != NULL &&
            !dm_wildcard_match(r->tool_pattern, tool)) continue;
        if (r->contains == NULL) return (int)i; /* tool-pattern-only rule */

        if (arguments != NULL) {
            const cJSON *entry;
            cJSON_ArrayForEach(entry, arguments) {
                if (!r->arg_key || strcmp(r->arg_key, "*") == 0 ||
                    (entry->string && strcmp(r->arg_key, entry->string) == 0)) {
                    if (cJSON_IsString(entry) && entry->valuestring != NULL &&
                        dm_strcasestr(entry->valuestring, r->contains) != NULL)
                        return (int)i;
                }
            }
        }
    }
    return -1;
}

static int decide_json_locked(dm_engine *engine, const char *request_json,
                              size_t len, dm_result *out)
{
    dm_request req;
    cJSON *doc = NULL;
    uint64_t start_ns = 0, end_ns = 0, latency = 0;
    int rc;

    if (engine == NULL || out == NULL) {
        if (out != NULL) dm_result_init(out);
        return 2;
    }
    dm_result_init(out);
    dm_time_now_ns(&start_ns);

    if (!engine->loaded) {
        rc = finish(engine, out, DM_DECISION_ERROR, DM_REASON_ERR_NOT_LOADED,
                    NULL, start_ns);
        return rc;
    }

    /* Stage 1-2: parse and structural validation. */
    {
        int pr = dm_parse_request(engine, request_json, len, &req, &doc);
        if (pr != DM_REASON_OK) {
            out->input_bytes = len;
            rc = finish(engine, out, DM_DECISION_ERROR, pr, NULL, start_ns);
            cJSON_Delete(doc); /* may be non-NULL on structural failure */
            return rc;
        }
    }

    out->input_bytes = len;
    dm_strlcpy(out->request_id, req.request_id, sizeof(out->request_id));
    dm_strlcpy(out->tool, req.tool, sizeof(out->tool));

    /* Stage 3: tool lookup. */
    {
        const dm_tool_policy *tool = find_tool(engine, req.tool);
        char detail[DM_MAX_EXPLANATION];

        if (tool == NULL) {
            rc = finish(engine, out, DM_DECISION_DENY, DM_DENY_UNKNOWN_TOOL,
                        NULL, start_ns);
            goto done;
        }
        if (!tool->enabled) {
            rc = finish(engine, out, DM_DECISION_DENY, DM_DENY_TOOL_DISABLED,
                        NULL, start_ns);
            goto done;
        }

        /* Stage 4: deny rules. */
        {
            int rule_idx = rules_match(engine, req.tool, req.arguments);
            if (rule_idx >= 0) {
                rc = finish(engine, out, DM_DECISION_DENY,
                            engine->rules[rule_idx].reason_code,
                            engine->rules[rule_idx].explanation[0]
                                ? engine->rules[rule_idx].explanation
                                : NULL, start_ns);
                goto done;
            }
        }

        /* Stage 5: caller role. */
        if (!role_allowed(tool, req.caller_role)) {
            snprintf(detail, sizeof(detail),
                     "role '%s' is not authorized to use '%s'",
                     req.caller_role[0] ? req.caller_role : "(none)", req.tool);
            rc = finish(engine, out, DM_DECISION_DENY, DM_DENY_ROLE, detail, start_ns);
            goto done;
        }

        /* Stage 6: environment. */
        if (!env_allowed(tool, req.environment)) {
            snprintf(detail, sizeof(detail),
                     "environment '%s' is not authorized for '%s'",
                     req.environment[0] ? req.environment : "(none)", req.tool);
            rc = finish(engine, out, DM_DECISION_DENY, DM_DENY_ENVIRONMENT,
                        detail, start_ns);
            goto done;
        }

        /* Stage 7: argument schema. */
        {
            size_t max_args = tool->max_args > 0 ? tool->max_args
                                                 : engine->meta.limit_max_args;
            rc = dm_validate_args(tool, req.arguments, req.arg_count, max_args,
                                  engine->meta.limit_max_string_length,
                                  detail, sizeof(detail));
            if (rc != DM_REASON_OK) {
                rc = finish(engine, out, DM_DECISION_DENY, rc, detail, start_ns);
                goto done;
            }
        }

        /* Stage 8: injection-pattern scan. */
        {
            int signal = dm_scan_arguments(engine, req.arguments);
            out->scan_signal = signal;
            if (signal && engine->scan.deny_on_signal) {
                rc = finish(engine, out, DM_DECISION_DENY,
                            DM_DENY_INJECTION_SIGNAL,
                            "argument content matches an injection pattern",
                            start_ns);
                goto done;
            }
        }
    }

    rc = finish(engine, out, DM_DECISION_ALLOW, DM_REASON_OK, NULL, start_ns);

done:
    cJSON_Delete(doc);
    dm_time_now_ns(&end_ns);
    latency = end_ns > start_ns ? end_ns - start_ns : 0;
    /* The audit event was already emitted by finish(); patch the result
     * latency for the caller's benefit without a second emit. */
    out->latency_ns = latency;
    return rc;
}

int dm_engine_decide_json(dm_engine *engine, const char *request_json,
                          size_t len, dm_result *out)
{
    int rc;

    if (engine == NULL || out == NULL) {
        if (out != NULL) dm_result_init(out);
        return 2;
    }
    dm_mutex_lock(engine->lock);
    rc = decide_json_locked(engine, request_json, len, out);
    dm_mutex_unlock(engine->lock);
    return rc;
}

static int decide_args_locked(dm_engine *engine, const char *tool_name,
                          const char *caller_role, const char *environment,
                          const dm_arg *args, size_t n_args, dm_result *out)
{
    cJSON *root, *arguments;
    char *json;
    int rc;

    if (engine == NULL || out == NULL) {
        if (out != NULL) dm_result_init(out);
        return 2;
    }
    if (tool_name == NULL || caller_role == NULL || environment == NULL) {
        rc = finish(engine, out, DM_DECISION_ERROR, DM_REASON_ERR_NULL, NULL, 0);
        return rc;
    }

    root = cJSON_CreateObject();
    arguments = cJSON_CreateObject();
    if (root == NULL || arguments == NULL) {
        cJSON_Delete(root);
        rc = finish(engine, out, DM_DECISION_ERROR, DM_REASON_ERR_INTERNAL,
                    NULL, 0);
        return rc;
    }

    cJSON_AddNumberToObject(root, "protocol_version", DOORMAN_PROTOCOL_VERSION);
    cJSON_AddStringToObject(root, "request_id", "embedded");
    cJSON_AddStringToObject(root, "tool", tool_name);
    cJSON_AddItemToObject(root, "arguments", arguments);

    {
        cJSON *caller = cJSON_CreateObject();
        cJSON *context = cJSON_CreateObject();
        if (caller == NULL || context == NULL) {
            cJSON_Delete(caller);
            cJSON_Delete(context);
            cJSON_Delete(root);
            rc = finish(engine, out, DM_DECISION_ERROR, DM_REASON_ERR_INTERNAL,
                        NULL, 0);
            return rc;
        }
        cJSON_AddStringToObject(caller, "role", caller_role);
        cJSON_AddStringToObject(context, "environment", environment);
        cJSON_AddItemToObject(root, "caller", caller);
        cJSON_AddItemToObject(root, "context", context);
    }

    {
        size_t i;
        for (i = 0; i < n_args && args != NULL; i++) {
            if (args[i].key == NULL) continue;
            if (args[i].value == NULL)
                cJSON_AddNullToObject(arguments, args[i].key);
            else
                cJSON_AddStringToObject(arguments, args[i].key, args[i].value);
        }
    }

    json = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);
    if (json == NULL) {
        rc = finish(engine, out, DM_DECISION_ERROR, DM_REASON_ERR_INTERNAL,
                    NULL, 0);
        return rc;
    }

    rc = dm_engine_decide_json(engine, json, strlen(json), out);
    free(json);
    return rc;
}

int dm_engine_decide_args(dm_engine *engine, const char *tool_name,
                          const char *caller_role, const char *environment,
                          const dm_arg *args, size_t n_args, dm_result *out)
{
    int rc;

    if (engine == NULL || out == NULL) {
        if (out != NULL) dm_result_init(out);
        return 2;
    }
    dm_mutex_lock(engine->lock);
    rc = decide_args_locked(engine, tool_name, caller_role, environment,
                            args, n_args, out);
    dm_mutex_unlock(engine->lock);
    return rc;
}
