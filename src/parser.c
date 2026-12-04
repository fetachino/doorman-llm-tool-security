/* parser.c - Structural parsing and validation of tool-call request
 * envelopes. This stage enforces only invariants that are independent of
 * the policy contents (structure, charset, limits, UTF-8). Policy-dependent
 * checks (tool existence, roles, argument schemas) happen in engine.c.
 *
 * Fail closed: every structural problem maps to an error or deny reason.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include "internal.h"

#include <math.h>
#include <string.h>

/* Acceptable character set for identifiers: printable ASCII without
 * whitespace, quotes, control characters, or path separators. */
static int id_charset_ok(const char *s, size_t max_len)
{
    size_t n = 0;

    for (; s[n] != '\0'; n++) {
        unsigned char c = (unsigned char)s[n];
        int ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                 (c >= '0' && c <= '9') || c == '.' || c == '_' ||
                 c == '-' || c == ':';
        if (!ok) return 0;
    }
    return n >= 1 && n <= max_len;
}

static int field_string(const cJSON *obj, const char *field, char *dst,
                        size_t dst_size, int *present)
{
    const cJSON *item = cJSON_GetObjectItemCaseSensitive(obj, field);

    *present = (item != NULL);
    if (item == NULL) return 1;
    if (cJSON_IsNull(item)) return 1;
    if (!cJSON_IsString(item) || item->valuestring == NULL) return 0;
    if (!id_charset_ok(item->valuestring, dst_size - 1)) return 0;
    return dm_strlcpy(dst, item->valuestring, dst_size) == 0;
}

/* Copy a string field that may contain arbitrary content (tool names are
 * restricted, but we keep the checks separate for clarity). */
static int field_tool_name(const cJSON *obj, const char *field, char *dst,
                           size_t dst_size, int *present)
{
    const cJSON *item = cJSON_GetObjectItemCaseSensitive(obj, field);

    *present = (item != NULL);
    if (item == NULL) return 1;
    if (cJSON_IsNull(item)) return 0; /* null tool name is malformed */
    if (!cJSON_IsString(item) || item->valuestring == NULL) return 0;
    if (!id_charset_ok(item->valuestring, dst_size - 1)) return 0;
    return dm_strlcpy(dst, item->valuestring, dst_size) == 0;
}

#define DM_DEFAULT_MAX_REQUEST_BYTES_FALLBACK (64u * 1024u)

/* Pre-parse scan of the raw buffer:
 *   - embedded NUL bytes -> parse error
 *   - size over limit    -> size error (deny)
 *   - invalid UTF-8      -> utf8 error
 *   - bracket nesting over max_depth -> depth error
 * The depth scan counts raw '{' and '[' against raw '}' and ']'
 * conservatively; strings are not interpreted, so the count is an upper
 * bound of the true parse depth. This bound is what keeps cJSON's
 * recursive parser from being driven to stack exhaustion. */
static int precheck(const dm_engine *engine, const char *json, size_t len)
{
    size_t i, depth = 0;
    unsigned max_depth = engine->loaded ? engine->meta.limit_max_depth : 16u;
    unsigned max_bytes = engine->loaded ? engine->meta.limit_max_request_bytes
                                        : DM_DEFAULT_MAX_REQUEST_BYTES_FALLBACK;

    if (len > max_bytes) return DM_REASON_ERR_SIZE;

    for (i = 0; i < len; i++) {
        unsigned char c = (unsigned char)json[i];
        if (c == 0) return DM_REASON_ERR_PARSE;
    }
    if (!dm_utf8_valid((const unsigned char *)json, len))
        return DM_REASON_ERR_UTF8;

    /* \u0000 escapes decode to a NUL that would silently truncate
     * identifier strings inside cJSON's string storage. Fail closed on
     * any occurrence; a legitimate request never carries raw NULs. */
    if (dm_strcasestr(json, "\\u0000") != NULL)
        return DM_REASON_ERR_MALFORMED;

    for (i = 0; i < len; i++) {
        unsigned char c = (unsigned char)json[i];
        if (c == '{' || c == '[') {
            depth++;
            if (depth > max_depth) return DM_REASON_ERR_DEPTH;
        } else if (c == '}' || c == ']') {
            if (depth == 0) return DM_REASON_ERR_PARSE; /* unbalanced */
            depth--;
        }
    }
    return DM_REASON_OK;
}

int dm_parse_request(const dm_engine *engine, const char *json, size_t len,
                     dm_request *req, cJSON **doc_out)
{
    cJSON *doc;
    const cJSON *root;
    int present;
    int pre;

    memset(req, 0, sizeof(*req));
    *doc_out = NULL;

    if (json == NULL) return DM_REASON_ERR_NULL;
    if (len == 0) return DM_REASON_ERR_PARSE;
    if (memchr(json, 0, len) != NULL) return DM_REASON_ERR_PARSE;

    /* Size, UTF-8, and depth checks read only [0, len), so an over-limit
     * or hostile buffer is rejected before any byte beyond `len` is
     * touched. */
    pre = precheck(engine, json, len);
    if (pre != DM_REASON_OK) return pre;

    /* The public contract is a NUL-terminated string with `len` excluding
     * the terminator. Enforce the contract explicitly: if json[len] is not
     * the terminator the caller's length is inconsistent, so fail closed. */
    if (json[len] != '\0') return DM_REASON_ERR_PARSE;

    /* buffer_length = len + 1 so cJSON's null-terminated check sees the
     * documented terminator at json[len]. */
    doc = cJSON_ParseWithLengthOpts(json, len + 1, NULL, 1);
    if (doc == NULL) return DM_REASON_ERR_PARSE;

    root = doc;
    if (!cJSON_IsObject(root)) {
        cJSON_Delete(doc);
        return DM_REASON_ERR_MALFORMED;
    }

    /* Strict top-level field set: unknown fields are rejected. */
    {
        static const char *allowed[] = {
            "protocol_version", "request_id", "tool", "arguments",
            "caller", "context", "timestamp_ms", NULL
        };
        const cJSON *child;
        cJSON_ArrayForEach(child, root) {
            int found = 0, j;
            if (child->string == NULL) { cJSON_Delete(doc); return DM_REASON_ERR_MALFORMED; }
            for (j = 0; allowed[j] != NULL; j++) {
                if (strcmp(child->string, allowed[j]) == 0) { found = 1; break; }
            }
            if (!found) {
                cJSON_Delete(doc);
                return DM_REASON_ERR_MALFORMED;
            }
        }
    }

    /* protocol_version: required, integral, == 1 */
    {
        const cJSON *pv = cJSON_GetObjectItemCaseSensitive(root, "protocol_version");
        if (pv == NULL || !cJSON_IsNumber(pv) || !isfinite(pv->valuedouble) ||
            pv->valuedouble != floor(pv->valuedouble) ||
            pv->valuedouble != (double)DOORMAN_PROTOCOL_VERSION) {
            cJSON_Delete(doc);
            return DM_REASON_ERR_PROTOCOL;
        }
    }

    /* request_id: required string */
    if (!field_string(root, "request_id", req->request_id,
                      sizeof(req->request_id), &present) || !present) {
        cJSON_Delete(doc);
        return DM_REASON_ERR_MALFORMED;
    }

    /* tool: required string */
    if (!field_tool_name(root, "tool", req->tool, sizeof(req->tool),
                         &present) || !present) {
        cJSON_Delete(doc);
        return DM_REASON_ERR_MALFORMED;
    }

    /* arguments: optional, must be an object when present */
    {
        const cJSON *args = cJSON_GetObjectItemCaseSensitive(root, "arguments");
        if (args != NULL) {
            if (cJSON_IsNull(args)) {
                cJSON_Delete(doc);
                return DM_REASON_ERR_MALFORMED;
            }
            if (!cJSON_IsObject(args)) {
                cJSON_Delete(doc);
                return DM_REASON_ERR_MALFORMED;
            }
            req->arguments = args;
            req->arg_count = (size_t)cJSON_GetArraySize(args);
        }
    }

    /* caller: optional object */
    {
        const cJSON *caller = cJSON_GetObjectItemCaseSensitive(root, "caller");
        if (caller != NULL) {
            if (!cJSON_IsObject(caller)) { cJSON_Delete(doc); return DM_REASON_ERR_MALFORMED; }
            {
                static const char *allowed[] = { "role", "agent_id", "session_id", NULL };
                const cJSON *child;
                cJSON_ArrayForEach(child, caller) {
                    int found = 0, j;
                    if (child->string == NULL) { cJSON_Delete(doc); return DM_REASON_ERR_MALFORMED; }
                    for (j = 0; allowed[j] != NULL; j++)
                        if (strcmp(child->string, allowed[j]) == 0) { found = 1; break; }
                    if (!found) { cJSON_Delete(doc); return DM_REASON_ERR_MALFORMED; }
                }
            }
            if (!field_string(caller, "role", req->caller_role,
                              sizeof(req->caller_role), &present)) {
                cJSON_Delete(doc);
                return DM_REASON_ERR_MALFORMED;
            }
            if (!field_string(caller, "agent_id", req->agent_id,
                              sizeof(req->agent_id), &present)) {
                cJSON_Delete(doc);
                return DM_REASON_ERR_MALFORMED;
            }
            if (!field_string(caller, "session_id", req->session_id,
                              sizeof(req->session_id), &present)) {
                cJSON_Delete(doc);
                return DM_REASON_ERR_MALFORMED;
            }
        }
    }

    /* context: optional object, only "environment" supported */
    {
        const cJSON *ctx = cJSON_GetObjectItemCaseSensitive(root, "context");
        if (ctx != NULL) {
            if (!cJSON_IsObject(ctx)) { cJSON_Delete(doc); return DM_REASON_ERR_MALFORMED; }
            {
                static const char *allowed[] = { "environment", NULL };
                const cJSON *child;
                cJSON_ArrayForEach(child, ctx) {
                    int found = 0, j;
                    if (child->string == NULL) { cJSON_Delete(doc); return DM_REASON_ERR_MALFORMED; }
                    for (j = 0; allowed[j] != NULL; j++)
                        if (strcmp(child->string, allowed[j]) == 0) { found = 1; break; }
                    if (!found) { cJSON_Delete(doc); return DM_REASON_ERR_MALFORMED; }
                }
            }
            if (!field_string(ctx, "environment", req->environment,
                              sizeof(req->environment), &present)) {
                cJSON_Delete(doc);
                return DM_REASON_ERR_MALFORMED;
            }
        }
    }

    /* timestamp_ms: optional, non-negative integer */
    {
        const cJSON *ts = cJSON_GetObjectItemCaseSensitive(root, "timestamp_ms");
        if (ts != NULL && !cJSON_IsNull(ts)) {
            if (!cJSON_IsNumber(ts) || !isfinite(ts->valuedouble) ||
                ts->valuedouble < 0.0 || ts->valuedouble != floor(ts->valuedouble)) {
                cJSON_Delete(doc);
                return DM_REASON_ERR_MALFORMED;
            }
            req->timestamp_ms = (uint64_t)ts->valuedouble;
        }
    }

    *doc_out = doc;
    return DM_REASON_OK;
}
