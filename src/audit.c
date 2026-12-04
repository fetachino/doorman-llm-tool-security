/* audit.c - Audit event rendering and sinks.
 *
 * Every decision (allow, deny, and error) is rendered as one JSON line so
 * that a deployment can ship events to any log pipeline. Rendering uses
 * cJSON so that escaping is never hand-rolled.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include "internal.h"

#include <stdlib.h>
#include <string.h>

static const char *decision_name(dm_decision d)
{
    switch (d) {
    case DM_DECISION_ALLOW: return "ALLOW";
    case DM_DECISION_DENY:  return "DENY";
    case DM_DECISION_ERROR: return "ERROR";
    default:                return "UNKNOWN";
    }
}

int dm_audit_render(const dm_result *result, char *buf, size_t buf_size)
{
    cJSON *root;
    char *line;
    size_t n;
    int rc = -1;

    if (result == NULL || buf == NULL || buf_size == 0) return -1;

    root = cJSON_CreateObject();
    if (root == NULL) return -1;

    {
        char ts[32];
        uint64_t now_ns = 0;
        (void)dm_time_now_ns(&now_ns);
        snprintf(ts, sizeof(ts), "%llu",
                 (unsigned long long)(now_ns / 1000000ULL));
        cJSON_AddStringToObject(root, "ts_ms", ts);
    }
    cJSON_AddStringToObject(root, "event", "tool_call_decision");
    cJSON_AddStringToObject(root, "decision", decision_name(result->decision));
    cJSON_AddNumberToObject(root, "reason", result->reason);
    cJSON_AddStringToObject(root, "reason_text", result->reason_text);
    cJSON_AddStringToObject(root, "request_id", result->request_id);
    cJSON_AddStringToObject(root, "tool", result->tool);
    cJSON_AddStringToObject(root, "policy_version", result->policy_version);
    cJSON_AddNumberToObject(root, "latency_ns", (double)result->latency_ns);
    cJSON_AddNumberToObject(root, "input_bytes", (double)result->input_bytes);
    cJSON_AddNumberToObject(root, "scan_signal", result->scan_signal);

    line = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);
    if (line == NULL) return -1;

    n = strlen(line);
    if (n + 2 > buf_size) {
        free(line);
        return -1;
    }
    memcpy(buf, line, n);
    buf[n] = '\n';
    buf[n + 1] = '\0';
    rc = (int)(n + 1);
    free(line);
    return rc;
}

void dm_audit_emit(dm_engine *engine, const dm_result *result)
{
    char line[1024];

    if (engine == NULL || result == NULL) return;
    if (engine->audit_file == NULL && engine->audit_fn == NULL) return;

    if (dm_audit_render(result, line, sizeof(line)) < 0) {
        /* Audit rendering failure must not change the decision; drop the
         * event rather than crash. The CLI surfaces missing audit writes
         * by checking the file afterwards in tests. */
        return;
    }

    if (engine->audit_file != NULL) {
        fputs(line, engine->audit_file);
        fflush(engine->audit_file);
    }
    if (engine->audit_fn != NULL) {
        engine->audit_fn(result, line, engine->audit_user);
    }
}

int dm_engine_set_audit_file(dm_engine *engine, const char *path)
{
    FILE *f;

    if (engine == NULL || path == NULL || path[0] == '\0') return -1;
    f = fopen(path, "ab");
    if (f == NULL) return -1;
    if (engine->audit_file != NULL) fclose(engine->audit_file);
    engine->audit_file = f;
    engine->audit_fn = NULL;
    engine->audit_user = NULL;
    return 0;
}

void dm_engine_set_audit_callback(dm_engine *engine, dm_audit_fn fn,
                                  void *user_data)
{
    if (engine == NULL) return;
    if (engine->audit_file != NULL) {
        fclose(engine->audit_file);
        engine->audit_file = NULL;
    }
    engine->audit_fn = fn;
    engine->audit_user = user_data;
}

void dm_engine_clear_audit(dm_engine *engine)
{
    if (engine == NULL) return;
    if (engine->audit_file != NULL) {
        fclose(engine->audit_file);
        engine->audit_file = NULL;
    }
    engine->audit_fn = NULL;
    engine->audit_user = NULL;
}
