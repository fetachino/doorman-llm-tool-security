/* audit.c - Audit event rendering and sinks.
 *
 * Every decision is rendered as one line in a selectable wire format:
 * JSON Lines (default, maximizes compatibility), RFC 4180 CSV (for
 * spreadsheets and SIEM table ingestion), or ArcSight CEF (for SIEM
 * connectors). Rendering uses cJSON for JSON so escaping is never
 * hand-rolled; CSV and CEF have dedicated escaping routines.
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

typedef struct dm_outbuf {
    char  *buf;
    size_t size;
    size_t len;
    int    overflow;
} dm_outbuf;

static void out_init(dm_outbuf *o, char *buf, size_t size)
{
    o->buf = buf;
    o->size = size;
    o->len = 0;
    o->overflow = 0;
    if (size > 0) buf[0] = '\0';
}

static void out_put(dm_outbuf *o, const char *s, size_t n)
{
    if (o->overflow) return;
    if (n > o->size - 1 - o->len) { o->overflow = 1; return; }
    memcpy(o->buf + o->len, s, n);
    o->len += n;
    o->buf[o->len] = '\0';
}

static void out_str(dm_outbuf *o, const char *s)
{
    out_put(o, s, strlen(s));
}

static void out_ch(dm_outbuf *o, char c)
{
    out_put(o, &c, 1);
}

static uint64_t now_ms(void)
{
    uint64_t now_ns = 0;
    (void)dm_time_now_ns(&now_ns);
    return now_ns / 1000000ULL;
}

static int render_jsonl(const dm_result *result, char *buf, size_t buf_size)
{
    cJSON *root;
    char *line;
    size_t n;
    int rc = -1;

    root = cJSON_CreateObject();
    if (root == NULL) return -1;

    {
        char ts[32];
        snprintf(ts, sizeof(ts), "%llu", (unsigned long long)now_ms());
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

/* RFC 4180 field escaping: quote when the field contains a comma, quote,
 * CR, or LF; a quote inside a quoted field is doubled. */
static void csv_field(dm_outbuf *o, int *first, const char *s)
{
    const char *p;
    int quote = 0;

    if (!*first) out_ch(o, ',');
    *first = 0;
    for (p = s; *p != '\0'; p++) {
        if (*p == ',' || *p == '"' || *p == '\r' || *p == '\n') {
            quote = 1;
            break;
        }
    }
    if (quote) out_ch(o, '"');
    for (p = s; *p != '\0'; p++) {
        if (*p == '"') out_ch(o, '"');
        out_ch(o, *p);
    }
    if (quote) out_ch(o, '"');
}

static int render_csv(const dm_result *result, char *buf, size_t buf_size)
{
    dm_outbuf o;
    int first = 1;
    char num[64];

    out_init(&o, buf, buf_size);
    snprintf(num, sizeof(num), "%llu", (unsigned long long)now_ms());
    csv_field(&o, &first, num);
    csv_field(&o, &first, "tool_call_decision");
    csv_field(&o, &first, decision_name(result->decision));
    snprintf(num, sizeof(num), "%d", result->reason);
    csv_field(&o, &first, num);
    csv_field(&o, &first, result->reason_text);
    csv_field(&o, &first, result->request_id);
    csv_field(&o, &first, result->tool);
    csv_field(&o, &first, result->policy_version);
    snprintf(num, sizeof(num), "%llu", (unsigned long long)result->latency_ns);
    csv_field(&o, &first, num);
    snprintf(num, sizeof(num), "%llu", (unsigned long long)result->input_bytes);
    csv_field(&o, &first, num);
    csv_field(&o, &first, result->scan_signal ? "1" : "0");
    if (o.overflow) return -1;
    out_ch(&o, '\n');
    return o.overflow ? -1 : (int)o.len;
}

static void cef_header(dm_outbuf *o, const char *s)
{
    const char *p;

    for (p = s; *p != '\0'; p++) {
        if (*p == '\\' || *p == '|') { out_ch(o, '\\'); out_ch(o, *p); }
        else if (*p == '\n') out_str(o, "\\n");
        else if (*p == '\r') out_str(o, "\\r");
        else out_ch(o, *p);
    }
}

static void cef_extension(dm_outbuf *o, const char *s)
{
    const char *p;

    for (p = s; *p != '\0'; p++) {
        if (*p == '\\' || *p == '=') { out_ch(o, '\\'); out_ch(o, *p); }
        else if (*p == '\n') out_str(o, "\\n");
        else if (*p == '\r') out_str(o, "\\r");
        else out_ch(o, *p);
    }
}

static int render_cef(const dm_result *result, char *buf, size_t buf_size)
{
    dm_outbuf o;
    char num[64];
    int severity;

    severity = result->decision == DM_DECISION_ALLOW ? 3
             : result->decision == DM_DECISION_DENY  ? 7 : 9;

    out_init(&o, buf, buf_size);
    out_str(&o, "CEF:0|Doorman|doorman|1.0.0|");
    snprintf(num, sizeof(num), "%d", result->reason);
    out_str(&o, num);
    out_ch(&o, '|');
    cef_header(&o, result->reason_text);
    out_ch(&o, '|');
    snprintf(num, sizeof(num), "%d", severity);
    out_str(&o, num);
    out_ch(&o, '|');

    snprintf(num, sizeof(num), "rt=%llu", (unsigned long long)now_ms());
    out_str(&o, num);
    out_str(&o, " externalId=");
    cef_extension(&o, result->request_id);
    out_str(&o, " act=");
    cef_extension(&o, result->tool);
    out_str(&o, " cs1Label=PolicyVersion cs1=");
    cef_extension(&o, result->policy_version);
    snprintf(num, sizeof(num), " cs2Label=ScanSignal cs2=%d outcome=%s",
             result->scan_signal, decision_name(result->decision));
    out_str(&o, num);
    if (o.overflow) return -1;
    out_ch(&o, '\n');
    return o.overflow ? -1 : (int)o.len;
}

int dm_audit_render_format(const dm_result *result, dm_audit_format format,
                           char *buf, size_t buf_size)
{
    if (result == NULL || buf == NULL || buf_size == 0) return -1;
    switch (format) {
    case DM_AUDIT_FORMAT_JSONL: return render_jsonl(result, buf, buf_size);
    case DM_AUDIT_FORMAT_CSV:   return render_csv(result, buf, buf_size);
    case DM_AUDIT_FORMAT_CEF:   return render_cef(result, buf, buf_size);
    default:                    return -1;
    }
}

int dm_audit_render(const dm_result *result, char *buf, size_t buf_size)
{
    return dm_audit_render_format(result, DM_AUDIT_FORMAT_JSONL, buf, buf_size);
}

void dm_audit_emit(dm_engine *engine, const dm_result *result)
{
    char line[2048];

    if (engine == NULL || result == NULL) return;
    if (engine->audit_file == NULL && engine->audit_fn == NULL) return;

    if (dm_audit_render_format(result, engine->audit_format, line,
                               sizeof(line)) < 0) {
        /* Audit rendering failure must not change the decision; drop the
         * event rather than crash. */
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
    dm_mutex_lock(engine->lock);
    if (engine->audit_file != NULL) fclose(engine->audit_file);
    engine->audit_file = f;
    engine->audit_fn = NULL;
    engine->audit_user = NULL;
    dm_mutex_unlock(engine->lock);
    return 0;
}

void dm_engine_set_audit_callback(dm_engine *engine, dm_audit_fn fn,
                                  void *user_data)
{
    if (engine == NULL) return;
    dm_mutex_lock(engine->lock);
    if (engine->audit_file != NULL) {
        fclose(engine->audit_file);
        engine->audit_file = NULL;
    }
    engine->audit_fn = fn;
    engine->audit_user = user_data;
    dm_mutex_unlock(engine->lock);
}

int dm_engine_set_audit_format(dm_engine *engine, dm_audit_format format)
{
    if (engine == NULL) return -1;
    if (format != DM_AUDIT_FORMAT_JSONL && format != DM_AUDIT_FORMAT_CSV &&
        format != DM_AUDIT_FORMAT_CEF) return -1;
    dm_mutex_lock(engine->lock);
    engine->audit_format = format;
    dm_mutex_unlock(engine->lock);
    return 0;
}

int dm_engine_get_audit_format(const dm_engine *engine,
                               dm_audit_format *format)
{
    if (engine == NULL || format == NULL) return -1;
    dm_mutex_lock(engine->lock);
    *format = engine->audit_format;
    dm_mutex_unlock(engine->lock);
    return 0;
}

void dm_engine_clear_audit(dm_engine *engine)
{
    if (engine == NULL) return;
    dm_mutex_lock(engine->lock);
    if (engine->audit_file != NULL) {
        fclose(engine->audit_file);
        engine->audit_file = NULL;
    }
    engine->audit_fn = NULL;
    engine->audit_user = NULL;
    dm_mutex_unlock(engine->lock);
}
