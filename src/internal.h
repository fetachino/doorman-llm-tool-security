/* internal.h - Shared internal types for the Doorman engine.
 * Not part of the public API; embedding applications must not include this.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef DOORMAN_INTERNAL_H
#define DOORMAN_INTERNAL_H

#include "doorman/doorman.h"
#include "cJSON.h"

#include <stdio.h>

/* Structured argument constraints supported by the schema validator. */
#define DM_MAX_FORBID_SUBSTRINGS 12

typedef enum dm_argtype {
    DM_ARG_STRING = 0,
    DM_ARG_INTEGER,
    DM_ARG_NUMBER,
    DM_ARG_BOOLEAN,
    DM_ARG_NULL
} dm_argtype;

typedef struct dm_arg_schema {
    char           name[DM_MAX_TOOL_NAME]; /* arg key */
    dm_argtype     type;
    int            required;
    double         min;          /* integer/number minimum */
    double         max;          /* integer/number maximum */
    int            has_min;
    int            has_max;
    size_t         max_length;   /* string maximum length in bytes */
    int            require_ascii;
    char           one_of[8][64]; /* allowed exact string values */
    unsigned       one_of_count;
    char          *forbid[DM_MAX_FORBID_SUBSTRINGS]; /* owned substrings */
    unsigned       forbid_count;
} dm_arg_schema;

typedef struct dm_tool_policy {
    char            name[DM_MAX_TOOL_NAME];
    int             enabled;
    /* caller roles allowed to use this tool */
    char          **roles;        /* owned array of owned strings */
    unsigned        role_count;
    /* environments in which this tool may run */
    char          **environments;
    unsigned        env_count;
    dm_arg_schema  *args;         /* owned array */
    unsigned        arg_count;
    size_t          max_args;     /* per-tool cap; 0 = policy limit */
} dm_tool_policy;

/* A deny rule: either a tool pattern, an argument substring rule, or both. */
typedef struct dm_deny_rule {
    char   *tool_pattern;   /* owned; NULL = matches any tool */
    char   *arg_key;        /* owned; NULL = any argument, only valid with contains */
    char   *contains;       /* owned; NULL = tool-pattern-only rule */
    int     reason_code;    /* reported when the rule matches */
    char    explanation[128];
} dm_deny_rule;

/* Injection-pattern scan configuration. */
#define DM_SCAN_PATTERN_MAX 16

typedef struct dm_scan_config {
    int      enabled;
    int      deny_on_signal; /* 0 = flag only, 1 = deny */
    char    *patterns[DM_SCAN_PATTERN_MAX]; /* owned */
    unsigned pattern_count;
} dm_scan_config;

/* Recursive lock; the engine's public API is safe to call from multiple
 * threads. The lock is recursive so an audit callback may make a
 * re-entrant call into the same engine without deadlocking. */
typedef struct dm_mutex dm_mutex;

struct dm_engine {
    dm_mutex         *lock;             /* owned; protects all fields below */
    dm_policy_meta   meta;
    char            *policy_version;    /* owned */
    dm_tool_policy  *tools;             /* owned array */
    unsigned         tool_count;
    dm_deny_rule    *rules;             /* owned array */
    unsigned         rule_count;
    dm_scan_config   scan;

    /* audit sink */
    FILE            *audit_file;
    dm_audit_fn      audit_fn;
    void            *audit_user;
    dm_audit_format  audit_format;

    /* result scratch used to avoid duplicated init code */
    int              loaded;
};

/* ---- util.c ---- */
/* Recursive engine lock. dm_mutex_create() returns NULL on allocation or
 * initialization failure. Lock/unlock are no-ops on a NULL lock. */
dm_mutex *dm_mutex_create(void);
void dm_mutex_destroy(dm_mutex *m);
void dm_mutex_lock(dm_mutex *m);
void dm_mutex_unlock(dm_mutex *m);

/* Strict UTF-8 validation: returns 1 when [buf, buf+len) is valid UTF-8,
 * 0 otherwise. Rejects overlong encodings, surrogates, and > U+10FFFF. */
int dm_utf8_valid(const unsigned char *buf, size_t len);

/* Time source for latency measurement; nanoseconds since an arbitrary
 * fixed point. Returns 0 on success. */
int dm_time_now_ns(uint64_t *out);

/* Wildcard match supporting '*' (any run of characters, including empty).
 * Returns 1 on match. Case-sensitive. Empty pattern matches only empty. */
int dm_wildcard_match(const char *pattern, const char *s);

/* Case-insensitive substring search (ASCII), like strcasestr but portable. */
const char *dm_strcasestr(const char *haystack, const char *needle);

/* Safe string copy that always NUL-terminates and returns 0 on truncation. */
int dm_strlcpy(char *dst, const char *src, size_t dst_size);

/* Alloc helpers that fail loudly (return NULL) instead of wrapping. */
void *dm_malloc(size_t n);
void *dm_calloc(size_t n, size_t sz);
char *dm_strdup(const char *s);
char *dm_strndup(const char *s, size_t n);
void  dm_free(void *p);

/* ---- parser.c ---- */
typedef struct dm_request {
    char     request_id[DM_MAX_ID_LEN];
    char     tool[DM_MAX_TOOL_NAME];
    char     caller_role[DM_MAX_ID_LEN];
    char     agent_id[DM_MAX_ID_LEN];
    char     session_id[DM_MAX_ID_LEN];
    char     environment[DM_MAX_ID_LEN];
    const cJSON *arguments;  /* borrowed from the parsed doc; object */
    size_t   arg_count;
    uint64_t timestamp_ms;
} dm_request;

/* Parse and structurally validate a request envelope.
 *
 * On success returns DM_REASON_OK and fills *req. On any structural
 * failure returns the reason code that the decision should report.
 * The parsed document (and every pointer derived from it, including
 * req->arguments) is owned by *doc_out; the caller must cJSON_Delete it
 * once req is no longer used. *doc_out is set even on parse failure when
 * the error is structural rather than lexical. */
int dm_parse_request(const dm_engine *engine, const char *json, size_t len,
                     dm_request *req, cJSON **doc_out);

/* ---- schema.c ---- */
/* Validate req->arguments against tool->args. Returns DM_REASON_OK or the
 * deny reason to report. `detail` receives a short explanation. */
int dm_validate_args(const dm_tool_policy *tool, const cJSON *arguments,
                     size_t arg_count, size_t max_args, size_t max_string_len,
                     char *detail, size_t detail_size);

/* ---- scan.c ---- */
/* Scan argument string values for injection-pattern signals.
 * Returns 1 when a pattern matched, 0 when clean, -1 on error. */
int dm_scan_arguments(const dm_engine *engine, const cJSON *arguments);

/* ---- audit.c ---- */
/* Emit an audit event through the engine's configured sink. Safe to call
 * with no sink attached (no-op). */
void dm_audit_emit(dm_engine *engine, const dm_result *result);

/* ---- policy.c ---- */
/* Free helper used by engine teardown. */
void dm_policy_clear(dm_engine *engine);

#endif /* DOORMAN_INTERNAL_H */
