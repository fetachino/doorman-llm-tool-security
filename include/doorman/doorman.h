/*
 * doorman.h - Public API for the Doorman tool-call policy engine.
 *
 * Doorman is a deterministic policy-enforcement layer that sits between an
 * LLM-generated tool request and the tool that would execute it. It validates
 * the request structure, checks the tool against an allowlist, verifies
 * caller permissions and context, validates arguments against a schema, and
 * records an auditable decision for every evaluation.
 *
 * Design rules that the API guarantees:
 *
 *   1. Fail closed. Malformed, unrecognized, oversized, or non-UTF-8 input
 *      always yields DM_DECISION_ERROR or DM_DECISION_DENY, never allow.
 *   2. No execution. Doorman never runs tools. The caller is responsible for
 *      only dispatching requests that Doorman allowed.
 *   3. Every decision carries a machine-readable reason code and a
 *      human-readable explanation.
 *   4. Memory ownership is explicit: callers own the input string they pass
 *      in; engine-owned strings are valid until the engine is freed; result
 *      structs are plain fixed-size values owned by the caller.
 *
 * One engine instance is safe to share across threads: decisions, policy
 * reloads, metadata reads, and audit writes are serialized internally and a
 * reload swaps the policy atomically. Each thread must pass its own
 * dm_result storage. The core does not allocate on behalf of the caller
 * beyond the engine internals and (optionally) audit file buffering.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef DOORMAN_H
#define DOORMAN_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Version of the Doorman library itself. */
#define DOORMAN_VERSION_MAJOR 1
#define DOORMAN_VERSION_MINOR 0
#define DOORMAN_VERSION_PATCH 0
#define DOORMAN_VERSION_STRING "1.0.0"

/* Protocol version of the request envelope understood by this release. */
#define DOORMAN_PROTOCOL_VERSION 1

/* ------------------------------------------------------------------ */
/* Decisions and reasons                                              */
/* ------------------------------------------------------------------ */

typedef enum dm_decision {
    DM_DECISION_ALLOW = 0,  /* Request may proceed to the tool.              */
    DM_DECISION_DENY   = 1, /* Request is blocked by deterministic policy.   */
    DM_DECISION_ERROR  = 2  /* Request could not be safely evaluated; the    */
                            /* caller MUST treat this as deny (fail closed). */
} dm_decision;

/* Machine-readable reason codes. Negative values are evaluation errors,
 * values >= 100 are deterministic deny reasons, 0 means allow. */
enum dm_reason {
    DM_REASON_OK = 0,

    /* Evaluation errors (fail closed). */
    DM_REASON_ERR_INTERNAL    = -1, /* Unrecoverable internal failure.   */
    DM_REASON_ERR_NULL        = -2, /* NULL argument passed to API.      */
    DM_REASON_ERR_PARSE       = -3, /* Input is not valid JSON.          */
    DM_REASON_ERR_DEPTH       = -4, /* Nesting depth over the limit.     */
    DM_REASON_ERR_UTF8        = -5, /* Input is not valid UTF-8.         */
    DM_REASON_ERR_SIZE        = -6, /* Input exceeds max_request_bytes.  */
    DM_REASON_ERR_MALFORMED   = -7, /* Envelope structure invalid.       */
    DM_REASON_ERR_PROTOCOL    = -8, /* Unsupported protocol_version.     */
    DM_REASON_ERR_POLICY      = -9, /* Policy could not be loaded.       */
    DM_REASON_ERR_NOT_LOADED  = -10, /* Decision attempted with no policy. */

    /* Deterministic deny reasons. */
    DM_DENY_UNKNOWN_TOOL     = 100, /* Tool not present in the policy.   */
    DM_DENY_TOOL_DISABLED    = 101, /* Tool present but disabled.        */
    DM_DENY_NAME_INVALID     = 102, /* Tool name fails charset/length.   */
    DM_DENY_ROLE             = 103, /* Caller role not authorized.       */
    DM_DENY_ENVIRONMENT      = 104, /* Context environment not allowed.  */
    DM_DENY_RULE             = 105, /* Matched an explicit deny rule.    */
    DM_DENY_SCHEMA_TYPE      = 106, /* Argument has the wrong type.      */
    DM_DENY_SCHEMA_MISSING   = 107, /* Required argument missing.        */
    DM_DENY_SCHEMA_BOUNDS    = 108, /* Argument out of declared bounds.  */
    DM_DENY_SCHEMA_PATTERN   = 109, /* Argument violates value pattern.  */
    DM_DENY_SCHEMA_UNKNOWN   = 110, /* Argument not in the tool schema.  */
    DM_DENY_LIMIT_SIZE       = 111, /* Request over byte limit.          */
    DM_DENY_LIMIT_STRING     = 112, /* String argument over length cap.  */
    DM_DENY_LIMIT_ARGS       = 113, /* Too many arguments.               */
    DM_DENY_INJECTION_SIGNAL = 114, /* Injection-pattern scan signal     */
                                    /* with policy action "deny".        */
    DM_DENY_FIELD_INVALID    = 115  /* Envelope field fails validation.  */
};

/* Human-readable one-line explanation for a reason code. Never NULL for
 * valid codes; returns "unknown reason" otherwise. */
const char *dm_reason_text(int reason);

/* ------------------------------------------------------------------ */
/* Decision result                                                    */
/* ------------------------------------------------------------------ */

#define DM_MAX_ID_LEN      64
#define DM_MAX_TOOL_NAME   128
#define DM_MAX_VERSION_LEN 32
#define DM_MAX_EXPLANATION 256

typedef struct dm_result {
    dm_decision decision;
    int         reason;                  /* enum dm_reason value.          */
    char        reason_text[DM_MAX_EXPLANATION]; /* Short explanation.     */
    char        request_id[DM_MAX_ID_LEN];       /* Echoed from request.   */
    char        tool[DM_MAX_TOOL_NAME];          /* Requested tool name.   */
    char        policy_version[DM_MAX_VERSION_LEN];
    uint64_t    latency_ns;              /* Wall time of the decision.     */
    uint64_t    input_bytes;             /* Size of the evaluated input.   */
    int         scan_signal;             /* 1 if injection-pattern scan    */
                                         /* fired, even when policy chose  */
                                         /* to allow/flag only.            */
} dm_result;

/* Reset a result struct to a safe default (deny / internal error). */
void dm_result_init(dm_result *out);

/* ------------------------------------------------------------------ */
/* Policy input                                                       */
/* ------------------------------------------------------------------ */

/* The policy is a versioned JSON document; see docs/policy-format.md for
 * the full schema. Loading is all-or-nothing: if the document is invalid,
 * the engine keeps its previously loaded policy (or stays unloaded) and
 * returns a nonzero error code. A policy that fails to load never silently
 * widens access: an engine with no policy loaded denies every request. */

#define DM_POLICY_ERR_NONE         0
#define DM_POLICY_ERR_ALLOC       -1
#define DM_POLICY_ERR_ARG         -2
#define DM_POLICY_ERR_IO          -3
#define DM_POLICY_ERR_PARSE       -4
#define DM_POLICY_ERR_STRUCTURE   -5
#define DM_POLICY_ERR_VERSION     -6
#define DM_POLICY_ERR_LIMITS      -7
#define DM_POLICY_ERR_TOOL_ENTRY  -8
#define DM_POLICY_ERR_RULE_ENTRY  -9

typedef struct dm_policy_meta {
    char policy_version[DM_MAX_VERSION_LEN];
    unsigned tool_count;
    unsigned deny_rule_count;
    unsigned limit_max_request_bytes;
    unsigned limit_max_depth;
    unsigned limit_max_args;
    unsigned limit_max_string_length;
} dm_policy_meta;

/* ------------------------------------------------------------------ */
/* Engine lifecycle                                                   */
/* ------------------------------------------------------------------ */

typedef struct dm_engine dm_engine;

/* Create an engine with no policy loaded. Every decision against an
 * engine in this state is an error (fail closed). Returns NULL on
 * allocation failure. */
dm_engine *dm_engine_create(void);

/* Destroy an engine and free all policy state. Passing NULL is a no-op. */
void dm_engine_destroy(dm_engine *engine);

/* Load a policy from a NUL-terminated JSON string. The string is copied
 * into engine-owned state; the caller may free it afterwards.
 * Returns DM_POLICY_ERR_NONE (0) on success, or a DM_POLICY_ERR_* code. */
int dm_engine_load_policy_json(dm_engine *engine, const char *json);

/* Load a policy from a UTF-8 file on disk. Same return semantics. */
int dm_engine_load_policy_file(dm_engine *engine, const char *path);

/* Copy the metadata of the currently loaded policy into *meta.
 * Returns 0 if a policy is loaded, nonzero otherwise. */
int dm_engine_policy_meta(const dm_engine *engine, dm_policy_meta *meta);

/* ------------------------------------------------------------------ */
/* Decisions                                                          */
/* ------------------------------------------------------------------ */

/* Evaluate a JSON tool-call request envelope. The input must be valid
 * UTF-8; embedded NUL bytes are rejected. `len` excludes any NUL
 * terminator. `out` must not be NULL. Always returns the same decision
 * stored in out->decision for convenience: DM_DECISION_ALLOW, or nonzero
 * (DENY or ERROR) meaning "do not execute the tool". */
int dm_engine_decide_json(dm_engine *engine, const char *request_json,
                          size_t len, dm_result *out);

/* Convenience entry point for embedders that already decoded the request:
 * evaluate a structured request directly. `args` is an array of
 * (key, string-or-NULL) pairs; NULL values are treated as JSON null.
 * Non-string arguments are not supported by this entry point and cause a
 * schema type error. `n_args` may be 0. */
typedef struct dm_arg {
    const char *key;
    const char *value; /* NULL encodes JSON null. */
} dm_arg;

int dm_engine_decide_args(dm_engine *engine, const char *tool_name,
                          const char *caller_role, const char *environment,
                          const dm_arg *args, size_t n_args, dm_result *out);

/* ------------------------------------------------------------------ */
/* Audit                                                              */
/* ------------------------------------------------------------------ */

/* Audit sinks record one line per decision in a selectable wire format.
 * Exactly one sink may be attached per engine; attaching a new one closes
 * the old file sink. The default format is JSONL for compatibility. */

typedef enum dm_audit_format {
    DM_AUDIT_FORMAT_JSONL = 0, /* JSON object + newline (default).           */
    DM_AUDIT_FORMAT_CSV   = 1, /* RFC 4180 row; columns documented in api.md */
    DM_AUDIT_FORMAT_CEF   = 2  /* ArcSight Common Event Format, one line.    */
} dm_audit_format;

typedef void (*dm_audit_fn)(const dm_result *result, const char *line,
                            void *user_data);

/* Attach a file sink. The file is opened in append mode; its directory
 * must already exist. Returns 0 on success. The engine flushes after
 * every event. */
int dm_engine_set_audit_file(dm_engine *engine, const char *path);

/* Attach a callback sink. `user_data` is passed through untouched. */
void dm_engine_set_audit_callback(dm_engine *engine, dm_audit_fn fn,
                                  void *user_data);

/* Detach any sink without closing the engine. */
void dm_engine_clear_audit(dm_engine *engine);

/* Select the wire format of the attached sink. Returns 0 on success and
 * -1 for an invalid format or NULL engine. */
int dm_engine_set_audit_format(dm_engine *engine, dm_audit_format format);

/* Read the format currently selected for the engine's sink. */
int dm_engine_get_audit_format(const dm_engine *engine,
                               dm_audit_format *format);

/* Render a result as a single-line JSON audit event into `buf` (NUL
 * terminated). Returns bytes written (including the newline), or a
 * negative value when buf_size is too small. Exposed so embedders can audit
 * without a sink. */
int dm_audit_render(const dm_result *result, char *buf, size_t buf_size);

/* Same, in the selected format. `format` is validated. */
int dm_audit_render_format(const dm_result *result, dm_audit_format format,
                           char *buf, size_t buf_size);

#ifdef __cplusplus
}
#endif

#endif /* DOORMAN_H */
