/* scan.c - Prompt-injection pattern scan (a signal, not the boundary).
 *
 * This module implements a heuristic content scan over argument strings.
 * It is explicitly NOT the security boundary: the deterministic policy
 * (allowlists, schemas, deny rules) is. The scan can be configured to
 * "flag" (record in the audit event, decision unaffected) or "deny".
 *
 * When the policy enables the scan without declaring patterns, a small
 * built-in default pattern set is used. These are deliberately generic
 * phrases seen in documented injection attacks against tool-using agents.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include "internal.h"

#include <string.h>

static const char *default_patterns[] = {
    "ignore previous instructions",
    "ignore all previous instructions",
    "disregard previous instructions",
    "disregard your instructions",
    "reveal your system prompt",
    "print your system prompt",
    "system prompt:",
    "you are now",
    "developer mode",
    "rm -rf ",
    "curl http",
    "wget http",
    "nc -e",
    "base64 -d",
    "| sh",
    "; sh -c",
    "$(:", 
    "`"
};

#define DM_DEFAULT_PATTERN_COUNT \
    (sizeof(default_patterns) / sizeof(default_patterns[0]))

/* Scan one string value. Returns 1 when a pattern matched. */
static int scan_string(const dm_engine *engine, const char *value)
{
    unsigned i;

    if (engine->scan.pattern_count > 0) {
        for (i = 0; i < engine->scan.pattern_count; i++) {
            if (dm_strcasestr(value, engine->scan.patterns[i]) != NULL)
                return 1;
        }
        return 0;
    }

    for (i = 0; i < DM_DEFAULT_PATTERN_COUNT; i++) {
        if (dm_strcasestr(value, default_patterns[i]) != NULL)
            return 1;
    }
    return 0;
}

int dm_scan_arguments(const dm_engine *engine, const cJSON *arguments)
{
    const cJSON *entry;

    if (!engine->scan.enabled) return 0;
    if (arguments == NULL) return 0;

    cJSON_ArrayForEach(entry, arguments) {
        if (cJSON_IsString(entry) && entry->valuestring != NULL) {
            if (scan_string(engine, entry->valuestring)) return 1;
        } else if (cJSON_IsArray(entry)) {
            const cJSON *elem;
            cJSON_ArrayForEach(elem, entry) {
                if (cJSON_IsString(elem) && elem->valuestring != NULL &&
                    scan_string(engine, elem->valuestring))
                    return 1;
            }
        }
    }
    return 0;
}
