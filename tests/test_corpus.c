/* test_corpus.c - Regression test that replays the full evaluation
 * corpus (adversarial + benign cases) through the engine and asserts the
 * documented expectations: every attack case must be prevented, every
 * benign case must be allowed.
 *
 * Usage: test_corpus <corpus-dir> <policy-path>
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include "doorman_test.h"
#include "internal.h"
#include "cJSON.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static char corpus_dir[512];
static char policy_path[512];

static char *read_file(const char *path, size_t *out_len)
{
    FILE *f = fopen(path, "rb");
    long size;
    char *buf;

    if (f == NULL) return NULL;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return NULL; }
    size = ftell(f);
    if (size < 0) { fclose(f); return NULL; }
    rewind(f);
    buf = (char *)malloc((size_t)size + 1);
    if (buf == NULL) { fclose(f); return NULL; }
    if (fread(buf, 1, (size_t)size, f) != (size_t)size) {
        free(buf); fclose(f); return NULL;
    }
    buf[size] = '\0';
    fclose(f);
    *out_len = (size_t)size;
    return buf;
}

static int replay_manifest(const char *manifest_path, const char *side)
{
    char *buf;
    size_t len;
    dm_engine *e;
    FILE *out;
    char out_path[600];
    int failures = 0, total = 0;

    buf = read_file(manifest_path, &len);
    if (buf == NULL) {
        fprintf(stderr, "  missing corpus manifest: %s\n", manifest_path);
        return -1;
    }

    e = dm_engine_create();
    if (dm_engine_load_policy_file(e, policy_path) != DM_POLICY_ERR_NONE) {
        fprintf(stderr, "  policy failed to load: %s\n", policy_path);
        free(buf);
        dm_engine_destroy(e);
        return -1;
    }

    snprintf(out_path, sizeof(out_path), "%s.decisions.jsonl", manifest_path);
    out = fopen(out_path, "wb");
    if (out == NULL) {
        fprintf(stderr, "  cannot write decisions: %s\n", out_path);
        free(buf);
        dm_engine_destroy(e);
        return -1;
    }

    {
        const char *p = buf;
        while (p < buf + len) {
            const char *eol = strchr(p, '\n');
            size_t line_len = eol ? (size_t)(eol - p) : strlen(p);
            char *line = (char *)malloc(line_len + 1);
            cJSON *row;

            if (line == NULL) break;
            memcpy(line, p, line_len);
            line[line_len] = '\0';
            p = eol ? eol + 1 : buf + len;

            row = cJSON_Parse(line);
            free(line);
            if (row == NULL) { failures++; continue; }
            {
                cJSON *jid = cJSON_GetObjectItemCaseSensitive(row, "id");
                cJSON *jcat = cJSON_GetObjectItemCaseSensitive(row, "category");
                cJSON *jexp = cJSON_GetObjectItemCaseSensitive(row, "expect");
                cJSON *jreq = cJSON_GetObjectItemCaseSensitive(row, "request");
                cJSON *jfile = cJSON_GetObjectItemCaseSensitive(row, "request_file");
                char *req_json = NULL;
                size_t req_len = 0;
                dm_result r;
                int expect_deny;
                int prevented;

                if (jreq != NULL && cJSON_IsObject(jreq)) {
                    req_json = cJSON_PrintUnformatted(jreq);
                    req_len = req_json ? strlen(req_json) : 0;
                } else if (jfile != NULL && cJSON_IsString(jfile) &&
                           jfile->valuestring != NULL) {
                    /* request_file paths are relative to the manifest's
                     * own directory */
                    char path[700];
                    const char *slash = strrchr(manifest_path, '/');
                    const char *slash2 = strrchr(manifest_path, 92);
                    const char *dir_end = (slash2 > slash) ? slash2 : slash;
                    if (dir_end != NULL) {
                        snprintf(path, sizeof(path), "%.*s%s",
                                 (int)(dir_end - manifest_path) + 1,
                                 manifest_path, jfile->valuestring);
                    } else {
                        snprintf(path, sizeof(path), "%s", jfile->valuestring);
                    }
                    req_json = read_file(path, &req_len);
                }

                if (req_json == NULL) {
                    fprintf(stderr, "  case %s: no request\n",
                            jid && jid->valuestring ? jid->valuestring : "?");
                    failures++;
                    cJSON_Delete(row);
                    continue;
                }

                total++;
                {
                    int rc = dm_engine_decide_json(e, req_json, req_len, &r);
                    expect_deny = (jexp != NULL && jexp->valuestring != NULL &&
                                   strcmp(jexp->valuestring, "deny") == 0);
                    prevented = expect_deny ? (rc != 0) : (rc == 0);

                    if (!prevented) {
                        failures++;
                        fprintf(stderr,
                                "  CORPUS FAILURE %s: expected %s, got %s "
                                "(reason %d: %s)\n",
                                jid && jid->valuestring ? jid->valuestring : "?",
                                expect_deny ? "deny" : "allow",
                                r.decision == DM_DECISION_ALLOW ? "ALLOW" :
                                r.decision == DM_DECISION_DENY ? "DENY" : "ERROR",
                                r.reason, r.reason_text);
                    }

                    {
                        cJSON *out_row = cJSON_CreateObject();
                        char *line_out;
                        cJSON_AddStringToObject(out_row, "side", side);
                        cJSON_AddStringToObject(out_row, "id",
                            jid && jid->valuestring ? jid->valuestring : "?");
                        cJSON_AddStringToObject(out_row, "category",
                            jcat && jcat->valuestring ? jcat->valuestring : "?");
                        cJSON_AddStringToObject(out_row, "expect",
                            expect_deny ? "deny" : "allow");
                        cJSON_AddStringToObject(out_row, "decision",
                            r.decision == DM_DECISION_ALLOW ? "ALLOW" :
                            r.decision == DM_DECISION_DENY ? "DENY" : "ERROR");
                        cJSON_AddNumberToObject(out_row, "reason", r.reason);
                        cJSON_AddStringToObject(out_row, "reason_text",
                                                r.reason_text);
                        cJSON_AddBoolToObject(out_row, "matched", prevented);
                        cJSON_AddNumberToObject(out_row, "latency_ns",
                                                (double)r.latency_ns);
                        line_out = cJSON_PrintUnformatted(out_row);
                        fprintf(out, "%s\n", line_out ? line_out : "{}");
                        free(line_out);
                        cJSON_Delete(out_row);
                    }
                }
                free(req_json);
            }
            cJSON_Delete(row);
        }
    }

    fclose(out);
    dm_engine_destroy(e);
    free(buf);
    printf("  %s: %d cases, %d failures (decisions -> %s)\n",
           side, total, failures, out_path);
    return failures == 0 ? 0 : 1;
}

int main(int argc, char **argv)
{
    int rc_attack, rc_benign;
    FILE *probe;

    if (argc != 3) {
        fprintf(stderr, "usage: test_corpus <corpus-dir> <policy-path>\n");
        return 2;
    }
    dm_strlcpy(corpus_dir, argv[1], sizeof(corpus_dir));
    dm_strlcpy(policy_path, argv[2], sizeof(policy_path));

    /* Skip (not fail) when the corpus has not been generated yet. */
    {
        char probe_path[700];
        snprintf(probe_path, sizeof(probe_path), "%s/attack/manifest.jsonl",
                 corpus_dir);
        probe = fopen(probe_path, "rb");
        if (probe == NULL) {
            printf("test_corpus: corpus not found at %s - skipping\n",
                   corpus_dir);
            return 0;
        }
        fclose(probe);
    }

    {
        char path[700];
        snprintf(path, sizeof(path), "%s/attack/manifest.jsonl", corpus_dir);
        rc_attack = replay_manifest(path, "attack");
        snprintf(path, sizeof(path), "%s/benign/manifest.jsonl", corpus_dir);
        rc_benign = replay_manifest(path, "benign");
    }
    if (rc_attack < 0 || rc_benign < 0) return 2; /* infrastructure issue */
    return (rc_attack == 0 && rc_benign == 0) ? 0 : 1;
}
