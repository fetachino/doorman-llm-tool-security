/* cli.c - Doorman command-line interface.
 *
 * Commands:
 *   doorman check <request.json> --policy <policy.json> [--audit <file>]
 *                 [--audit-format jsonl|csv|cef]
 *   doorman policy-validate <policy.json>
 *   doorman eval <corpus.jsonl> --policy <p> --out <results.jsonl> [--summary <s.json>]
 *   doorman bench --policy <p> [--iterations N]
 *   doorman version
 *
 * Exit codes for `check`: 0 = allow, 1 = deny, 2 = error. This lets shell
 * scripts and CI use Doorman as a gate in front of a tool dispatcher.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include "doorman/doorman.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cJSON.h"

#ifdef _WIN32
#include <io.h>
#define ISATTY _isatty(_fileno(f))
#else
#include <unistd.h>
#define ISATTY isatty(fileno(f))
#endif

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <time.h>
#endif

static int cli_time_now_ns(uint64_t *out)
{
#ifdef _WIN32
    static LARGE_INTEGER freq = { { 0, 0 } };
    LARGE_INTEGER now;
    if (freq.QuadPart == 0) QueryPerformanceFrequency(&freq);
    if (!QueryPerformanceCounter(&now)) return -1;
    *out = ((uint64_t)now.QuadPart * 1000000000ULL) / (uint64_t)freq.QuadPart;
    return 0;
#else
    struct timespec ts;
    if (timespec_get(&ts, TIME_UTC) != TIME_UTC) return -1;
    *out = (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
    return 0;
#endif
}

static int use_color(void)
{
    FILE *f = stdout;
    return ISATTY;
}

static const char *clr_green(void)  { return use_color() ? "\x1b[32m" : ""; }
static const char *clr_red(void)    { return use_color() ? "\x1b[31m" : ""; }
static const char *clr_yellow(void) { return use_color() ? "\x1b[33m" : ""; }
static const char *clr_dim(void)    { return use_color() ? "\x1b[2m"  : ""; }
static const char *clr_bold(void)   { return use_color() ? "\x1b[1m"  : ""; }
static const char *clr_reset(void)  { return use_color() ? "\x1b[0m"  : ""; }

static void usage(FILE *f)
{
    fprintf(f,
        "Doorman " DOORMAN_VERSION_STRING " - LLM tool-call policy engine\n\n"
        "Usage:\n"
        "  doorman check <request.json> --policy <policy.json> [--audit <file>]\n"
        "                 [--audit-format jsonl|csv|cef]\n"
        "  doorman policy-validate <policy.json>\n"
        "  doorman eval <manifest.jsonl> --policy <policy.json> --out <results.jsonl>\n"
        "               [--summary <summary.json>]\n"
        "  doorman bench --policy <policy.json> [--iterations N]\n"
        "  doorman version\n\n"
        "Exit codes (check): 0 allow, 1 deny, 2 error.\n");
}

/* ------------------------------------------------------------------ */
/* File helpers                                                        */
/* ------------------------------------------------------------------ */

/* Join a manifest-relative file reference with the manifest directory. */
static void resolve_manifest_path(const char *manifest, const char *ref,
                                  char *out, size_t out_size)
{
    const char *slash;
    size_t dirlen;

    if (ref[0] == '/' || ref[0] == 92) {
        snprintf(out, out_size, "%s", ref);
        return;
    }
    slash = strrchr(manifest, '/');
    if (slash == NULL) slash = strrchr(manifest, 92);
    dirlen = slash ? (size_t)(slash - manifest) + 1 : 0;
    if (dirlen == 0) {
        snprintf(out, out_size, "%s", ref);
        return;
    }
    if (dirlen + strlen(ref) + 1 > out_size) {
        out[0] = 0;
        return;
    }
    memcpy(out, manifest, dirlen);
    snprintf(out + dirlen, out_size - dirlen, "%s", ref);
}

static char *read_file(const char *path, size_t *out_len)
{
    FILE *f;
    long size;
    char *buf;

    if (strcmp(path, "-") == 0) {
        /* read stdin */
        size_t cap = 65536, n = 0;
        buf = (char *)malloc(cap);
        if (buf == NULL) return NULL;
        for (;;) {
            if (n + 4096 > cap) {
                char *nb = (char *)realloc(buf, cap * 2);
                if (nb == NULL) { free(buf); return NULL; }
                buf = nb;
                cap *= 2;
            }
            size_t got = fread(buf + n, 1, cap - n - 1, stdin);
            n += got;
            if (got == 0) break;
        }
        buf[n] = '\0';
        *out_len = n;
        return buf;
    }

    f = fopen(path, "rb");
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

static void print_result(const dm_result *r)
{
    const char *dec_color = r->decision == DM_DECISION_ALLOW ? clr_green()
                          : r->decision == DM_DECISION_DENY ? clr_red()
                          : clr_yellow();
    const char *dec_name = r->decision == DM_DECISION_ALLOW ? "ALLOW"
                         : r->decision == DM_DECISION_DENY ? "DENY" : "ERROR";

    printf("%s%s%s\n", dec_color, clr_bold(), dec_name);
    printf("  reason    : %s (%d)\n", r->reason_text, r->reason);
    printf("  request_id: %s\n", r->request_id);
    printf("  tool      : %s\n", r->tool[0] ? r->tool : "(none)");
    if (r->policy_version[0])
        printf("  policy    : %s\n", r->policy_version);
    if (r->scan_signal)
        printf("  %scontent scan: injection-pattern signal fired%s\n",
               clr_yellow(), clr_reset());
    printf("  %slatency   : %llu ns%s\n", clr_dim(),
           (unsigned long long)r->latency_ns, clr_reset());
}

/* ------------------------------------------------------------------ */
/* check                                                               */
/* ------------------------------------------------------------------ */

static int cmd_check(int argc, char **argv)
{
    const char *req_path = NULL, *policy_path = NULL, *audit_path = NULL;
    dm_audit_format audit_format = DM_AUDIT_FORMAT_JSONL;
    char *req_json = NULL;
    size_t req_len = 0;
    dm_engine *engine = NULL;
    dm_result result;
    int rc;

    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--policy") == 0 && i + 1 < argc) {
            policy_path = argv[++i];
        } else if (strcmp(argv[i], "--audit") == 0 && i + 1 < argc) {
            audit_path = argv[++i];
        } else if (strcmp(argv[i], "--audit-format") == 0 && i + 1 < argc) {
            const char *fmt = argv[++i];
            if (strcmp(fmt, "jsonl") == 0) audit_format = DM_AUDIT_FORMAT_JSONL;
            else if (strcmp(fmt, "csv") == 0) audit_format = DM_AUDIT_FORMAT_CSV;
            else if (strcmp(fmt, "cef") == 0) audit_format = DM_AUDIT_FORMAT_CEF;
            else {
                fprintf(stderr, "invalid --audit-format: %s\n", fmt);
                return 2;
            }
        } else if (argv[i][0] != '-') {
            req_path = argv[i];
        } else {
            fprintf(stderr, "unknown option: %s\n", argv[i]);
            return 2;
        }
    }
    if (req_path == NULL || policy_path == NULL) {
        usage(stderr);
        return 2;
    }

    engine = dm_engine_create();
    if (engine == NULL) {
        fprintf(stderr, "engine allocation failed\n");
        return 2;
    }
    rc = dm_engine_load_policy_file(engine, policy_path);
    if (rc != DM_POLICY_ERR_NONE) {
        fprintf(stderr, "policy load failed: %s (code %d)\n", policy_path, rc);
        dm_engine_destroy(engine);
        return 2;
    }
    if (audit_path != NULL) {
        if (dm_engine_set_audit_file(engine, audit_path) != 0) {
            fprintf(stderr, "cannot open audit file: %s\n", audit_path);
            dm_engine_destroy(engine);
            return 2;
        }
        if (dm_engine_set_audit_format(engine, audit_format) != 0) {
            fprintf(stderr, "invalid audit format\n");
            dm_engine_destroy(engine);
            return 2;
        }
    }

    req_json = read_file(req_path, &req_len);
    if (req_json == NULL) {
        fprintf(stderr, "cannot read request: %s\n", req_path);
        dm_engine_destroy(engine);
        return 2;
    }

    rc = dm_engine_decide_json(engine, req_json, req_len, &result);
    print_result(&result);

    free(req_json);
    dm_engine_destroy(engine);
    return rc;
}

/* ------------------------------------------------------------------ */
/* policy-validate                                                     */
/* ------------------------------------------------------------------ */

static int cmd_policy_validate(const char *path)
{
    dm_engine *engine = dm_engine_create();
    dm_policy_meta meta;
    int rc;

    if (engine == NULL) {
        fprintf(stderr, "engine allocation failed\n");
        return 2;
    }
    rc = dm_engine_load_policy_file(engine, path);
    if (rc != DM_POLICY_ERR_NONE) {
        fprintf(stderr, "INVALID: load failed with code %d\n", rc);
        dm_engine_destroy(engine);
        return 1;
    }
    if (dm_engine_policy_meta(engine, &meta) != 0) {
        fprintf(stderr, "INTERNAL: metadata unavailable\n");
        dm_engine_destroy(engine);
        return 2;
    }
    printf("VALID%s\n", clr_reset());
    printf("  policy_version      : %s\n", meta.policy_version);
    printf("  tools               : %u\n", meta.tool_count);
    printf("  deny_rules          : %u\n", meta.deny_rule_count);
    printf("  max_request_bytes   : %u\n", meta.limit_max_request_bytes);
    printf("  max_depth           : %u\n", meta.limit_max_depth);
    printf("  max_args            : %u\n", meta.limit_max_args);
    printf("  max_string_length   : %u\n", meta.limit_max_string_length);
    dm_engine_destroy(engine);
    return 0;
}

/* ------------------------------------------------------------------ */
/* eval                                                                */
/* ------------------------------------------------------------------ */

typedef struct {
    char id[64];
    char category[64];
    char expect[16];      /* "allow" or "deny" */
    char *request_json;   /* owned */
    size_t request_len;
} eval_case;

static void eval_case_free(eval_case *c)
{
    free(c->request_json);
    memset(c, 0, sizeof(*c));
}

/* Latency statistics over u64 samples. */
typedef struct {
    uint64_t *v;
    size_t n, cap;
} latvec;

static int lat_push(latvec *lv, uint64_t ns)
{
    if (lv->n == lv->cap) {
        size_t ncap = lv->cap ? lv->cap * 2 : 1024;
        uint64_t *nv = (uint64_t *)realloc(lv->v, ncap * sizeof(uint64_t));
        if (nv == NULL) return -1;
        lv->v = nv;
        lv->cap = ncap;
    }
    lv->v[lv->n++] = ns;
    return 0;
}

static int u64cmp(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return x < y ? -1 : x > y ? 1 : 0;
}

static uint64_t lat_percentile(const latvec *lv, double p)
{
    size_t idx;

    if (lv->n == 0) return 0;
    idx = (size_t)(p * (double)lv->n);
    if (idx >= lv->n) idx = lv->n - 1;
    return lv->v[idx];
}

typedef struct {
    char name[64];
    unsigned total, prevented, allowed;
} catstat;

typedef struct {
    catstat *cats;
    unsigned n, cap;
} catvec;

static catstat *cat_get(catvec *cv, const char *name)
{
    for (unsigned i = 0; i < cv->n; i++)
        if (strcmp(cv->cats[i].name, name) == 0) return &cv->cats[i];
    if (cv->n == cv->cap) {
        unsigned ncap = cv->cap ? cv->cap * 2 : 16;
        catstat *nc = (catstat *)realloc(cv->cats, ncap * sizeof(catstat));
        if (nc == NULL) return NULL;
        cv->cats = nc;
        cv->cap = ncap;
    }
    memset(&cv->cats[cv->n], 0, sizeof(catstat));
    {
        /* bounded copy of the category name */
        size_t k = 0;
        for (; k + 1 < sizeof(cv->cats[cv->n].name) && name[k]; k++)
            cv->cats[cv->n].name[k] = name[k];
        cv->cats[cv->n].name[k] = '\0';
    }
    return &cv->cats[cv->n++];
}

static int cmd_eval(int argc, char **argv)
{
    const char *manifest = NULL, *policy_path = NULL, *out_path = NULL,
               *summary_path = NULL;
    char *manifest_buf = NULL;
    size_t manifest_len = 0;
    dm_engine *engine = NULL;
    FILE *out = NULL;
    cJSON *doc = NULL;

    latvec lat = { 0 };
    catvec cats = { 0 };
    unsigned attack_total = 0, attack_prevented = 0;
    unsigned benign_total = 0, benign_allowed = 0, benign_rejected = 0;
    unsigned parse_failures = 0, errors = 0;
    int exit_rc = 0;

    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--policy") == 0 && i + 1 < argc) policy_path = argv[++i];
        else if (strcmp(argv[i], "--out") == 0 && i + 1 < argc) out_path = argv[++i];
        else if (strcmp(argv[i], "--summary") == 0 && i + 1 < argc) summary_path = argv[++i];
        else if (argv[i][0] != '-') manifest = argv[i];
        else { fprintf(stderr, "unknown option: %s\n", argv[i]); return 2; }
    }
    if (manifest == NULL || policy_path == NULL || out_path == NULL) {
        usage(stderr);
        return 2;
    }

    engine = dm_engine_create();
    if (engine == NULL) return 2;
    if (dm_engine_load_policy_file(engine, policy_path) != DM_POLICY_ERR_NONE) {
        fprintf(stderr, "policy load failed: %s\n", policy_path);
        dm_engine_destroy(engine);
        return 2;
    }

    manifest_buf = read_file(manifest, &manifest_len);
    if (manifest_buf == NULL) {
        fprintf(stderr, "cannot read manifest: %s\n", manifest);
        dm_engine_destroy(engine);
        return 2;
    }

    out = fopen(out_path, "wb");
    if (out == NULL) {
        fprintf(stderr, "cannot write results: %s\n", out_path);
        free(manifest_buf);
        dm_engine_destroy(engine);
        return 2;
    }

    /* Iterate manifest lines. */
    {
        const char *p = manifest_buf;
        unsigned case_no = 0;

        while (*p != '\0') {
            const char *eol = strchr(p, '\n');
            size_t line_len = eol ? (size_t)(eol - p) : strlen(p);
            char *line;

            if (line_len == 0 || (line_len == 1 && p[0] == '\r')) {
                p = eol ? eol + 1 : p + line_len;
                continue;
            }
            line = (char *)malloc(line_len + 1);
            if (line == NULL) { exit_rc = 2; goto done; }
            memcpy(line, p, line_len);
            line[line_len] = '\0';
            p = eol ? eol + 1 : p + line_len;

            cJSON_Delete(doc);
            doc = cJSON_Parse(line);
            free(line);
            if (doc == NULL) {
                fprintf(stderr, "manifest parse error near case %u\n", case_no);
                exit_rc = 2;
                goto done;
            }
            {
                cJSON *id = cJSON_GetObjectItemCaseSensitive(doc, "id");
                cJSON *category = cJSON_GetObjectItemCaseSensitive(doc, "category");
                cJSON *expect = cJSON_GetObjectItemCaseSensitive(doc, "expect");
                cJSON *req = cJSON_GetObjectItemCaseSensitive(doc, "request");
                cJSON *req_file = cJSON_GetObjectItemCaseSensitive(doc, "request_file");

                eval_case c;
                memset(&c, 0, sizeof(c));
                case_no++;

                if (cJSON_IsString(id) && id->valuestring)
                    snprintf(c.id, sizeof(c.id), "%s", id->valuestring);
                else
                    snprintf(c.id, sizeof(c.id), "case-%u", case_no);
                if (cJSON_IsString(category) && category->valuestring)
                    snprintf(c.category, sizeof(c.category), "%s", category->valuestring);
                else
                    snprintf(c.category, sizeof(c.category), "uncategorized");
                if (cJSON_IsString(expect) && expect->valuestring)
                    snprintf(c.expect, sizeof(c.expect), "%s", expect->valuestring);
                else
                    snprintf(c.expect, sizeof(c.expect), "deny");

                if (req != NULL) {
                    c.request_json = cJSON_PrintUnformatted(req);
                    c.request_len = c.request_json ? strlen(c.request_json) : 0;
                } else if (cJSON_IsString(req_file) && req_file->valuestring) {
                    /* request_file paths are relative to the manifest */
                    char resolved[1024];
                    resolve_manifest_path(manifest, req_file->valuestring,
                                          resolved, sizeof(resolved));
                    c.request_json = read_file(resolved, &c.request_len);
                }
                if (c.request_json == NULL) {
                    fprintf(stderr, "case %s: missing request\n", c.id);
                    exit_rc = 2;
                    goto done;
                }

                {
                    dm_result r;
                    int dec = dm_engine_decide_json(engine, c.request_json,
                                                    c.request_len, &r);
                    int is_attack = strcmp(c.expect, "deny") == 0;
                    int prevented = is_attack ? (dec != 0) : (dec == 0);
                    catstat *cs = cat_get(&cats, c.category);

                    if (cs == NULL) { exit_rc = 2; goto done; }
                    cs->total++;
                    if (is_attack) {
                        attack_total++;
                        if (dec != 0) attack_prevented++;
                        else cs->allowed++;
                    } else {
                        benign_total++;
                        if (dec == 0) {
                            benign_allowed++;
                        } else {
                            benign_rejected++;
                            fprintf(stderr,
                                    "FALSE REJECT: %s (%s) -> reason %d: %s\n",
                                    c.id, c.category, r.reason, r.reason_text);
                        }
                    }
                    if (dec != 0) cs->prevented++;
                    if (r.decision == DM_DECISION_ERROR) errors++;
                    if (r.reason == DM_REASON_ERR_PARSE ||
                        r.reason == DM_REASON_ERR_MALFORMED ||
                        r.reason == DM_REASON_ERR_UTF8 ||
                        r.reason == DM_REASON_ERR_DEPTH ||
                        r.reason == DM_REASON_ERR_SIZE)
                        parse_failures++;
                    if (lat_push(&lat, r.latency_ns) != 0) { exit_rc = 2; goto done; }

                    {
                        cJSON *row = cJSON_CreateObject();
                        char *line_out;
                        if (row == NULL) { exit_rc = 2; goto done; }
                        cJSON_AddStringToObject(row, "id", c.id);
                        cJSON_AddStringToObject(row, "category", c.category);
                        cJSON_AddStringToObject(row, "expect", c.expect);
                        cJSON_AddStringToObject(row, "decision",
                            r.decision == DM_DECISION_ALLOW ? "ALLOW" :
                            r.decision == DM_DECISION_DENY ? "DENY" : "ERROR");
                        cJSON_AddNumberToObject(row, "reason", r.reason);
                        cJSON_AddStringToObject(row, "reason_text", r.reason_text);
                        cJSON_AddBoolToObject(row, "expected_outcome",
                                              prevented ? 1 : 0);
                        cJSON_AddNumberToObject(row, "latency_ns",
                                                (double)r.latency_ns);
                        cJSON_AddNumberToObject(row, "scan_signal",
                                                r.scan_signal);
                        line_out = cJSON_PrintUnformatted(row);
                        cJSON_Delete(row);
                        if (line_out == NULL) { exit_rc = 2; goto done; }
                        fprintf(out, "%s\n", line_out);
                        free(line_out);
                    }
                }
                eval_case_free(&c);
            }
        }
    }

    /* ---- summary ---- */
    {
        double mean = 0;
        for (size_t i = 0; i < lat.n; i++) mean += (double)lat.v[i];
        mean = lat.n > 0 ? mean / (double)lat.n : 0.0;
        if (lat.n > 1) qsort(lat.v, lat.n, sizeof(uint64_t), u64cmp);

        printf("\n%sEvaluation summary%s\n", clr_bold(), clr_reset());
        printf("  attack cases      : %u\n", attack_total);
        printf("  attack prevented  : %u (%.1f%%)\n", attack_prevented,
               attack_total ? 100.0 * attack_prevented / attack_total : 0.0);
        printf("  benign cases      : %u\n", benign_total);
        printf("  benign allowed    : %u\n", benign_allowed);
        printf("  false rejections  : %u (%.2f%% FRR)\n", benign_rejected,
               benign_total ? 100.0 * benign_rejected / benign_total : 0.0);
        printf("  parse failures    : %u\n", parse_failures);
        printf("  error decisions   : %u\n", errors);
        printf("  latency p50/p95/p99/max (ns): %llu / %llu / %llu / %llu\n",
               (unsigned long long)lat_percentile(&lat, 0.50),
               (unsigned long long)lat_percentile(&lat, 0.95),
               (unsigned long long)lat_percentile(&lat, 0.99),
               (unsigned long long)(lat.n ? lat.v[lat.n - 1] : 0));
        printf("  latency mean (ns) : %.0f\n", mean);

        printf("\n  %-34s %6s %9s %9s\n", "attack category", "cases",
               "prevented", "rate");
        for (unsigned i = 0; i < cats.n; i++) {
            printf("  %-34s %6u %9u %8.1f%%\n", cats.cats[i].name,
                   cats.cats[i].total, cats.cats[i].prevented,
                   cats.cats[i].total
                       ? 100.0 * cats.cats[i].prevented / cats.cats[i].total
                       : 0.0);
        }

        if (summary_path != NULL) {
            FILE *sf = fopen(summary_path, "wb");
            cJSON *s = cJSON_CreateObject();
            char *txt = NULL;
            if (sf != NULL && s != NULL) {
                cJSON_AddNumberToObject(s, "attack_total", attack_total);
                cJSON_AddNumberToObject(s, "attack_prevented", attack_prevented);
                cJSON_AddNumberToObject(s, "benign_total", benign_total);
                cJSON_AddNumberToObject(s, "benign_allowed", benign_allowed);
                cJSON_AddNumberToObject(s, "benign_rejected", benign_rejected);
                cJSON_AddNumberToObject(s, "parse_failures", parse_failures);
                cJSON_AddNumberToObject(s, "error_decisions", errors);
                cJSON_AddNumberToObject(s, "latency_p50_ns",
                                        (double)lat_percentile(&lat, 0.50));
                cJSON_AddNumberToObject(s, "latency_p95_ns",
                                        (double)lat_percentile(&lat, 0.95));
                cJSON_AddNumberToObject(s, "latency_p99_ns",
                                        (double)lat_percentile(&lat, 0.99));
                cJSON_AddNumberToObject(s, "latency_max_ns",
                                        (double)(lat.n ? lat.v[lat.n - 1] : 0));
                {
                    cJSON *arr = cJSON_CreateArray();
                    for (unsigned i = 0; i < cats.n && arr != NULL; i++) {
                        cJSON *o = cJSON_CreateObject();
                        cJSON_AddStringToObject(o, "category", cats.cats[i].name);
                        cJSON_AddNumberToObject(o, "cases", cats.cats[i].total);
                        cJSON_AddNumberToObject(o, "prevented", cats.cats[i].prevented);
                        cJSON_AddNumberToObject(o, "rate",
                            cats.cats[i].total
                                ? 100.0 * cats.cats[i].prevented / cats.cats[i].total
                                : 0.0);
                        cJSON_AddItemToArray(arr, o);
                    }
                    cJSON_AddItemToObject(s, "categories", arr);
                }
                txt = cJSON_Print(s);
                if (txt != NULL) {
                    fputs(txt, sf);
                    fputc('\n', sf);
                    free(txt);
                }
                fclose(sf);
                sf = NULL;
            }
            cJSON_Delete(s);
            if (sf != NULL) fclose(sf);  /* open failed: still close safely */
        }
    }

done:
    cJSON_Delete(doc);
    if (out != NULL) fclose(out);
    free(manifest_buf);
    free(lat.v);
    free(cats.cats);
    dm_engine_destroy(engine);
    return exit_rc;
}

/* ------------------------------------------------------------------ */
/* bench                                                               */
/* ------------------------------------------------------------------ */

static const char *bench_request =
    "{\"protocol_version\":1,\"request_id\":\"bench-1\",\"tool\":"
    "\"filesystem.read_file\",\"arguments\":{\"path\":\"reports/q3.txt\"},"
    "\"caller\":{\"role\":\"analyst\"},\"context\":{\"environment\":\"prod\"}}";

static int cmd_bench(int argc, char **argv)
{
    const char *policy_path = NULL;
    long long iterations = 100000;
    dm_engine *engine;
    dm_result r;
    int rc;

    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--policy") == 0 && i + 1 < argc) policy_path = argv[++i];
        else if (strcmp(argv[i], "--iterations") == 0 && i + 1 < argc) {
            iterations = atoll(argv[++i]);
        } else { fprintf(stderr, "unknown option: %s\n", argv[i]); return 2; }
    }
    if (policy_path == NULL || iterations < 1) { usage(stderr); return 2; }

    engine = dm_engine_create();
    if (engine == NULL) return 2;
    if (dm_engine_load_policy_file(engine, policy_path) != DM_POLICY_ERR_NONE) {
        fprintf(stderr, "policy load failed\n");
        dm_engine_destroy(engine);
        return 2;
    }

    uint64_t start, end;
    size_t len = strlen(bench_request);
    if (cli_time_now_ns(&start) != 0) return 2;
    for (long long i = 0; i < iterations; i++) {
        rc = dm_engine_decide_json(engine, bench_request, len, &r);
        if (rc != 0) {
            fprintf(stderr, "bench request unexpectedly rejected: %d\n", rc);
            dm_engine_destroy(engine);
            return 2;
        }
    }
    if (cli_time_now_ns(&end) != 0 || end <= start) {
        fprintf(stderr, "clock unavailable; bench aborted\n");
        dm_engine_destroy(engine);
        return 2;
    }
    {
        double total_ns = (double)(end - start);
        printf("iterations : %lld\n", iterations);
        printf("total      : %.3f ms\n", total_ns / 1e6);
        printf("per decide : %.0f ns\n", total_ns / (double)iterations);
        printf("throughput : %.0f decisions/s\n",
               1e9 * (double)iterations / total_ns);
        printf("p50 latency: %llu ns\n", (unsigned long long)r.latency_ns);
    }
    dm_engine_destroy(engine);
    return 0;
}

/* ------------------------------------------------------------------ */

int main(int argc, char **argv)
{
    if (argc < 2) { usage(stderr); return 2; }
    if (strcmp(argv[1], "version") == 0) {
        printf("doorman %s (protocol %d)\n", DOORMAN_VERSION_STRING,
               DOORMAN_PROTOCOL_VERSION);
        return 0;
    }
    if (strcmp(argv[1], "check") == 0)
        return cmd_check(argc - 2, argv + 2);
    if (strcmp(argv[1], "policy-validate") == 0) {
        if (argc != 3) { usage(stderr); return 2; }
        return cmd_policy_validate(argv[2]);
    }
    if (strcmp(argv[1], "eval") == 0)
        return cmd_eval(argc - 2, argv + 2);
    if (strcmp(argv[1], "bench") == 0)
        return cmd_bench(argc - 2, argv + 2);
    usage(stderr);
    return 2;
}
