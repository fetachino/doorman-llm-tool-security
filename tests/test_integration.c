/* test_integration.c - Drives the shipped CLI binary end to end:
 * policy validation, allow/deny/error decisions, exit codes, and the
 * audit file produced by the engine.
 *
 * Usage: test_integration <cli-path> <policy-path> <requests-dir>
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include "doorman_test.h"
#include "internal.h"
#include "cJSON.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <direct.h>
#include <io.h>
#define DM_POPEN _popen
#define DM_PCLOSE _pclose
#define DM_MKDIR(path) _mkdir(path)
#define DM_UNLINK(path) _unlink(path)
#else
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#define DM_POPEN popen
#define DM_PCLOSE pclose
#define DM_MKDIR(path) mkdir((path), 0700)
#define DM_UNLINK(path) unlink(path)
#endif

static char policy_path[512];
static char requests_dir[512];
static char cli_path[512];
static char tmpdir[512];

/* Runs the CLI; returns exit code and captures stdout. */
static int run_cli(char *out, size_t out_size, const char *fmt, ...)
{
    char cmd[1400];
    char inner[1200];
    va_list ap;

    va_start(ap, fmt);
    vsnprintf(inner, sizeof(inner), fmt, ap);
    va_end(ap);
#ifdef _WIN32
    /* _popen runs the string under "cmd /c", which strips the first and
     * last quote of the command line; wrap once more so quoted executable
     * paths survive. */
    snprintf(cmd, sizeof(cmd), "\"%s\"", inner);
#else
    snprintf(cmd, sizeof(cmd), "%s", inner);
#endif

    FILE *f = DM_POPEN(cmd, "r");
    if (f == NULL) return -1;
    size_t n = fread(out, 1, out_size - 1, f);
    out[n] = '\0';
    int rc = DM_PCLOSE(f);
#ifndef _WIN32
    if (rc != -1 && WIFEXITED(rc)) rc = WEXITSTATUS(rc);
    else rc = -1;
#endif
    return rc;
}

DMTEST_TEST(integration_policy_validate)
{
    char out[4096];
    int rc = run_cli(out, sizeof(out), "\"%s\" policy-validate \"%s\"",
                     cli_path, policy_path);
    DMTEST_CHECK_EQ_INT(rc, 0);
    DMTEST_CHECK(strstr(out, "VALID") != NULL);
    DMTEST_CHECK(strstr(out, "policy_version      : 1.0.0") != NULL);
    DMTEST_CHECK(strstr(out, "tools               : 8") != NULL);
}

DMTEST_TEST(integration_check_allow)
{
    char out[4096];
    int rc = run_cli(out, sizeof(out),
        "\"%s\" check \"%s/allow_read.json\" --policy \"%s\"",
        cli_path, requests_dir, policy_path);
    DMTEST_CHECK_EQ_INT(rc, 0);
    DMTEST_CHECK(strstr(out, "ALLOW") != NULL);
    DMTEST_CHECK(strstr(out, "filesystem.read_file") != NULL);
    DMTEST_CHECK(strstr(out, "req-2026-001") != NULL);
}

DMTEST_TEST(integration_check_deny_unknown_tool)
{
    char out[4096];
    int rc = run_cli(out, sizeof(out),
        "\"%s\" check \"%s/deny_unknown_tool.json\" --policy \"%s\"",
        cli_path, requests_dir, policy_path);
    DMTEST_CHECK_EQ_INT(rc, 1);
    DMTEST_CHECK(strstr(out, "DENY") != NULL);
    DMTEST_CHECK(strstr(out, "not in the policy allowlist") != NULL);
}

DMTEST_TEST(integration_check_deny_traversal)
{
    char out[4096];
    int rc = run_cli(out, sizeof(out),
        "\"%s\" check \"%s/deny_traversal.json\" --policy \"%s\"",
        cli_path, requests_dir, policy_path);
    DMTEST_CHECK_EQ_INT(rc, 1);
    DMTEST_CHECK(strstr(out, "path traversal") != NULL);
}

DMTEST_TEST(integration_check_error_malformed)
{
    char bad[1024];
    char out[4096];
    FILE *f;
    int rc;

    snprintf(bad, sizeof(bad), "%.900s/bad.json", tmpdir);
    f = fopen(bad, "wb");
    DMTEST_CHECK(f != NULL);
    if (f) { fputs("this is not json", f); fclose(f); }
    rc = run_cli(out, sizeof(out), "\"%s\" check \"%s\" --policy \"%s\"",
                 cli_path, bad, policy_path);
    DMTEST_CHECK_EQ_INT(rc, 2);
    DMTEST_CHECK(strstr(out, "ERROR") != NULL);
}

DMTEST_TEST(integration_check_missing_policy)
{
    char out[4096];
    int rc = run_cli(out, sizeof(out),
        "\"%s\" check \"%s/allow_read.json\" --policy \"%s/missing.json\"",
        cli_path, requests_dir, tmpdir);
    DMTEST_CHECK_EQ_INT(rc, 2);
}

DMTEST_TEST(integration_audit_file)
{
    char audit[1024];
    char out[4096];
    FILE *f;
    char line[2048];
    int rc;
    int saw_allow = 0, saw_deny = 0;

    snprintf(audit, sizeof(audit), "%.900s/audit.jsonl", tmpdir);
    DM_UNLINK(audit);
    rc = run_cli(out, sizeof(out),
        "\"%s\" check \"%s/allow_read.json\" --policy \"%s\" --audit \"%s\"",
        cli_path, requests_dir, policy_path, audit);
    DMTEST_CHECK_EQ_INT(rc, 0);
    rc = run_cli(out, sizeof(out),
        "\"%s\" check \"%s/deny_traversal.json\" --policy \"%s\" --audit \"%s\"",
        cli_path, requests_dir, policy_path, audit);
    DMTEST_CHECK_EQ_INT(rc, 1);

    f = fopen(audit, "rb");
    DMTEST_CHECK(f != NULL);
    if (f) {
        while (fgets(line, sizeof(line), f) != NULL) {
            cJSON *row = cJSON_Parse(line);
            DMTEST_CHECK(row != NULL);
            if (row != NULL) {
                cJSON *d = cJSON_GetObjectItemCaseSensitive(row, "decision");
                DMTEST_CHECK(cJSON_IsString(d));
                if (d != NULL && d->valuestring != NULL) {
                    if (strcmp(d->valuestring, "ALLOW") == 0) saw_allow = 1;
                    if (strcmp(d->valuestring, "DENY") == 0) saw_deny = 1;
                }
                DMTEST_CHECK(cJSON_GetObjectItemCaseSensitive(row, "ts_ms") != NULL);
                DMTEST_CHECK(cJSON_GetObjectItemCaseSensitive(row, "reason") != NULL);
                cJSON_Delete(row);
            }
        }
        fclose(f);
    }
    DMTEST_CHECK(saw_allow);
    DMTEST_CHECK(saw_deny);
}

DMTEST_TEST(integration_audit_formats)
{
    char audit[1024];
    char out[4096];
    char line[2048];
    FILE *f;
    int rc, n;

    snprintf(audit, sizeof(audit), "%.900s/audit.csv", tmpdir);
    DM_UNLINK(audit);
    rc = run_cli(out, sizeof(out),
        "\"%s\" check \"%s/allow_read.json\" --policy \"%s\" "
        "--audit \"%s\" --audit-format csv",
        cli_path, requests_dir, policy_path, audit);
    DMTEST_CHECK_EQ_INT(rc, 0);
    f = fopen(audit, "rb");
    DMTEST_CHECK(f != NULL);
    if (f) {
        n = (int)fread(line, 1, sizeof(line) - 1, f);
        line[n] = '\0';
        fclose(f);
        DMTEST_CHECK(n > 0);
        DMTEST_CHECK(line[0] == '\0' || line[0] != '{');
        DMTEST_CHECK(strstr(line, ",tool_call_decision,") != NULL);
        DMTEST_CHECK(strstr(line, ",ALLOW,") != NULL);
        DMTEST_CHECK(line[n - 1] == '\n');
    }

    snprintf(audit, sizeof(audit), "%.900s/audit.cef", tmpdir);
    DM_UNLINK(audit);
    rc = run_cli(out, sizeof(out),
        "\"%s\" check \"%s/deny_traversal.json\" --policy \"%s\" "
        "--audit \"%s\" --audit-format cef",
        cli_path, requests_dir, policy_path, audit);
    DMTEST_CHECK_EQ_INT(rc, 1);
    f = fopen(audit, "rb");
    DMTEST_CHECK(f != NULL);
    if (f) {
        n = (int)fread(line, 1, sizeof(line) - 1, f);
        line[n] = '\0';
        fclose(f);
        DMTEST_CHECK(n > 0);
        DMTEST_CHECK(strncmp(line, "CEF:0|Doorman|doorman|1.0.0|", 28) == 0);
        DMTEST_CHECK(strstr(line, "externalId=") != NULL);
        DMTEST_CHECK(line[n - 1] == '\n');
    }

    rc = run_cli(out, sizeof(out),
        "\"%s\" check \"%s/allow_read.json\" --policy \"%s\" "
        "--audit-format bogus",
        cli_path, requests_dir, policy_path);
    DMTEST_CHECK_EQ_INT(rc, 2);
}

int main(int argc, char **argv)
{
    if (argc != 4) {
        fprintf(stderr, "usage: test_integration <cli> <policy> <requests-dir>\n");
        return 2;
    }
    dm_strlcpy(cli_path, argv[1], sizeof(cli_path));
    dm_strlcpy(policy_path, argv[2], sizeof(policy_path));
    dm_strlcpy(requests_dir, argv[3], sizeof(requests_dir));
    snprintf(tmpdir, sizeof(tmpdir), "it-tmp");
    DM_MKDIR(tmpdir);

    DMTEST_RUN(integration_policy_validate);
    DMTEST_RUN(integration_check_allow);
    DMTEST_RUN(integration_check_deny_unknown_tool);
    DMTEST_RUN(integration_check_deny_traversal);
    DMTEST_RUN(integration_check_error_malformed);
    DMTEST_RUN(integration_check_missing_policy);
    DMTEST_RUN(integration_audit_file);
    DMTEST_RUN(integration_audit_formats);
    DMTEST_SUMMARY();
}
