/* test_thread.c - Concurrent decisions against a shared engine.
 *
 * The engine is documented as safe for concurrent use; this test hammers
 * that contract with several deciding threads while one thread reloads the
 * policy. Every result must carry a policy version consistent with its
 * decision, proving reloads swap atomically under the lock.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include "doorman_test.h"
#include "doorman/doorman.h"

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
typedef HANDLE dm_thread;
typedef DWORD (WINAPI *dm_thread_fn)(LPVOID);
static int thread_start(dm_thread *t, dm_thread_fn fn, void *arg)
{
    *t = CreateThread(NULL, 0, fn, arg, 0, NULL);
    return *t != NULL ? 0 : -1;
}
static int thread_join(dm_thread t)
{
    int ok = WaitForSingleObject(t, INFINITE) == WAIT_OBJECT_0;
    CloseHandle(t);
    return ok ? 0 : -1;
}
#else
#include <pthread.h>
typedef pthread_t dm_thread;
typedef void *(*dm_thread_fn)(void *);
static int thread_start(dm_thread *t, dm_thread_fn fn, void *arg)
{
    return pthread_create(t, NULL, fn, arg) == 0 ? 0 : -1;
}
static int thread_join(dm_thread t)
{
    return pthread_join(t, NULL) == 0 ? 0 : -1;
}
#endif

#define WORKERS 6
#define DECISIONS 400
#define RELOADS 120

static const char *policy_a =
    "{\"policy_version\":\"A\",\"tools\":[{\"name\":\"t\"}],"
    "\"content_scan\":{\"enabled\":false}}";
static const char *policy_b =
    "{\"policy_version\":\"B\",\"tools\":[{\"name\":\"t\","
    "\"enabled\":false}],\"content_scan\":{\"enabled\":false}}";

typedef struct worker {
    dm_engine *engine;
    int        failures;
} worker;

typedef struct reloader {
    dm_engine *engine;
    int        failures;
} reloader;

static int run_worker(worker *w)
{
    char req[160];
    int i;

    for (i = 0; i < DECISIONS; i++) {
        dm_result r;
        dm_policy_meta meta;
        int rc;

        snprintf(req, sizeof(req),
            "{\"protocol_version\":1,\"request_id\":\"thread-1\","
            "\"tool\":\"t\",\"arguments\":{},\"caller\":{\"role\":\"r\"},"
            "\"context\":{\"environment\":\"e\"}}");

        rc = dm_engine_decide_json(w->engine, req, strlen(req), &r);

        if (strcmp(r.policy_version, "A") == 0) {
            if (rc != 0 || r.decision != DM_DECISION_ALLOW) w->failures++;
        } else if (strcmp(r.policy_version, "B") == 0) {
            if (rc != 1 || r.decision != DM_DECISION_DENY ||
                r.reason != DM_DENY_TOOL_DISABLED) w->failures++;
        } else {
            w->failures++;
        }

        if (dm_engine_policy_meta(w->engine, &meta) != 0 ||
            (strcmp(meta.policy_version, "A") != 0 &&
             strcmp(meta.policy_version, "B") != 0)) w->failures++;

        {
            dm_audit_format fmt;
            if (dm_engine_get_audit_format(w->engine, &fmt) != 0 ||
                fmt != DM_AUDIT_FORMAT_JSONL) w->failures++;
        }
    }
    return w->failures;
}

#ifdef _WIN32
static DWORD WINAPI worker_main(LPVOID arg)
{
    run_worker((worker *)arg);
    return 0;
}
static DWORD WINAPI reload_main(LPVOID arg)
{
    reloader *rl = (reloader *)arg;
    int i;
    for (i = 0; i < RELOADS; i++) {
        const char *p = (i & 1) ? policy_a : policy_b;
        if (dm_engine_load_policy_json(rl->engine, p) != DM_POLICY_ERR_NONE)
            rl->failures++;
    }
    return 0;
}
#else
static void *worker_main(void *arg)
{
    run_worker((worker *)arg);
    return NULL;
}
static void *reload_main(void *arg)
{
    reloader *rl = (reloader *)arg;
    int i;
    for (i = 0; i < RELOADS; i++) {
        const char *p = (i & 1) ? policy_a : policy_b;
        if (dm_engine_load_policy_json(rl->engine, p) != DM_POLICY_ERR_NONE)
            rl->failures++;
    }
    return NULL;
}
#endif

DMTEST_TEST(engine_concurrent_decisions_and_reload)
{
    dm_engine *e = dm_engine_create();
    worker w[WORKERS];
    reloader rl;
    dm_thread wt[WORKERS], rt;
    int i, total = 0;

    DMTEST_CHECK(e != NULL);
    if (e == NULL) return;
    DMTEST_CHECK_EQ_INT(dm_engine_load_policy_json(e, policy_a),
                        DM_POLICY_ERR_NONE);

    rl.engine = e;
    rl.failures = 0;
    DMTEST_CHECK_EQ_INT(thread_start(&rt, reload_main, &rl), 0);
    for (i = 0; i < WORKERS; i++) {
        w[i].engine = e;
        w[i].failures = 0;
        DMTEST_CHECK_EQ_INT(thread_start(&wt[i], worker_main, &w[i]), 0);
    }

    for (i = 0; i < WORKERS; i++) {
        DMTEST_CHECK_EQ_INT(thread_join(wt[i]), 0);
        total += w[i].failures;
    }
    DMTEST_CHECK_EQ_INT(thread_join(rt), 0);
    total += rl.failures;
    DMTEST_CHECK_EQ_INT(total, 0);
    dm_engine_destroy(e);
}

int main(void)
{
    DMTEST_RUN(engine_concurrent_decisions_and_reload);
    DMTEST_SUMMARY();
}
