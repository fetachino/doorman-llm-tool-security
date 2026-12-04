#include "doorman/doorman.h"
#include <stdio.h>
int main(void) {
    dm_engine *e = dm_engine_create();
    int rc = dm_engine_load_policy_json(e,
        "{\"policy_version\":\"1.0.0\",\"tools\":[]}");
    dm_result r;
    dm_engine_decide_json(e, "{}", 2, &r);
    printf("smoke: policy=%d decision=%d reason=%s\n", rc, r.decision, r.reason_text);
    dm_engine_destroy(e);
    return (rc == 0 && r.decision == DM_DECISION_ERROR) ? 0 : 1;
}
