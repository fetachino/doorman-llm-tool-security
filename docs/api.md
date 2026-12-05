# Integration API

Doorman ships one library target (`doorman`) with a single public header,
`include/doorman/doorman.h`. Everything else is internal.

## Lifecycle

```c
#include <doorman/doorman.h>

dm_engine *engine = dm_engine_create();
if (dm_engine_load_policy_file(engine, "examples/policy/default.json")
        != DM_POLICY_ERR_NONE) {
    /* operator error: refuse to serve traffic with no policy */
    abort();
}
```

An engine holds one policy. Reloading replaces it atomically; a policy that
fails validation leaves the previous one in place. An engine with **no**
policy loaded rejects every request (`DM_DECISION_ERROR`) — the fail-closed
default.

A single engine may be shared across threads. Decisions, policy reloads,
policy metadata reads, and audit writes are serialized internally, and a
reload swaps the policy atomically: a decision never observes a partially
loaded policy or a version/decision mismatch. Each caller still owns its
`dm_result` storage; do not share one result object between threads.

Separate engines are independent. The serialized lock bounds throughput of
one engine (≈200k decisions/s on the reference machine); use one engine per
worker when you need to scale across cores.

## Deciding requests

Two entry points, same pipeline:

```c
/* 1. From a raw JSON envelope (as received from the model layer): */
dm_result result;
int rc = dm_engine_decide_json(engine, json_text, json_len, &result);
/* rc == 0 -> allow, 1 -> deny, 2 -> error. Any nonzero: do not execute. */

/* 2. From host-side structured data: */
dm_arg args[1] = { { .key = "path", .value = "reports/q3.txt" } };
rc = dm_engine_decide_args(engine, "filesystem.read_file",
                           "analyst", "prod", args, 1, &result);
```

Contract for `dm_engine_decide_json`:

- `request_json` must be valid UTF-8, NUL-terminated at `json[len]`, with no
  embedded NUL bytes inside `len`. Violations are rejected (fail closed);
  the size/UTF-8/depth checks look only inside `[0, len)` before the
  terminator check, so overstated lengths cannot be probed.
- `dm_result` is a fixed-size struct you own; reuse it freely. It carries:
  - `decision` (ALLOW/DENY/ERROR),
  - `reason`, a machine-readable code (`enum dm_reason`; 0 = allow, 100+ =
    deny, negative = error),
  - `reason_text`, a short human-readable explanation,
  - `request_id`, `tool`, `policy_version` echoed for correlation,
  - `latency_ns`, wall time of the decision,
  - `scan_signal`, 1 when the content scan fired (flag mode) even if the
    final decision was allow or deny-by-rule.
- If you wire Doorman into a dispatcher, the only safe mapping is
  `rc == 0 -> call tool`; treat every other return as "log and stop".

Reason code groups:

| Range    | Meaning |
|----------|---------|
| `0`      | allowed by policy |
| `1–99`   | reserved |
| `100–115`| deterministic deny reasons (unknown/disabled tool, role, environment, deny rule, schema violations, limits, injection signal) |
| `< 0`    | evaluation errors (parse, UTF-8, size, depth, protocol, malformed, no policy, internal). ERROR decisions must be treated as deny. |

## Embedded-request notes

`dm_engine_decide_args` builds the envelope for you: arguments become JSON
strings or nulls (`value == NULL` encodes null). Non-string argument types
(integer/boolean) are only expressible through `decide_json`; if your host
has typed values, serialize them or extend the parser deliberately.

## Audit

```c
/* file sink: one record per decision, flushed per event */
dm_engine_set_audit_file(engine, "audit.jsonl");

/* select JSONL (default), RFC 4180 CSV, or ArcSight CEF */
dm_engine_set_audit_format(engine, DM_AUDIT_FORMAT_CSV);

/* or in-process sink */
dm_engine_set_audit_callback(engine, my_callback, my_user_data);

/* or render yourself */
char line[1024];
dm_audit_render(&result, line, sizeof(line));          /* JSONL */
dm_audit_render_format(&result, DM_AUDIT_FORMAT_CEF,   /* any format */
                       line, sizeof(line));
```

Event fields: `ts_ms`, `event` (`"tool_call_decision"`), `decision`,
`reason`, `reason_text`, `request_id`, `tool`, `policy_version`,
`latency_ns`, `input_bytes`, `scan_signal`.

- **JSONL** emits those fields as one JSON object plus `\n`.
- **CSV** emits the RFC 4180-style row
  `ts_ms,event,decision,reason,reason_text,request_id,tool,policy_version,latency_ns,input_bytes,scan_signal`
  with doubled quotes, quoted fields when needed, and LF row terminators.
- **CEF** emits `CEF:0|Doorman|doorman|1.0.0|<reason>|<reason text>|<severity>|...`
  with escaped extension values and `externalId` set to the request id. The CEF
  signature ID is the numeric reason code; the name is the reason text.

The format can be changed at runtime; the setter validates the enum and
returns `-1` for an unknown value. Exactly one sink may be active; attaching
a new file sink closes the previous one. Audit rendering failure never
changes a decision (the event is dropped rather than crashing the host).
Audit writes are serialized with decisions, so concurrent callers produce
whole records, not interleaved bytes.

## Memory ownership

- You own what you pass in: the policy JSON, request JSON, argument strings.
  The engine copies during load; freeing your buffer after
  `dm_engine_load_policy_json` returns is safe.
- The engine owns its policy state; `dm_engine_destroy` frees everything
  attached to the engine, including an open audit file.
- `dm_result` is caller-owned value storage; nothing in it points into the
  engine, so it stays valid after `dm_engine_destroy`.
- Allocation failures are reported (`NULL`, negative codes) rather than
  silently ignored — no hidden fallback to a permissive default.

## Error-code summary for policy loading

| Code | Meaning |
|------|---------|
| `DM_POLICY_ERR_NONE` (0)     | loaded |
| `DM_POLICY_ERR_ALLOC` (-1)   | out of memory |
| `DM_POLICY_ERR_ARG` (-2)     | NULL argument |
| `DM_POLICY_ERR_IO` (-3)      | file missing/unreadable |
| `DM_POLICY_ERR_PARSE` (-4)   | not valid JSON |
| `DM_POLICY_ERR_STRUCTURE` (-5) | schema violation (unknown/invalid field) |
| `DM_POLICY_ERR_VERSION` (-6) | bad or unsupported version field |
| `DM_POLICY_ERR_LIMITS` (-7)  | limits out of range |
| `DM_POLICY_ERR_TOOL_ENTRY` (-8) | invalid tool record |
| `DM_POLICY_ERR_RULE_ENTRY` (-9) | invalid deny rule |

## Where to hook it

Typical host integration:

```c
char *json = envelope_from_model_output(model_response);
dm_result r;
if (dm_engine_decide_json(engine, json, len, &r) != 0) {
    audit_deny(&r);            /* your telemetry */
    return DOOR_CLOSED;        /* never call the tool */
}
dispatch_to_tool(envelope_tool_name(json), envelope_args(json));
```

Doorman does not dispatch; the request you execute must be the one that was
evaluated (same tool name and argument values), so keep the parsed envelope
as the single source of truth for both the decision and the call.
