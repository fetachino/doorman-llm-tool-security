# Policy configuration format

A Doorman policy is a single versioned JSON document. Loading is
all-or-nothing: if any field is invalid, unknown, or out of range, the whole
document is rejected and the engine keeps its previously loaded policy (or
stays unloaded, in which case every request is rejected). Unknown fields are
errors, so a typo can never silently disable a security control.

A complete example lives at [`examples/policy/default.json`](../examples/policy/default.json).

## Top level

```json
{
  "policy_version": "1.0.0",
  "protocol_version": 1,
  "limits": {
    "max_request_bytes": 65536,
    "max_depth": 16,
    "max_args": 32,
    "max_string_length": 4096
  },
  "tools": [ ... ],
  "deny_rules": [ ... ],
  "content_scan": { ... }
}
```

| Field              | Required | Validation |
|--------------------|----------|------------|
| `policy_version`   | yes      | String of `[A-Za-z0-9._:-]`, 1–31 bytes. Semantics are deployment-defined; every audit event records it. |
| `protocol_version` | no       | Integer. Must equal `1` when present. |
| `limits`           | no       | Object; see below. |
| `tools`            | yes      | Array of tool objects; see below. |
| `deny_rules`       | no       | Array or `null`; see below. |
| `content_scan`     | no       | Object or `null`; see below. |

## Limits

| Field                | Default | Allowed range |
|----------------------|---------|---------------|
| `max_request_bytes`  | 65536   | 256 – 4194304 |
| `max_depth`          | 16      | 2 – 64        |
| `max_args`           | 32      | 0 – 256       |
| `max_string_length`  | 4096    | 8 – 1048576   |

Ranges are hard ceilings compiled into the engine; a policy cannot raise
them (limits in the policy are configuration chosen by the operator, not
attacker-controlled data).

- `max_request_bytes` rejects any request over the size before parsing.
- `max_depth` bounds raw `{`/`[` nesting depth, which protects the
  recursive JSON parser from stack exhaustion.
- `max_args` caps how many argument entries a single request may carry.
- `max_string_length` caps every string argument (including any per-argument
  `max_length`, which can only be stricter).

## Tools

Each entry enables one tool and describes who may call it.

```json
{
  "name": "filesystem.read_file",
  "enabled": true,
  "roles": ["analyst", "admin"],
  "environments": ["dev", "prod"],
  "max_args": 4,
  "args": {
    "path": {
      "type": "string",
      "required": true,
      "max_length": 512,
      "require_ascii": true,
      "one_of": ["a", "b"],
      "forbid": ["..", "\\"]
    },
    "mode": { "type": "integer", "min": 0, "max": 2 },
    "dry_run": { "type": "boolean" },
    "cursor":  { "type": "null" }
  }
}
```

| Field          | Validation |
|----------------|------------|
| `name`         | Required. `[A-Za-z0-9._:-]`, 1–64 bytes. Must be unique across the policy: lookup is first-match, so duplicates are rejected at load time. |
| `enabled`      | Optional boolean, default `true`. A disabled tool is present but denied with `DM_DENY_TOOL_DISABLED` (its mention in policy is an operational placeholder). |
| `roles`        | Array or `null`. Absent/empty/null = any role may call. Entries use the tool-character set, max 64 bytes. |
| `environments` | Array or `null`. Same semantics for the `context.environment` field. |
| `max_args`     | Optional integer 0–256; overrides the global limit for this tool (per-tool may only be reached, the global range check still applies). |
| `args`         | Optional object. When present, the request `arguments` object **must contain only declared arguments** (strict schema); unknown arguments are denied with `DM_DENY_SCHEMA_UNKNOWN`. |

Argument schema fields:

| Field           | Types            | Meaning |
|-----------------|------------------|---------|
| `type`          | all              | Required. One of `string`, `integer`, `number`, `boolean`, `null`. `integer` rejects fractional values. |
| `required`      | all              | Optional boolean, default `false`. Missing required arguments are denied. |
| `min`, `max`    | integer, number  | Optional inclusive numeric bounds; `min <= max` enforced at load time. |
| `max_length`    | string           | Optional per-argument byte cap, 1–1048576, cannot exceed the policy `max_string_length`. |
| `require_ascii` | string           | Optional boolean. Rejects any byte above `0x7E`. |
| `one_of`        | string           | Optional array (max 8, each 1–63 bytes) of exact allowed values. |
| `forbid`        | string           | Optional array (max 12, each non-empty) of banned substrings, evaluated case-sensitively, e.g. `..` in a path. |

Arguments passed as JSON objects/arrays are denied (`DM_DENY_SCHEMA_TYPE`):
only JSON scalars are accepted, so deeply nested hostile payloads cannot
enter argument values at all.

## Deny rules

Evaluated after the tool allowlist and before role/environment checks. A
rule is a matcher plus optional reported reason:

```json
{ "tool": "shell.*",           "reason": "shell tools are not permitted" },
{ "arg": "path", "contains": "..", "reason": "path traversal sequence" },
{ "arg": "*",   "contains": "DROP TABLE" },
{ "tool": "http.get", "arg": "url", "contains": "internal-", "code": 120 }
```

- `tool` is a wildcard pattern (`*` matches any run of characters). Absent =
  matches any tool.
- `arg` restricts the `contains` match to one argument name, or `*` for all
  string arguments. Absent with a `contains` = not allowed (an argument rule
  must name an argument or `*`).
- `contains` is a case-insensitive substring match against string argument
  values.
- `code` optionally overrides the reported reason code, 100–199.
- `reason` is a human-readable explanation recorded in the decision and the
  audit event (max 127 bytes).

A rule must have a `tool` pattern or a `contains` matcher; both together
require both to match.

## Content scan (prompt-injection signal)

```json
"content_scan": {
  "enabled": true,
  "action": "deny",            // or "flag"
  "patterns": ["ignore previous instructions", "curl http"]
}
```

- `enabled: true` activates the scan; absent or `false` disables it.
- `action: "flag"` records `scan_signal: 1` in the result/audit event but
  leaves the decision to the rest of the policy. `action: "deny"` turns a
  signal into `DM_DENY_INJECTION_SIGNAL`.
- `patterns` is optional (max 16, each 1–128 bytes) and evaluated
  case-insensitively against string argument values. When omitted, a small
  built-in default pattern set is used.

The scan is a **signal, not the security boundary**. Deterministic policy
(allowlist, schema, deny rules) decides safety; the scan only flags
instruction-like content. Enabling it in `flag` mode with no other policy
restrictions provides no protection on its own.

## Versioning

`policy_version` is free-form but must be present and change-safe: loading a
new policy replaces the old one atomically and the new version is echoed in
every subsequent decision and audit event. `protocol_version` pins the
request envelope format; a policy may assert it (must be `1`).
