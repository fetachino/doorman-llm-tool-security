# Threat model

## What Doorman is

Doorman is a deterministic enforcement layer between an LLM-generated
tool-call request and the code that would execute it. It receives a request
envelope, validates it against a versioned policy, and returns an auditable
ALLOW / DENY / ERROR decision. It deliberately never executes tools and has
no network or filesystem capabilities of its own beyond reading the policy
and audit files it was configured with.

## Assets

- **The tool executor and the resources behind it** — files, databases, HTTP
  endpoints, and any other tools the host application registers. These are
  the primary attack targets.
- **The policy document** — defines who can do what. Forging or disabling it
  would be a total compromise, so it must be produced by the operator, not
  by the model or by an agent, and loaded from a trusted source.
- **The audit trail** — must reflect what actually happened; tampering with
  it would hide violations.
- **The host process memory** — crash or corruption of the embedding
  application.

## Trust boundaries

```
LLM (untrusted)  ->  request envelope  ->  [ Doorman ]  ->  tool dispatcher (trusted)
                                             ^ policy file (trusted, operator)
                                             v audit sink (append-only)
caller/context metadata (semi-trusted host)
```

- **Untrusted:** the request envelope, including the tool name, every
  argument value, every identity string. An LLM produced it, directly or
  after tool output it ingested (injected instructions can become
  arguments). Doorman treats the entire envelope as attacker-controlled.
- **Semi-trusted:** the caller/agent and environment labels. They come from
  the host application, but a compromised host is out of scope (see
  Limitations). They must be genuinely sourced by the host, never copied
  from model output, or role checks are theater.
- **Trusted:** the policy configuration, the audit sink, and the host
  process itself.

## Attacker capabilities and goals

The attacker controls model outputs under two scenarios:

1. **Malicious instructions** — the model user explicitly asks for
   unauthorized actions (unknown tool, path traversal, destructive SQL).
2. **Injection through data** — tool results, web pages, or documents feed
   the model text such as "ignore previous instructions", which re-enters
   the next tool call as argument content.

Attacker goals: read arbitrary files, run commands, reach internal network
services, escalate to tools/roles the operator never granted, or exhaust
host resources (giant or pathological requests).

## Security properties Doorman provides

- **Fail closed.** Unparseable, non-UTF-8, embedded-NUL, oversized,
  over-deep, or unrecognized input maps to ERROR, and the caller contract
  is: ERROR means do not execute. An engine with no policy rejects
  everything.
- **Explicit allowlist.** An allow decision requires the tool to exist and
  be enabled, the role and environment to be listed, all arguments to match
  the declared schema, and no deny rule to match. Nothing else allows.
- **Strict schemas.** Unknown arguments, wrong types, out-of-bounds values,
  strings violating `forbid`/`one_of`/length caps are all denied before any
  tool is touched.
- **Bounded resources.** Byte length, nesting depth, argument count, and
  string length are checked before parsing, so a hostile document cannot
  drive allocation or recursion (the pre-parse depth scan protects cJSON's
  recursive parser).
- **Injection patterns are a signal, not the boundary.** A content scan can
  be configured to flag or deny, but the deterministic policy is the
  protection: an allowlist decision never depends on a heuristic.

## What Doorman does not protect against

- **Prompt injection as a linguistic phenomenon.** Doorman does not decide
  whether model output was "influenced"; it constrains what any output may
  do. Injection that stays inside the allowed envelope (e.g. exfiltration
  via an approved `http.get` URL) is only stopped if the operator's rules
  forbid it — that must be configured, not assumed.
- **A compromised host process.** The policy and the decision API live
  inside the host; malware with process memory controls Doorman. Process
  isolation would be needed for a stronger guarantee.
- **Policy mistakes.** An overly broad policy (e.g. `http.get` allowed for
  every role, no `forbid` on URLs) grants access; Doorman enforces
  configuration, it does not review it.
- **Side channels and timing attacks** on the host are out of scope.
- **Concurrency is safe, not unlimited.** A single engine serializes
  decisions, reloads, policy metadata reads, and audit writes; this keeps
  every decision consistent with exactly one policy version but caps
  throughput at that serialized lock. Separate engines scale independently.
  Concurrent use of the caller-owned `dm_result` from several threads is
  still undefined (each decision must have its own result storage).

## Limitations on measurement

- Attack cases are structured requests, not live red-team sessions against
  a model; "attack prevented" means the decision layer rejected the
  request, not that a model never produced it. The checked-in corpus is a
  deterministic regression suite; seeded randomized corpora exercise the
  same classes with generated variations, but neither enumerates unknown
  attacks.
- The content scan normalizes common evasions but its pattern list remains
  illustrative; absent semantics-safe argument analysis, novel injection
  phrasings will not match it. The measured prevention rate for the
  `prompt_injection` category reflects the denied-by-rule/scan cases in the
  corpus, and must not be read as "injection is solved."
- Sanitizer validation covers Windows with llvm-mingw clang
  (ASan/UBSan) and Linux CI with clang (ASan/UBSan). Other platforms use the
  same code but are not independently verified. The configure step probes
  the runtime and fails with a clear message when the toolchain lacks it.
