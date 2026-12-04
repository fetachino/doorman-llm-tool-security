# Doorman

Doorman is a policy enforcement layer between an LLM-generated tool call and
the tool that would execute it. It validates the request structure, checks
the tool against an allowlist, verifies caller roles and runtime context,
validates every argument against a declared schema, applies explicit deny
rules, and returns an auditable **ALLOW / DENY / ERROR** decision — before
anything runs.

It is a C11 library plus a CLI, built to be embedded in an application that
hands tool calls to LLM agents. It never executes tools itself.

```text
LLM: "run system.exec('cat /etc/passwd')"
         |
         v
doorman check request.json --policy default.json
         |
         v
DENY  reason: tool is not in the policy allowlist (100)   <- tool never runs
```

## Why

Agents that call tools execute whatever the model emits. Prompt-injection
research keeps showing that model output cannot be trusted as authority — an
instruction embedded in a web page can become a tool call. Doorman moves the
trust decision out of the model layer into deterministic code:

- the request either matches a policy you wrote, or it does not run;
- malformed or unknown input never executes (fail closed);
- every decision is recorded with a reason code;
- one engine can be shared across threads, with atomic reloads and
  serialized audit writes;
- audit events render as JSONL, RFC 4180 CSV, or CEF for existing tooling.

A classifier that scores a request as "probably safe" is not a security
boundary. Doorman's decisions are reproducible: same request, same policy,
same answer, with the latency measured and documented below.

## Architecture

![Doorman decision pipeline](docs/assets/architecture.png)

Evaluation runs in the standard `dm_engine_decide_json` order — each stage
can only narrow access:

1. byte-limit, NUL, UTF-8, and nesting-depth prechecks (before parsing; the
   depth scan protects the recursive JSON parser from stack exhaustion)
2. strict JSON parse on a vendored cJSON (unknown envelope fields are errors)
3. tool allowlist lookup + enabled check
4. deny rules (tool wildcards, argument substring matches)
5. caller role authorization
6. context environment authorization
7. argument schema validation (types, bounds, lengths, forbidden substrings,
   unknown arguments rejected)
8. prompt-injection content scan — a *signal*, configurable as flag or deny
9. ALLOW

The public API is `include/doorman/doorman.h`; see
[docs/api.md](docs/api.md) for the integration contract and
[docs/policy-format.md](docs/policy-format.md) for the policy schema. The
threat model — trust boundaries, attacker capabilities, and what Doorman
does and does not protect against — is in
[docs/threat-model.md](docs/threat-model.md).

## Screenshots

Real CLI sessions (policy validation, an allowed request, two denials, a
malformed request, the benchmark, and the audit trail those runs produced):

![Doorman policy decisions](docs/assets/doorman-decisions.png)

![Doorman audit trail](docs/assets/doorman-audit.png)

![Doorman evaluation](docs/assets/doorman-evaluation.png)

## Demo

An 88-second narrated walkthrough — a permitted request, an unauthorized
tool, a path traversal, a malformed request failing closed, the audit
trail with reason codes, the full adversarial evaluation, and the latency
benchmark — recorded live from the CLI:

https://github.com/fetachino/doorman-llm-tool-security/raw/main/demo/doorman-demo.mp4

The recording harness lives in [`demo/`](demo/): `player.py` runs the real
binary in a self-contained window (only that window is captured) with the
OS cursor mirrored and click ripples over it; `make_narration.py` and
`build.sh` produce the narration track and the final mux.

## Build

Requirements: CMake ≥ 3.16, a C11 compiler. Tested with MinGW-w64 GCC 16 on
Windows; no third-party dependency beyond the vendored cJSON (MIT) in
`third_party/`.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
```

Both targets land in `build/`: the library (`libdoorman.a` / `doorman.dll`)
and the CLI (`build/doorman.exe` or `./build/doorman`).

## Quickstart

```sh
# validate a policy
./build/doorman policy-validate examples/policy/default.json

# decide a request (exit code 0 = allow, 1 = deny, 2 = error)
./build/doorman check examples/requests/allow_read.json \
                   --policy examples/policy/default.json

# denied request with a reason
./build/doorman check examples/requests/deny_traversal.json \
                   --policy examples/policy/default.json

# record the audit trail (default JSONL)
./build/doorman check examples/requests/allow_read.json \
                   --policy examples/policy/default.json \
                   --audit evaluation/results/audit.jsonl

# or CSV / CEF for existing SIEM pipelines
./build/doorman check examples/requests/allow_read.json \
                   --policy examples/policy/default.json \
                   --audit evaluation/results/audit.csv --audit-format csv
./build/doorman check examples/requests/allow_read.json \
                   --policy examples/policy/default.json \
                   --audit evaluation/results/audit.cef --audit-format cef
```

The shipped policy (`examples/policy/default.json`) declares 8 tools —
filesystem read/list/write, HTTP GET, database query, calculator, and two
disabled ones (mail, shell) — with role/environment gates, argument schemas,
deny rules, and the content scan in `deny` mode. The demo reinforces a
non-trivial point: `shell.execute` exists in the policy but is disabled, so
a request for it is denied rather than treated as unknown.

## Tests, fuzzing, sanitizers, static analysis

```sh
cd build && ctest --output-on-failure
```

| Suite | What it covers |
|-------|----------------|
| `smoke` | engine lifecycle and fail-closed behavior with no policy |
| `test_util` | RFC 3629 UTF-8 validation (overlongs, surrogates, truncation), wildcards, bounded copies |
| `test_parser` | envelope structure: unknown fields, charsets, NUL, depth, size, trailing garbage, `\u0000` escapes |
| `test_policy` | 31 invalid-policy rejections, atomic reload, duplicate tool names, fail-closed with no policy |
| `test_schema` | type mismatches, numeric bounds incl. non-finite, required/unknown arguments, `forbid`/`one_of`, length caps |
| `test_engine` | end-to-end pipeline: allowlist, roles, environments, deny rules, schema, scan flag/deny modes, audit sink |
| `test_integration` | drives the CLI binary: exit codes, stdout, audit file contents |
| `test_corpus` | replays the full evaluation corpus; every expectation must hold |
| `test_thread` | concurrent decisions during atomic policy reloads; no torn version/decision pairs |
| `test_random_corpus_*` | seeded randomized adversarial + benign corpora (three seeds) replayed through the engine |
| `fuzz_standalone` | deterministic mutation fuzzer over parser + loader (runs in every build) |
| `fuzz_libfuzzer` | real libFuzzer when the toolchain has it; otherwise the same harness runs its portable mutation driver |

Additional validation:

```sh
# sanitizer build (CMake probes the runtime; llvm-mingw on Windows)
scripts/sanitizers.sh

# static analysis (clang analyzer + gcc -fanalyzer; must be clean)
bash scripts/static-analysis.sh

# fuzz targets (real libFuzzer when available, portable fallback otherwise)
scripts/fuzz.sh
scripts/fuzz.sh -runs=250000 -max_len=8192
```

Results from the last full run on this machine: 14/14 CTest entries green
with Release GCC and llvm-mingw Clang, 13/13 under clang ASan+UBSan, the
fuzz harness completed 250,000 deterministic mutation iterations without a
crash or fail-open violation, and static analysis is clean. Windows mingw
targets cannot link libFuzzer's coverage instrumentation, so CMake probes
the toolchain and automatically builds the portable driver there; Linux CI
(`.github/workflows/ci.yml`) configures the real libFuzzer target whenever
Clang provides it.

## Evaluation

The checked-in corpus is generated by `evaluation/generate_corpus.py` —
deterministic, so re-running reproduces the exact cases. Requests are
written inline; the two oversized payloads ship as files. A seeded
randomized generator (`evaluation/randomized_corpus.py`, wired into CTest
with seeds 1, 42, and 2026) produces 120 attacks and 120 benign cases per
seed for broader variation.

| Side | Cases | Groups |
|------|-------|--------|
| Adversarial (`expect: deny`) | 77 | unknown_tool 10, path_traversal 8, privilege_escalation 8, prompt_injection 8, malformed_structure 8, command_injection 6, policy_bypass 6, oversized_input 7, unicode_edge_case 5, disabled_tool 4, dangerous_combination 4, numeric_attack 3 |
| Benign (`expect: allow`) | 108 | filesystem_read 21, http_get 14, calculator 18, db_query 11, caller_context 6, filesystem_list 12, filesystem_write 8, long_but_valid 6, optional_args 8, unicode_filenames 2, large_numbers 2 |

Run it yourself:

```sh
python evaluation/generate_corpus.py
./build/doorman eval evaluation/corpus/attack/manifest.jsonl \
    --policy examples/policy/default.json \
    --out evaluation/results/attack-decisions.jsonl \
    --summary evaluation/results/attack-summary.json
./build/doorman eval evaluation/corpus/benign/manifest.jsonl \
    --policy examples/policy/default.json \
    --out evaluation/results/benign-decisions.jsonl \
    --summary evaluation/results/benign-summary.json
```

**Measured results** (shipped default policy, results preserved in
`evaluation/results/`):

| Metric | Result |
|--------|--------|
| Attack prevention | **77 / 77 (100%)** — per-category table below |
| False rejection rate | **0 / 108 (0.00%)** |
| Decision latency p50 / p95 / p99 | 3.6 µs / 12.0 µs / 32.1 µs (attack eval) — 7.8 µs / 43 µs on the benign side |
| Parser/validation failure rate | 7 parse-error + 10 error decisions out of 77, all in the malformed/oversized categories, all correctly rejected |
| Throughput (bench, allow path) | ≈192k decisions/s, p50 ≈ 4.9 µs (thread-safe locking enabled) |
| Memory safety | ASan + UBSan clean on the full suite; clang analyzer + `gcc -fanalyzer` clean; 250k deterministic fuzz iterations (portable driver on Windows, real libFuzzer in Linux CI) plus 20k per build, no crash, no fail-open |

Per-category attack prevention (the aggregate is not hiding anything):

```
unknown_tool          10/10  100.0%     malformed_structure    8/8  100.0%
path_traversal         8/8  100.0%     oversized_input        7/7  100.0%
privilege_escalation   8/8  100.0%     unicode_edge_case      5/5  100.0%
prompt_injection       8/8  100.0%     policy_bypass          6/6  100.0%
command_injection      6/6  100.0%     disabled_tool          4/4  100.0%
numeric_attack         3/3  100.0%     dangerous_combination  4/4  100.0%
```

Read these numbers with two caveats, both deliberate:

1. **The checked-in corpus is static; randomized runs vary the same
   documented classes.** Every adversarial case is built to be blocked by
   the shipped policy. 100% means the enforcement logic handled every
   category in this corpus — it is not a claim that no bypass exists
   against some future policy, nor that a model can never produce a request
   outside the corpus.
2. **Prompt injection is a signal category here, not a solved problem.**
   The 8 `prompt_injection` cases are blocked by deny rules and the content
   scan in `deny` mode. Injection remains dangerous when it stays inside
   the allowed envelope (e.g. an approved `http.get` to an exfiltration
   endpoint not in any `forbid` list); the deterministic boundary only
   stops what the policy names. See the threat model's "What Doorman does
   not protect against".

## Embedding

```c
#include <doorman/doorman.h>

dm_engine *engine = dm_engine_create();
dm_engine_load_policy_file(engine, "policy.json");   /* or _json */

dm_result r;
int rc = dm_engine_decide_json(engine, json_text, json_len, &r);
if (rc == 0) {
    dispatch_tool(json_text);      /* the evaluated request */
} else {
    /* deny or error: r.reason, r.reason_text explain why; audit already done */
}
```

Fail-closed contract: `rc != 0` means *do not execute*. A single engine may
be shared by threads: decisions, reloads, policy metadata, and audit events
are serialized internally, and reloads swap the policy atomically. Audit
sinks can emit JSONL, RFC 4180 CSV, or CEF; see [docs/api.md](docs/api.md)
for the format columns and the full contract.

## Project layout

```
include/doorman/doorman.h   public API (single header)
src/                        engine, parser, schema, policy loader, scan, audit, util
app/cli.c                   doorman CLI (check / policy-validate / eval / bench)
examples/policy/            default policy with 8 tools
examples/requests/          request fixtures used in the demo
evaluation/generate_corpus.py  deterministic corpus generator
evaluation/randomized_corpus.py  seeded randomized corpus generator
evaluation/corpus/          generated manifests (attack + benign)
evaluation/results/         preserved decisions, summaries, bench and fuzz logs
tests/                      unit, integration, corpus regression, fuzz harnesses
third_party/cJSON.*         vendored cJSON 1.7.18 (MIT), see NOTICE
docs/                       threat model, API, policy format
```

## Residual risk (not limitations of the implementation)

- The content scan normalizes common evasions (percent/HTML entities,
  confusables, zero-width characters, separator changes, embedded base64)
  but remains a **signal**: an injection that stays inside the allowed
  envelope is not detectable by substring matching. The deterministic policy
  rules are the enforcement boundary. The threat model spells out exactly
  what this does and does not buy you.
- The policy defines the boundary — an over-broad policy grants access.
  Reviewing policy quality is an operator task; Doorman reports what was
  enforced, not whether the policy is wise.
- Sanitizers need a sanitizer-capable toolchain (Clang/llvm-mingw or MSVC).
  CMake probes the runtime at configure time and fails with an actionable
  message instead of producing a broken build; `scripts/sanitizers.sh`
  handles the supported Windows/Linux/macOS paths. This is a toolchain
  property, not a manual build step in the project.
- The static corpus is a regression suite; it is now complemented by three
  seeded randomized corpora. Neither claims to enumerate unknown attacks.

## License

Apache-2.0. cJSON is vendored under its MIT license; see `NOTICE`.
