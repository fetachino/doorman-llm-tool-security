# Doorman

**Deterministic, fail-closed authorization for LLM tool calls.**

Doorman sits between an LLM-generated tool call and the code that would execute it.
It answers one question — *may this exact call run under this policy?* — and returns
an auditable **ALLOW / DENY / ERROR** decision before any tool is dispatched.

It is a small C11 library plus a CLI, designed to be embedded in an agent runtime.
It does **not** execute tools, call a model, or depend on a network service.

```text
LLM output:  filesystem.read_file({"path": "../../etc/shadow"})
                                      |
                                      v
                            doorman check request.json --policy policy.json
                                      |
                                      v
                 DENY  reason 105: path traversal sequence (path was never dispatched)
```

## See it in action

[![Watch the 88-second narrated demo](docs/assets/demo-poster.png)](https://cdn.jsdelivr.net/gh/fetachino/doorman-llm-tool-security@main/demo/doorman-demo.mp4)

**▶ [Watch the 88-second demo](https://cdn.jsdelivr.net/gh/fetachino/doorman-llm-tool-security@main/demo/doorman-demo.mp4)**

Prefer a local copy? [Download the MP4 from GitHub](https://github.com/fetachino/doorman-llm-tool-security/raw/main/demo/doorman-demo.mp4) (3.8 MB).

Short silent preview of the same recording (the full video is narrated):

![Doorman demo preview](docs/assets/demo-preview.gif)

The demo runs the real CLI and records its output; it is not a mock. It shows a permitted request, an
unknown tool, path traversal, a malformed request failing closed, the audit
trail with reason codes, the adversarial and benign evaluation runs, and the
latency benchmark. The recording harness is in [`demo/`](demo/).

### The decision path, in real CLI output

![Doorman policy decisions](docs/assets/doorman-decisions.png)

*Policy validation, an allowed read, two denials with machine-readable reason
codes, a malformed request returning `ERROR`, and the benchmark. Every line is
from the shipped binary and the shipped example policy.*

### Audit output you can ship to a SIEM

![Doorman audit trail](docs/assets/doorman-audit.png)

*The same decisions recorded as JSONL, RFC 4180-quoted CSV, and ArcSight CEF.
The format is selected at runtime; exactly one sink is active at a time.*

### Evaluation

![Doorman evaluation](docs/assets/doorman-evaluation.png)

*The 77-case adversarial corpus and 108-case benign corpus, replayed through
the engine. Per-category results are printed so a 100% aggregate cannot hide a
weak category.*

## Why deterministic enforcement

Prompt injection turns untrusted content into instructions. Once a model emits
a tool call, asking the model whether the call is safe is not a security
boundary; the same request can receive a different answer on the next sample.
Doorman moves the decision into code with a fixed order of checks and stable
reason codes:

- the request either matches a policy written by an operator, or it does not run;
- malformed, oversized, non-UTF-8, deeply nested, and unknown input fails closed;
- every decision has a numeric reason; parsed requests carry a request id,
  and decisions record the active policy version when one is loaded;
- decisions are reproducible: same request + same policy = same answer;
- one engine may be shared across threads, and policy reloads are atomic;
- audit events are structured output, not free-form log lines.

## What it checks

| Control | What it prevents |
|---|---|
| Tool allowlist + enabled flag | Unknown tools, disabled tools, and typos in the model's tool name. |
| Caller role | A tool used by a role that the policy did not grant. |
| Context environment | A development-only tool reached from production (or the reverse). |
| Argument schema | Wrong types, missing/unknown arguments, out-of-range numbers, oversized strings, forbidden substrings, non-ASCII values where the policy requires ASCII. |
| Explicit deny rules | Tool wildcards and argument patterns that must lose even if the tool is otherwise allowed. |
| Strict envelope limits | Oversized input, embedded NUL, invalid UTF-8, excessive nesting, unknown envelope fields, wrong protocol version. |
| Injection signal | Configurable flag/deny response to normalized injection patterns; a signal, not a general solution. |
| Audit sink | A structured record for every decision, including denials and errors, in JSONL, CSV, or CEF. |
| Thread-safe engine | Concurrent decisions with atomic policy reloads and whole audit records. |
| Evaluation tools | Reproducible attack/benign corpora, per-category reporting, and a latency benchmark. |

## Tech stack

| Concern | Choice | Why this one |
|---|---|---|
| Language | **C11** (`-std=c11`, no GNU extensions) | Embeddable in C/C++ hosts without a runtime or GC; stable ABI at the header boundary. |
| Build | **CMake ≥ 3.16** | One build for Windows (MinGW-w64/llvm-mingw) and POSIX; probes sanitizer and fuzzer runtimes instead of guessing. |
| JSON | **vendored cJSON 1.7.18** (MIT) | No package manager or network dependency; upstream is small and auditable. Doorman wraps it with strict envelope rules. |
| Concurrency | Win32 `CRITICAL_SECTION` / POSIX recursive `pthread_mutex_t`, via `Threads::Threads` | Portable serialization for a shared engine without a third-party threading library. |
| CLI | hand-written C argument parser | No CLI framework in the dependency graph; the binary is a thin wrapper over the same public engine API. |
| Tests | **CTest** + C harness + Python 3 generators | Unit, integration, concurrency, corpus, randomized, and fuzz targets in one `ctest` run. |
| Memory safety | **ASan + UBSan** (Clang; ASan on MSVC), libFuzzer or portable deterministic driver | Runtime checks in CI and locally; the driver falls back automatically when the toolchain lacks libFuzzer. |
| CI | **GitHub Actions** on Ubuntu | GCC, Clang, ASan/UBSan, and fuzzing jobs on every push and pull request. |
| Demo | Python + ffmpeg recording harness | The video shows output from the real binary; the harness only captures and muxes frames. |

No runtime dependency beyond the C standard library, the platform threading
primitive, and the vendored cJSON compiled into the library.

## Architecture

![Doorman decision pipeline](docs/assets/architecture.png)

Doorman is deliberately a library, not a proxy. The host keeps the parsed
envelope, asks Doorman for a decision, and dispatches only on `ALLOW`. The
request that is dispatched must be the same request that was evaluated.

### Components

| Component | Responsibility |
|---|---|
| `include/doorman/doorman.h` | The complete public contract: engine lifecycle, decide calls, policy loading, audit configuration, result and reason types. |
| `src/parser.c` | Bounded envelope parsing: byte limits, NUL checks, RFC 3629 UTF-8, nesting depth, strict field set, protocol/version checks. |
| `src/schema.c` | Argument-schema validation: required/unknown arguments, types, bounds, lengths, `forbid`, `one_of`, ASCII restrictions. |
| `src/policy.c` | Policy JSON load and structural validation; all-or-nothing replacement of the active policy. |
| `src/scan.c` | Prompt-injection **signal**: normalization (entities, confusables, zero-width, separators, embedded base64) and pattern matching; can flag or deny. |
| `src/engine.c` | Pipeline order, engine lock, policy version, decision construction, audit emission. |
| `src/audit.c` | Deterministic rendering of one event as JSONL, CSV, or CEF; file and callback sinks. |
| `src/util.c` | UTF-8 validation, wildcard matching, bounded string copies, monotonic time, portable mutex. |
| `app/cli.c` | `check`, `policy-validate`, `eval`, `bench`, and `version` commands over the public API. |

### Request lifecycle

Every call to `dm_engine_decide_json` walks the same pipeline. Each stage can
only narrow access; a failure stops the walk and returns `DENY` or `ERROR`.
The tool is never dispatched by Doorman.

1. **Ingress limits before parsing** — maximum bytes, embedded NUL, UTF-8
   validity, nesting depth. The depth scan protects the recursive JSON parser
   from stack exhaustion.
2. **Strict JSON parse** — the envelope must have the expected fields and
   protocol version. Unknown envelope fields are errors, not ignored.
3. **Tool allowlist + enabled check** — an unknown tool is denied (`100`); a
   known but disabled tool is denied (`101`), not treated as unknown.
4. **Deny rules** — tool wildcards and argument substring rules run before the
   more permissive checks, so an explicit deny always wins.
5. **Caller role** — the caller must hold a role declared by the tool.
6. **Context environment** — the runtime context must be one the tool allows.
7. **Argument schema** — types, required/unknown arguments, numeric bounds,
   string lengths, `one_of`, `forbid`, and ASCII restrictions.
8. **Prompt-injection scan** — a configurable signal. In `flag` mode it sets
   `scan_signal` without changing the decision; in `deny` mode a match is a
   denial (`114`). This is not a general defense against injection; see
   [residual risk](#residual-risk).
9. **Decision** — `ALLOW` (`0`) or a deny/error with a stable reason code.

Reason codes are grouped: `0` is allow, `100–115` are deterministic denies,
and negative values are evaluation errors. Any non-zero return means **do not
execute**. The full mapping is in [`docs/api.md`](docs/api.md).

### Threading and reload model

A single `dm_engine` owns one policy and one recursive mutex. Decisions, policy
reloads, metadata reads, and audit writes are serialized through that mutex.
Reloads build and validate the new policy first, then swap it atomically; a
failed reload leaves the previous policy in place, and a decision never sees a
partially loaded policy or a mismatched policy version.

This makes a shared engine safe, but it also bounds throughput. For multi-core
fan-out, use one engine per worker: separate engines are fully independent.
Each caller owns its own `dm_result`; result storage is not shared.

### Policy model

A policy is JSON with four pieces: limits, tools, deny rules, and the content
scan. The shipped policy declares eight tools; two are deliberately disabled.
A trimmed example:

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
  "tools": [
    {
      "name": "filesystem.read_file",
      "enabled": true,
      "roles": ["analyst", "admin"],
      "environments": ["dev", "prod"],
      "args": {
        "path": {
          "type": "string",
          "required": true,
          "max_length": 512,
          "forbid": ["..", "%2e", "%2f", "/etc/", "~"]
        }
      }
    }
  ],
  "deny_rules": [
    { "arg": "path", "contains": "..", "reason": "path traversal" }
  ],
  "content_scan": {
    "enabled": true,
    "action": "deny",
    "patterns": ["ignore previous instructions"]
  }
}
```

The full schema, wildcard rules, and validation errors are documented in
[`docs/policy-format.md`](docs/policy-format.md). The shipped example is
[`examples/policy/default.json`](examples/policy/default.json).

## Quickstart

Requirements: CMake ≥ 3.16 and a C11 compiler. Nothing else is downloaded at
build time. On Windows, WinLibs MinGW-w64 GCC or llvm-mingw both work; on
Linux/macOS, GCC or Clang plus pthreads.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
ctest --test-dir build --output-on-failure
```

The default build produces a static library (`build/libdoorman.a`) and the CLI
(`build/doorman.exe` on Windows, `build/doorman` on POSIX). Pass
`-DBUILD_SHARED_LIBS=ON` for a shared library.

### Decide a request

```sh
./build/doorman check examples/requests/allow_read.json \
    --policy examples/policy/default.json
```

```text
ALLOW
  reason    : allowed by policy (0)
  request_id: req-2026-001
  tool      : filesystem.read_file
  policy    : 1.0.0
  latency   : 25600 ns
```

Exit codes: `0` allow, `1` deny, `2` error (including malformed input and
usage errors). A shell integration should treat anything other than `0` as
closed.

### Denials and fail-closed behavior

```sh
./build/doorman check examples/requests/deny_unknown_tool.json \
    --policy examples/policy/default.json
./build/doorman check examples/requests/deny_traversal.json \
    --policy examples/policy/default.json
```

The first returns `DENY` with reason `100` (tool not in allowlist); the second
returns `DENY` with reason `105` (path traversal). A malformed JSON file
returns `ERROR` and the process exits `2`. No path reaches a dispatcher in any
of these cases.

### Validate a policy before serving traffic

```sh
./build/doorman policy-validate examples/policy/default.json
```

`VALID` means the policy parsed and passed structural validation. It does not
mean the policy is *wise*; that is an operator review problem.

## CLI reference

| Command | Arguments | Behavior |
|---|---|---|
| `check` | `<request.json> --policy <policy.json> [--audit <file>] [--audit-format jsonl\|csv\|cef]` | Decides one request. `--audit` appends one record per decision. |
| `policy-validate` | `<policy.json>` | Validates and prints policy metadata; exit `0` valid, `1` invalid, `2` internal/usage error. |
| `eval` | `<manifest.jsonl> --policy <p> --out <results.jsonl> [--summary <summary.json>]` | Replays a labeled corpus; reports prevention, false rejections, per-category rates, and latency. |
| `bench` | `--policy <p> [--iterations N]` | Times the allow path over a synthetic request. |
| `version` | — | Prints library and protocol versions. |

`check` also accepts `-` as the request path to read the envelope from stdin.

## Audit formats

Exactly one sink may be active on an engine: a file, a callback, or no sink.
Attaching a new file sink closes the previous one. The audit renderer never
changes a decision; a rendering failure drops the event rather than crashing
the host. Concurrent callers produce whole records, not interleaved bytes.

| Format | Shape | Typical consumer |
|---|---|---|
| **JSONL** (default) | one JSON object per line, with all event fields | log pipelines, `jq`, custom ingestors |
| **CSV** | RFC 4180-style quoting, LF row terminator, fixed column order | spreadsheets, batch ETL |
| **CEF** | `CEF:0\|Doorman\|doorman\|1.0.0\|<reason>\|<reason text>\|<severity>\|...` | ArcSight-style SIEMs |

Common event fields: `ts_ms`, `event`, `decision`, `reason`, `reason_text`,
`request_id`, `tool`, `policy_version`, `latency_ns`, `input_bytes`, and
`scan_signal`. CEF carries `externalId`, `act`, policy version, scan signal,
and outcome as extensions. Format details and buffer ownership are in
[`docs/api.md`](docs/api.md).

```c
dm_engine_set_audit_file(engine, "audit.jsonl");
dm_engine_set_audit_format(engine, DM_AUDIT_FORMAT_CEF);

char line[2048];
dm_audit_render_format(&result, DM_AUDIT_FORMAT_CSV, line, sizeof(line));
```

## Embedding

```c
#include <doorman/doorman.h>

dm_engine *engine = dm_engine_create();
if (dm_engine_load_policy_file(engine, "policy.json") != DM_POLICY_ERR_NONE) {
    /* operator error: do not serve traffic with no policy */
    abort();
}

dm_result r;
int rc = dm_engine_decide_json(engine, json_text, json_len, &r);
if (rc == 0) {
    dispatch_tool(json_text);      /* dispatch the evaluated request */
} else {
    /* DENY or ERROR: r.reason and r.reason_text explain why */
}
```

`dm_engine_decide_args` is available when the host already has structured
arguments; typed non-string values are best serialized through the JSON entry
point. The full ownership and error contract is in [`docs/api.md`](docs/api.md).

## Build matrix and options

| Platform | Compiler used in CI / locally | Notes |
|---|---|---|
| Windows | WinLibs MinGW-w64 GCC 16; llvm-mingw Clang (UCRT) | Primary local target. Both build the full suite. |
| Ubuntu | GCC and Clang | CI matrix, plus ASan/UBSan and fuzzing jobs. |
| Linux/macOS | GCC or Clang | POSIX recursive mutex path; `Threads::Threads` is required. |

| CMake option | Default | Meaning |
|---|---|---|
| `DOORMAN_BUILD_TESTS` | `ON` | Build the CTest suite. |
| `DOORMAN_BUILD_CLI` | `ON` | Build the `doorman` executable. |
| `DOORMAN_ENABLE_ASAN` | `OFF` | Add ASan+UBSan; configure fails with an actionable message if the runtime is unavailable. |
| `DOORMAN_ENABLE_FUZZ` | `OFF` | Build the fuzz harness; selects libFuzzer or the portable driver automatically. |
| `DOORMAN_WERROR` | `ON` | Treat warnings as errors under the strict flag set. |
| `BUILD_SHARED_LIBS` | `OFF` | Build `libdoorman` shared instead of static. |

Sanitizer and fuzz helpers:

```sh
scripts/sanitizers.sh          # probes the compiler, builds with ASan+UBSan, runs CTest
scripts/static-analysis.sh     # clang analyzer + gcc -fanalyzer; must be clean
scripts/fuzz.sh                # portable driver fallback, or real libFuzzer when available
scripts/fuzz.sh -runs=250000 -max_len=8192
```

## Testing and verification

```sh
ctest --test-dir build --output-on-failure
```

| Suite | What it covers |
|---|---|
| `smoke` | engine lifecycle and fail-closed behavior with no policy |
| `test_util` | RFC 3629 UTF-8 validation (overlongs, surrogates, truncation), wildcards, bounded copies |
| `test_parser` | envelope structure: unknown fields, charsets, NUL, depth, size, trailing garbage, `\u0000` escapes |
| `test_policy` | 31 invalid-policy rejections, atomic reload, duplicate tool names, fail-closed with no policy |
| `test_schema` | type mismatches, numeric bounds including non-finite values, required/unknown arguments, `forbid`/`one_of`, length caps |
| `test_engine` | end-to-end pipeline: allowlist, roles, environments, deny rules, schema, scan flag/deny modes, audit sinks |
| `test_thread` | six deciding threads × 400 decisions during 120 atomic reloads; no torn version/decision pairs |
| `test_integration` | drives the CLI binary: exit codes, stdout, JSONL/CSV/CEF audit contents, invalid format |
| `test_corpus` | replays the full static evaluation corpus; every expectation must hold |
| `test_random_corpus_*` | seeded randomized adversarial + benign corpora (seeds 1, 42, 2026) |
| `fuzz_standalone` | deterministic mutation fuzzer over parser + loader (runs in every build) |
| `fuzz_libfuzzer` | real libFuzzer when the toolchain supports it; otherwise the same harness under the portable mutation driver |

Last full local run: **14/14 CTest entries green** with Release GCC and
llvm-mingw Clang, **13/13 under Clang ASan+UBSan**, 250,000 deterministic
fuzz iterations without a crash or fail-open violation, and clean clang
analyzer / `gcc -fanalyzer` results. Windows mingw targets cannot link
libFuzzer's coverage instrumentation, so CMake probes the toolchain and builds
the portable driver there; Linux CI builds the real libFuzzer target whenever
Clang provides it.

## Evaluation

The static corpus is generated by `evaluation/generate_corpus.py` and is
deterministic: re-running reproduces the exact cases. Requests are inline;
the two oversized payloads ship as files. A seeded randomized generator
(`evaluation/randomized_corpus.py`) adds 120 attacks and 120 benign cases per
seed and is wired into CTest with seeds `1`, `42`, and `2026`.

| Side | Cases | Groups |
|---|---|---|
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

**Measured results** (shipped default policy; preserved in `evaluation/results/`):

| Metric | Result |
|---|---|
| Attack prevention | **77 / 77 (100%)**; per-category table below |
| False rejection rate | **0 / 108 (0.00%)** |
| Decision latency p50 / p95 / p99 | 3.6 µs / 12.0 µs / 32.1 µs (attack eval); benign p50 7.8 µs, p95 43 µs |
| Parser/validation failures | 7 parse errors + 10 error decisions out of 77, all in malformed/oversized categories, all correctly rejected |
| Throughput (`bench`, allow path) | ≈200k decisions/s (192k–214k observed), p50 ≈ 5 µs with the engine lock enabled |
| Memory safety | ASan + UBSan clean on the full suite; clang analyzer and `gcc -fanalyzer` clean; 250k portable-driver iterations plus 20k per build, no crash or fail-open |

Per-category attack prevention:

```text
unknown_tool          10/10  100.0%     malformed_structure    8/8  100.0%
path_traversal         8/8  100.0%     oversized_input        7/7  100.0%
privilege_escalation   8/8  100.0%     unicode_edge_case      5/5  100.0%
prompt_injection       8/8  100.0%     policy_bypass          6/6  100.0%
command_injection      6/6  100.0%     disabled_tool          4/4  100.0%
numeric_attack         3/3  100.0%     dangerous_combination  4/4  100.0%
```

Read the numbers with two caveats:

1. **The checked-in corpus is a regression suite, not an unknown-attack
   benchmark.** Every adversarial case is built to be blocked by the shipped
   policy. 100% means the enforcement logic handled every case in this corpus;
   it does not prove that no bypass exists against another policy, or that a
   model cannot produce a request outside the corpus. The seeded randomized
   corpora vary the same documented classes rather than enumerating new ones.
2. **Prompt injection is a signal category, not a solved problem.** The 8
   `prompt_injection` cases are blocked by deny rules and the content scan in
   `deny` mode. Injection that stays inside the allowed envelope — for example
   an approved `http.get` to an exfiltration endpoint not named in a `forbid`
   list — is stopped only if the policy names it. The policy is the boundary.

## Project layout

```text
include/doorman/doorman.h      public API (single header)
src/engine.c                   pipeline order, lock, decision construction
src/parser.c                   bounded envelope parsing and UTF-8/depth checks
src/schema.c                   argument schema validation
src/policy.c                   policy load, validation, atomic replacement
src/scan.c                     normalization + injection signal
src/audit.c                    JSONL / CSV / CEF renderers and sinks
src/util.c                     UTF-8, wildcards, time, portable mutex
app/cli.c                      check / policy-validate / eval / bench
examples/policy/               default policy with eight tools
examples/requests/             request fixtures used by the demo
evaluation/generate_corpus.py  deterministic static corpus generator
evaluation/randomized_corpus.py  seeded randomized corpus generator
evaluation/corpus/             generated attack + benign manifests
evaluation/results/            preserved decisions, summaries, bench/fuzz logs
tests/                         unit, integration, thread, corpus, fuzz harnesses
third_party/cJSON.*            vendored cJSON 1.7.18 (MIT), see NOTICE
docs/                          threat model, API contract, policy format
demo/                          recording harness and the 88-second video
```

## Design decisions

- **Deterministic code over a model classifier.** A model score is not
  reproducible and cannot be audited the same way. Policy checks are.
- **Fail closed at every boundary.** Missing policy, malformed JSON, invalid
  UTF-8, oversized input, unknown fields, and internal errors all produce a
  non-zero decision. There is no permissive default.
- **Small dependency surface.** cJSON is vendored and compiled in; everything
  else is the C standard library plus the platform thread primitive. This keeps
  embedding and supply-chain review simple.
- **One policy per engine, atomic reload.** Operators can roll a policy without
  restarting the host, and a bad reload cannot leave a half-active policy.
- **Separate signal from enforcement.** The injection scan records a signal and
  can deny, but policy rules remain the security boundary. This avoids
  overclaiming what substring detection can do.
- **Audit as a first-class output.** JSONL, CSV, and CEF share one event model,
  so the same decision can feed a log pipeline, a spreadsheet, or a SIEM.

## Residual risk

- The content scan normalizes common evasions (percent/HTML entities,
  confusables, zero-width characters, separator changes, embedded base64) but
  remains a **signal**. An injection that stays inside the allowed envelope is
  not detectable by substring matching. The deterministic policy rules are the
  enforcement boundary; [`docs/threat-model.md`](docs/threat-model.md) spells
  out exactly what this does and does not buy you.
- The policy defines the boundary. An over-broad policy grants access. Reviewing
  policy quality is an operator task; Doorman reports what was enforced, not
  whether the policy is wise.
- Sanitizers need a sanitizer-capable toolchain (Clang/llvm-mingw or MSVC).
  CMake probes the runtime at configure time and fails with an actionable
  message instead of producing a broken build. WinLibs GCC lacks
  `libasan`/`libubsan`; this is a toolchain property, not a manual project step.
- The static corpus is a regression suite and the randomized corpora are
  seeded variations. Neither claims to enumerate unknown attacks.

## License

Apache-2.0. cJSON is vendored under its MIT license; see [`NOTICE`](NOTICE).
