# AI Security Harness

An autonomous, evidence-first security testing harness written in Rust. Agents
propose ranked hypotheses, a single adapter trait runs the tools, every attempt
lands in an append-only SQLite ledger, and nothing is called a finding until an
independent replay inside a disposable container produces a machine-checkable
proof artifact.

Built for lab and localhost targets only. The scope guard refuses active tools
on anything that is not loopback/Docker.

## Status at a glance

- **Live-verified here:** IDOR, SSRF callback, auth bypass and code execution
  verifiers against Juice Shop and the bundled lab images; the ASan crash
  verifier and the semgrep/code-vuln verifier against their fixtures; chains
  against Juice Shop; the dashboard's false-positive metric.
- **Deferred, not live-run:** the Claude planner and Claude chain reasoner. They
  are covered by request/parse tests only, because no `HARNESS_LLM_API_KEY` is
  available in this environment. Everything else works with the deterministic
  rule-based planner and needs no API key.
- **Deferred, not implemented:** a browser-driving adapter (headless Chromium is
  installed but nothing drives it yet).

## Architecture

```
                    ┌──────────────────────────────┐
 engagement.toml ──▶│ config (scope, tools, budget) │
                    └──────────────┬───────────────┘
                                   ▼
              ┌────────────────────────────────────────┐
              │ planner                                 │
              │  mock | Claude tool-use | methodology   │◀── SQLite vector store
              └──────────────────┬─────────────────────┘    (chunk + embed + top-k)
                                 ▼
              ┌────────────────────────────────────────┐
              │ orchestrator                            │
              │  claim dedup · concurrency · budget     │
              └───────┬─────────────────────────┬──────┘
                      ▼                         ▼
             ┌─────────────────┐      ┌──────────────────┐
             │ SecurityTool     │      │ ledger (SQLite)  │
             │ nuclei · burp    │─────▶│ attempts         │
             │ radare2·semgrep  │      │ proofs           │
             └─────────────────┘      └────────┬─────────┘
                                               ▼
                                    ┌──────────────────────┐
                                    │ verifier             │
                                    │ fresh Docker per case│
                                    └──────────┬───────────┘
                                               ▼
                                  confirmed + proof, or discarded
                                               ▼
                                   report.md · live dashboard (SSE)
```

### Design rules

- **One adapter trait.** Every tool implements `SecurityTool`
  (`crates/core/src/tool.rs`): name, capabilities, `invoke`. The orchestrator
  picks the least intrusive enabled adapter that covers the hypothesis class and
  never hardcodes a tool name.
- **Structured ledger, not a shared scratchpad.** `crates/core/src/ledger.rs`
  stores typed attempts. Agents dedup against it, runs resume from it, and the
  dashboard/report read it. Attempt rows are append-only; the only mutation is a
  verifier verdict (`found_candidate` → `confirmed`/`discarded`), and the proof
  row is written first.
- **Nothing is confirmed without proof.** `crates/verify` replays a candidate in
  a fresh, auto-removed container on a random loopback port. The IDOR verifier
  registers two throwaway accounts and requires a cross-account read plus an
  own-object and a missing-object control; a 200 alone never confirms. The
  callback verifier starts a host listener, mints a per-run token, drives the
  target's URL sink, and confirms only when the target fetches that exact token
  (with an unsent control token checked too). The auth-bypass verifier compares
  no session, a plain customer session and a second account: it confirms only
  when the anonymous control is denied yet the customer session is served another
  account's data (horizontal) or privileged account records (vertical), and
  discards correctly protected endpoints with the expected-vs-actual status. The
  code-exec verifier splices shell payloads into the candidate parameter and
  confirms only when the isolated target executes one and calls back with this
  run's token. The semgrep/code-vuln verifier generates a reproduction program,
  runs it in a networkless container against the vulnerable source and again
  after applying the proposed fix, and confirms only when the effect is present
  in the first run and absent in the second. Verdicts carry a `data_leak`,
  `callback`, `auth_bypass`, `code_exec` or `code_vuln` proof artifact.
- **Chains are graphs of verified steps.** A second pass over confirmed rows
  proposes escalations (a privileged listing exposing object ids, a URL sink
  exposing internal services). Each proposal is written back as a
  `found_candidate` with a shared `chain_id` and must survive its own verifier;
  the report renders the sequence, never a narrative. `chain` runs the pass with
  the rule reasoner, or Claude when the planner is `llm`.
- **Bounded context.** `crates/rag` chunks markdown playbooks, embeds them with
  a deterministic local hashing embedder (no API key), and retrieves top-k.
  A 3.5 MB playbook and a 1 KB playbook inject the same bounded slice
  (~1.2 KB cap; measured 1,000 vs 1,200 chars).
- **Budgets, not logs.** Caps are checked before every dispatch. Tool
  invocations use pre-commit accounting: one is reserved at dispatch and
  refunded if the step never reaches an adapter. Tokens settle when a step
  completes, so a token-capped run serializes steps to keep the cap exact rather
  than letting concurrent steps overshoot it. Hitting a cap halts the run and
  reports partial results.

## Why Rust

- One static binary for the CLI, dashboard and report; no runtime, no JVM, no
  Python venv to keep alive on an operator's laptop.
- The ledger, adapter registry and proof types are compiler-checked, so a new
  adapter cannot silently emit an unparseable finding into the ledger.
- Predictable latency and memory with 8 concurrent long scans, and no GC pause
  while a wall-clock timeout is being enforced.
- Embedded SQLite (`sqlx`) keeps the whole state on disk with no service to
  deploy; Docker access is a typed client (`bollard`), not shelled-out text.

## Quick start

Prerequisites: Rust toolchain, Docker daemon, and (for live scans) nuclei with
templates. The sample target is OWASP Juice Shop:

```bash
docker run -d --name juice-shop -p 127.0.0.1:3000:3000 bkimminich/juice-shop:latest
```

Run an engagement, then independently verify every candidate:

```bash
cargo run -q -- engage  --config configs/engagement.example.toml
cargo run -q -- verify  --config configs/engagement.example.toml
```

Static source scan: semgrep turns each hit into its own ledger row, and
`verify` replays it with a generated reproduction (see
[Code scanning](#code-scanning-semgrep) for the required settings):

```bash
cargo run -q -- code   --config configs/engagement.example.toml \
  --target crates/verify/tests/fixtures/semgrep_lab \
  --rules  crates/verify/tests/fixtures/semgrep_lab/rules
cargo run -q -- verify --config configs/engagement.example.toml
```

Second planning pass: propose multi-step chains from the confirmed findings, then
replay each proposed step through its own verifier:

```bash
cargo run -q -- chain   --config configs/engagement.example.toml
cargo run -q -- verify  --config configs/engagement.example.toml
cargo run -q -- report  --config configs/engagement.example.toml
```

Plan from a methodology playbook instead of the baseline planner:

```bash
cargo run -q -- engage --config configs/engagement.example.toml \
  --methodology methodology/idor-checklist.md
```

Live dashboard (read-only, loopback):

```bash
cargo run -q -- serve --config configs/engagement.example.toml --bind 127.0.0.1:8081
# http://127.0.0.1:8081  — live ledger + proof artifacts over SSE
```

Markdown report and a lab benchmark:

```bash
cargo run -q -- report --config configs/engagement.example.toml --out state/report.md
cargo run -q -- benchmark --benchmark benchmarks/juice-shop.yaml
```

Budget caps and adapter allowlists can be set in the config file
(`[budget]`, `[tools]`) or overridden per run:

```bash
cargo run -q -- engage --config configs/engagement.example.toml \
  --tools nuclei --budget-invocations 20 --budget-tokens 250000
```

## Verifiers

Every row in the ledger is replayed by the verifier registered for its class.
A verifier only produces a proof artifact; if it cannot, the row is either
discarded with the reason it found or left pending.

| verifier | class | what it requires before confirming | proof kind |
|---|---|---|---|
| IDOR | `idor` | two throwaway accounts registered, a cross-account read, plus an own-object and a missing-object control | `data_leak` |
| Callback | `ssrf` | a host listener, a per-run token, the target fetching that exact token, and an unsent control token that never arrives | `callback` |
| Auth bypass | `auth_bypass` | the anonymous control is denied first, then a customer session is served another account's data (horizontal) or privileged records (vertical) | `auth_bypass` |
| Code execution | `rce` | a shell payload spliced into a parameter executes and calls back with this run's token; the run fails if the token is never sent | `code_exec` |
| Crash (binary) | `rce` (`<binary>:import/…`) | the sample re-run under AddressSanitizer exits non-zero *and* prints a sanitizer signature, for one bounded input | `code_exec` |
| Code vuln (semgrep) | any class on a semgrep row | the generated reproduction shows the flaw against the source tree and stops showing it after the proposed fix is applied | `code_vuln` |

A status code or a scanner match alone never confirms anything; only the proof
artifact written by `crates/verify` does.

## Chains

A chain is a graph of independently verified rows, not a narrative. Every
ledger row has an optional `chain_id`. The `chain` pass reads confirmed rows,
proposes escalations (a privileged listing that exposes object ids, a URL sink
that exposes internal services), writes each proposal back as a
`found_candidate` carrying the shared `chain_id`, and links the parent rows to
that id. Each proposed step must then survive `verify` on its own; a chain in the
report shows which steps were confirmed, which were discarded, and why. Chain
reasoning is rule-based by default and uses Claude only when
`planner.backend = "llm"`.

## Live false-positive rate

The dashboard (`serve`) shows a `false_positive_rate` metric over verified rows
only: `discarded / (confirmed + discarded)`. Pending `found_candidate` rows never
count, so a run in progress cannot look clean or dirty because of work that has
not been replayed yet. The same number is in the report as `verification
false-positive rate`.

## Running the crash verifier

The binary/RE path needs a sanitizer-instrumented image and the sample path
inside it:

```bash
docker build -q -t harness-crash-lab:v1 crates/verify/tests/fixtures/crash_lab
```

```toml
[verify]
crash_image = "harness-crash-lab:v1"   # without it, binary candidates are skipped
crash_binary = "/vuln"                 # path of the sample inside that image
```

`radare2` produces the candidates (`tools.enabled = ["radare2"]` with a binary
path as scope target); the verifier re-runs the sample with a bounded input set
in `--network none` and confirms only on a non-zero exit plus an AddressSanitizer
signature.

### Code scanning (semgrep)

```bash
# install once
pipx install semgrep

cargo run -q -- code --config configs/engagement.example.toml \
  --target ./some/source/tree --rules auto
```

Every result becomes a ledger row located at `<file>:<line>#semgrep:<rule id>`.
Verification needs the runtime image and the code root:

```toml
[verify]
code_image = "python:3.12-slim"   # interpreter that runs the reproduction
code_root  = "./some/source/tree"
```

The reproduction recipe (`<code_root>/.harness/probes.json`) is written by the
tester and keyed by rule id. It names the callable to drive and the payload (or
the constant to measure) plus the proposed fix as a `find`/`replace` pair; the
verifier generates the script, runs it in a networkless container on a copy of
the tree, and then re-runs it with the fix applied. No recipe, or no fix, means
no proof: the row stays pending. semgrep's own default `.semgrepignore` skips
`test/`, `vendor/` and similar trees, so point `--target` at the source root; a
scan that reads zero files is an error, never an empty success.

## Benchmarks

`benchmarks/juice-shop.yaml` runs a live nuclei scan against local Juice Shop,
then replays a known IDOR (`/rest/basket/7`) and a known noisy false positive
(`/api/Products/1`) in disposable containers.

Measured on 2026-11-30 (Juice Shop v20.5.0, nuclei 14,484 templates, Docker local,
mock planner so the numbers isolate scan + verification cost):

| metric | value |
|---|---|
| wall clock (scan + verification) | 103.5 s |
| adapter invocations | 1 nuclei scan (94.4 s) |
| verified candidates | 2 seeded lab cases |
| labs solved / attempted | 1 / 2 (IDOR confirmed) |
| false positives discarded | 1 (`/api/Products/1`) |
| verification false-positive rate | 50% |
| tool-seconds per confirmed finding | 94.4 s |
| tokens per confirmed finding | 0 (no LLM used in this benchmark) |

The nuclei scan itself surfaced one candidate whose class (recon) has no
verifier yet, so it was reported as skipped rather than confirmed or discarded.
That is deliberate: unknown classes are never silently dropped. With the Claude
planner the same run adds `usage.input_tokens + usage.output_tokens` per plan to
the ledger and the budget.

Reproduce with `cargo run -q -- benchmark --benchmark benchmarks/juice-shop.yaml`.
Results are written to `benchmarks/reports/<name>.md`, including per-finding
proof artifacts, tokens, tool-seconds and the verification false-positive rate.

`benchmarks/portswigger-labs.yaml` is a template: PortSwigger labs are public,
and the scope guard refuses active tools outside loopback, so expose the lab on
a local port before running it.

## Adding an adapter

1. Implement `SecurityTool` in a new crate under `crates/adapters/<name>`:
   declare `name`, `capabilities` (which `VulnClass` values it can attempt and
   whether it is passive or active), and `invoke` returning `ToolOutput` with
   structured `Finding`s. Parse raw tool output inside the adapter; raw text
   never reaches the planner or the LLM.
2. Add a deterministic test with a fixture of the tool's real output.
3. Register it in `build_registry` in `crates/cli/src/main.rs` and add its name
   to `tools.enabled` in the engagement config. Unknown names fail loudly
   rather than running with fewer tools than configured.

## Guardrails

- Active adapters only run against loopback/Docker targets; the scope guard
  rejects everything else before invocation.
- Secrets come from `.env` only (`HARNESS_LLM_API_KEY`); a missing key is a hard
  error, never an empty default.
- Verification containers are disposable, bound to `127.0.0.1` on a random
  port, and force-removed after each candidate.
- No real bug-bounty scope is configured anywhere in this repository.

## Status / limitations

- Verification implements six live verifiers: IDOR replay, out-of-band SSRF
  callbacks, auth bypass (anonymous control plus two customer sessions), code
  execution (injected shell payload plus callback listener), a binary crash
  verifier (sample re-run under AddressSanitizer in a networkless container) and
  a semgrep/code-vuln verifier (generated reproduction plus fix differential).
  The callback verifier drives Juice Shop's multipart `/profile/image/url` sink
  (and generic URL parameters for other targets); the code-exec verifier
  confirms against the deliberately vulnerable `tests/fixtures/cmd_lab` image and
  discards its sanitised route; the crash verifier confirms on
  `tests/fixtures/crash_lab` and discards the bounded equivalent; the code-vuln
  verifier confirms a shell injection and a hardcoded token on
  `tests/fixtures/semgrep_lab` and discards a hit whose payload is ignored.
  Classes without a verifier (for example XSS) are skipped, not confirmed.
- Chain reasoning is rule-based by default and Claude-backed when
  `planner.backend = "llm"`. **The LLM planner and LLM chain reasoner have never
  been run live here**: no `HARNESS_LLM_API_KEY` was available, so they are
  covered by request/parse tests only. Treat every LLM-driven number as
  unmeasured until you run it with your own key.
- The report is a standalone markdown pentest export: scope, method, chains,
  severity-grouped findings with reproduction steps, and the cost / FP summary.
  The dashboard additionally shows a live false-positive rate over verified
  candidates (pending candidates never count).
- The Burp adapter reads proxy history through a loopback bridge; Burp Community
  has no scanner/REST API, so live Burp scanning needs Burp Professional.
- Adapter coverage is nuclei, burp (proxy history), radare2 (static binary
  analysis), semgrep (static source analysis) and mock. Ghidra and
  ffuf/sqlmap/nmap are not implemented. `semgrep` is an external dependency
  (`pipx install semgrep`); the adapter fails loudly when it is missing.
- Code-vuln reproduction recipes are per rule and per project
  (`.harness/probes.json`); the verifier does not invent a call graph, so an
  unmapped rule leaves its row pending rather than guessing.
- The Tier 3 autonomous-browser step is not implemented (headless Chromium is
  installed, but no adapter drives it).
- The dashboard is read-only and intended for loopback use; it is not hardened
  for multi-user or internet exposure.
