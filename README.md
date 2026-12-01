# AI Security Harness

An autonomous, evidence-first security testing harness written in Rust. Agents
propose ranked hypotheses, a single adapter trait runs the tools, every attempt
lands in an append-only SQLite ledger, and nothing is called a finding until an
independent replay inside a disposable container produces a machine-checkable
proof artifact.

Built for lab and localhost targets only. The scope guard refuses active tools
on anything that is not loopback/Docker.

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
             │ mock · …         │      │ proofs           │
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
  run's token. Verdicts carry a `data_leak`, `callback`, `auth_bypass` or
  `code_exec` proof artifact.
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

- Verification implements five live verifiers: IDOR replay, out-of-band SSRF
  callbacks, auth bypass (anonymous control plus two customer sessions), code
  execution (injected shell payload plus callback listener) and a binary crash
  verifier (sample re-run under AddressSanitizer in a networkless container). The
  callback verifier drives Juice Shop's multipart `/profile/image/url` sink (and
  generic URL parameters for other targets); the code-exec verifier confirms
  against the deliberately vulnerable `tests/fixtures/cmd_lab` image and discards
  its sanitised route; the crash verifier confirms on `tests/fixtures/crash_lab`
  and discards the bounded equivalent. Classes without a verifier (for example
  XSS) are skipped, not confirmed.
- Chain reasoning is rule-based by default and Claude-backed when
  `planner.backend = "llm"`. The LLM planner and LLM chain reasoner are covered
  by request/parse tests only; they have not been run against a live key in this
  environment.
- The report is a standalone markdown pentest export: scope, method, chains,
  severity-grouped findings with reproduction steps, and the cost / FP summary.
  The dashboard additionally shows a live false-positive rate over verified
  candidates (pending candidates never count).
- The Burp adapter reads proxy history through a loopback bridge; Burp Community
  has no scanner/REST API, so live Burp scanning needs Burp Professional.
- Adapter coverage is nuclei, burp (proxy history), radare2 (static binary
  analysis) and mock. semgrep, ghidra and ffuf/sqlmap/nmap are not implemented;
  `semgrep` is also not installed on this machine.
- The Tier 3 autonomous-browser step is not implemented (headless Chromium is
  installed, but no adapter drives it).
- The dashboard is read-only and intended for loopback use; it is not hardened
  for multi-user or internet exposure.
