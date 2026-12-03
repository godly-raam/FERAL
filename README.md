# FERAL

A code-assisted, multi-role web/API exploit **verification** harness written in
Rust. FERAL runs a closed loop — discover, plan, execute, verify — and only
calls something a finding when an independent replay inside a disposable
container produces a machine-checkable proof artifact. Scan noise is the
default outcome; a proof is the exception.

Scope is deliberately narrow: authenticated Web/API discovery plus
deterministic SAST-to-DAST verification. There is no binary exploitation, no
fuzzing engine and no report-only mode that trusts a scanner.

## Quickstart

```bash
# build
cargo build --release          # binary: target/release/harness

# offline end-to-end demo, no API key, no host installs
docker compose up --build
cat reports/juice-shop.md
```

Against your own lab target:

```bash
cp configs/engagement.example.toml configs/lab.toml
$EDITOR configs/lab.toml         # scope, roles, tools, ledger
./target/release/harness engage --config configs/lab.toml
./target/release/harness report --config configs/lab.toml --format markdown
```

Other commands:

```bash
harness ingest  --config configs/lab.toml --file api.json --file session.har
harness verify  --config configs/lab.toml --sarif semgrep.sarif
harness code    --config configs/lab.toml --target ./src --rules auto
harness serve   --config configs/lab.toml          # loopback dashboard
harness report  --config configs/lab.toml --format sarif --out out.sarif
```

The scope guard refuses active tools on hosts that are not loopback or
Docker-internal names. Destructive methods (`DELETE`, `PURGE`) and the
per-target request rate are enforced in Rust, not in a prompt.

## engagement.toml: roles and request templates

Roles are named actors (`anon` is implicit). Each role either carries static
headers or replays a login flow; captured values become `{placeholders}` in
later steps, headers and verifier templates.

```toml
[[verify.auth.roles]]
name = "user_a"
email_template = "feral-a-{nonce}@example.test"
password = "Harness-Passw0rd!"
headers = { Authorization = "Bearer {token}" }

[[verify.auth.roles.login]]
method = "POST"
path = "/api/Users"
body = { email = "{email}", password = "{password}" }
capture_name = "uid"
capture_pointer = "/data/id"

[[verify.auth.roles.login]]
method = "POST"
path = "/rest/user/login"
body = { email = "{email}", password = "{password}" }

[[verify.auth.roles.capture]]
name = "token"
pointer = "/authentication/token"
```

- `capture` reads a JSON pointer from the last login response; set `header`
  instead to read a response header.
- Login steps and verifier requests accept any method, custom headers, a query
  string in `path`, and a JSON body. Form bodies can be sent by setting
  `Content-Type: application/x-www-form-urlencoded` in the step headers.
- Captured identifiers (never tokens) are used to attribute leaked data to an
  account. A cross-account read is only confirmed when the response carries the
  other role's identifiers, the anonymous control is denied, and the
  own-object and missing-object controls behave.
- Every HTTP client uses `redirect::Policy::none()`, so a `302` to `/login` is
  an authentication boundary, not a signed-in `200`.

Planner providers:

| provider | use |
| --- | --- |
| `mock` | deterministic baseline, no network, used by the demo and CI |
| `anthropic` | `claude-sonnet-4-6`, needs `HARNESS_LLM_API_KEY` |
| `openai_compatible` | Ollama, vLLM, OpenRouter, OpenAI via `base_url` |
| `replay` | recorded cassettes, no key, fully reproducible |

```toml
[planner]
backend = "llm"
provider = "openai_compatible"
base_url = "http://127.0.0.1:11434/v1"
model = "llama3.1"
api_key_env = ""
```

## Authoring a skill

Skills are plain Markdown with YAML frontmatter. There are no embeddings: a
skill is injected only when recon or code analysis produces a matching
technology, vulnerability class or route trigger.

```
~/.feral/skills/*.md     user-wide playbooks
.feral/skills/*.md       engagement-local playbooks
.feral/notes.md          engagement notes, always included (bounded)
```

```markdown
---
name: access-control-and-session
vuln_classes: idor, auth_bypass
triggers: basket, order, invoice, admin
tech: express, node
---

# Access control

- Swap numeric object ids between two accounts and require the other
  account's identifiers in the response.
```

Point `skills.dir` at a repository directory (for example `methodology/`) to
ship playbooks with an engagement. `skills.max_chars` caps the injected body.

## Architecture

```
engagement.toml ──▶ config (scope, roles, tools, budget, sandbox)
                            │
                            ▼
       ┌──────────── closed loop (crates/core) ─────────────┐
       │ discovery/import ─▶ AttackSurface (SQLite ledger)  │
       │        │                                           │
       │        ▼                                           │
       │ planner (mock | anthropic | openai | replay)       │
       │   + matched skills only                            │
       │        │                                           │
       │        ▼                                           │
       │ concurrent adapters (http, burp, nuclei, semgrep,  │
       │   mcp) ─▶ FoundCandidate                           │
       │        │                                           │
       │        ▼                                           │
       │ verify (crates/verify): fresh container per case   │
       │   IDOR · auth bypass · SSRF · code exec · code vuln│
       │        │                                           │
       │        ▼                                           │
       │ Confirmed + ProofArtifact, or Discarded + reason   │
       └────────────────────────────────────────────────────┘
                            │
                            ▼
             Markdown · JSON · SARIF 2.1.0 · dashboard
```

Design rules:

- **One adapter trait.** `SecurityTool` (`crates/core/src/tool.rs`) is the only
  way a tool runs. Adapters are interchangeable: native HTTP, passive Burp REST
  bridge, nuclei, semgrep, or any MCP server declared in `engagement.toml`.
- **Typed state, not a scratchpad.** Endpoints, identities, hypotheses and
  verdicts are rows in `crates/core/src/ledger.rs`. Sub-agents summarize into
  those rows; raw response bodies and scanner logs never enter the supervisor
  context. Dedupe keys are `(method, normalized route, parameter, class,
  actor)`, so one domain can hold many real findings.
- **Budgeted concurrency.** In-flight tasks lease tokens atomically
  (`AtomicU64`) before dispatch and settle afterwards, so `max_concurrency`
  runs at full width while `budget.max_tokens` remains a hard cap.
- **Nothing confirmed without proof.** Each verifier re-runs in a fresh,
  auto-removed container on a random loopback port with cap-drop, no-new-
  privileges, memory/PID caps and an optional read-only root filesystem.
- **Actionable output.** Every confirmed finding carries a copy-pasteable
  `curl` replay (credentials masked), side-by-side role evidence and a
  structural diff.

## Repository layout

| path | contents |
| --- | --- |
| `crates/core` | config, scope/rate policy, ledger, planner providers, skills, closed loop |
| `crates/verify` | auth context, request templates, JSON diffing, verifiers, sandbox |
| `crates/adapters` | `web` (native HTTP + OpenAPI/HAR/Burp/SARIF import), `burp`, `nuclei`, `semgrep`, `mcp`, `mock` |
| `crates/cli` | `harness` binary, reporting (Markdown/JSON/SARIF), benchmark runner |
| `crates/api` | read-only ledger dashboard |
| `methodology` | example progressive skill playbook |
| `benchmarks` | local lab cases with known results |

## Testing

`cargo test --workspace` runs unit tests plus Docker-backed integration tests
for the Juice Shop roles and the bundled command-injection and SSRF lab images.
The `mock` planner and `replay` provider keep orchestration tests offline; no
API key is needed for CI.

## Status and limitations

- Live-verified locally: IDOR, auth bypass, SSRF callback and code execution
  against Juice Shop and the lab images; code-vuln verification against the
  semgrep fixture; Markdown/JSON/SARIF export.
- The Anthropic/OpenAI-compatible planner paths are covered by request and
  parsing tests only; no live key was available while building this. The
  deterministic `mock` planner and `replay` provider need no key.
- The dashboard is read-only and loopback-only.
- Active tools are restricted to loopback and Docker-lab targets by design;
  public-host scanning is out of scope.

## License

Apache-2.0. See [LICENSE](LICENSE).
