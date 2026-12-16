# FERAL

A code-assisted, multi-role web/API exploit **verification** harness written in
Rust. FERAL runs a closed loop — discover, plan, execute, verify — and only
calls something a finding when an independent replay inside a disposable
container produces a machine-checkable proof artifact. Scan noise is the
default outcome; a proof is the exception.

Scope is deliberately narrow: authenticated Web/API discovery plus
deterministic SAST-to-DAST verification. There is no binary exploitation, no
fuzzing engine and no report-only mode that trusts a scanner. Earlier
prototype binary and crash-triage experiments (`radare2`/ASAN) were
intentionally removed during the v0.1 architecture refactor, so the harness
stays focused on deterministic web, API and SAST verification. Every lead ends
in one of four transparent states — Confirmed, Likely, Rejected or
Inconclusive — so an unverified signal never reads as a proven finding.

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
harness auth import --role user_a --playwright state.json --out secrets/role.toml
harness mcp     --config configs/lab.toml --state .feral
harness fix     --config configs/lab.toml --repo ./src --proof <uuid> \
                --rebuild-cmd "make" --out fix.patch
```

### Projects, cleanup and local tooling

Register an engagement once, then run commands without `--config` or `--state`:

```bash
feral project add lab --config configs/lab.toml --state .feral --workflow full
feral use lab
feral engage                       # resolves active project
feral project list
feral gc --days 7                  # remove old feral temp dirs and build caches
```

`feral serve` now ships a self-contained live DAG dashboard: `GET /api/graph`
returns the manifest, ingestion, MatrixSweep, subagent, verdict and attestation
nodes; `GET /api/events` streams one-second graph snapshots over SSE. The UI
supports pan/zoom, Fit View (`Space`), auto-follow, node inspector drawers with
curl PoCs and SHA-256 evidence digests, verdict filters (`1`-`4`) and a coverage
matrix toggle. It embeds all HTML/CSS/JS with no CDN or npm dependencies.

Host tools are off by default. Enable allowlisted local binaries and custom
recon adapters in the config:

```toml
[system_clearance]
level = "allowlist"            # none | allowlist | interactive | full_device
allowed_binaries = ["sh", "curl"]
max_runtime_secs = 60

[[tools.custom]]
name = "local-recon"
binary = "sh"
args = ["-c", "printf '%s\\n' '{{target}}/api/internal/orders/42'"]
parser = "line_url"            # jsonl_url | line_url | regex:<PATTERN>
default_class = "idor"
```

Every custom-tool invocation is scope-checked, logged in `device_actions` and
included in `feral attest` (`device_action_count`). The planner supports
`[planner] creativity = "balanced" | "creative"`; creative mode nudges the
plugged-in model toward multi-step `extract -> inject` setup chains and probes
of shadow routes while Rust scope checks and differential verifiers remain the
truth gate.

### Verified patches (`harness fix`)

`harness fix` turns one confirmed proof into a minimal source patch. It reads
the vulnerable source around the finding, asks the planner model for a unified
diff, applies it to an isolated temp copy of `--repo`, runs `--rebuild-cmd` in
that copy, then retests the proof. It writes the `.patch` only when the
baseline retest is `still_vulnerable` and the patched retest is `remediated`.
Otherwise it exits with an error and writes nothing. Your working repository is
never modified. Without `--out`, the patch goes to
`<ledger dir>/fixes/<proof id>.patch`.

### MCP server (Claude Code / Cursor)

`harness mcp` serves verification, retest, SARIF ingestion and coverage over
stdio. Logs go to stderr; stdout carries only JSON-RPC.

Add it to a client's `mcpServers` block:

```json
{
  "mcpServers": {
    "feral": {
      "command": "/absolute/path/to/harness",
      "args": [
        "mcp",
        "--config", "/absolute/path/to/configs/lab.toml",
        "--state", "/absolute/path/to/.feral"
      ]
    }
  }
}
```

Tools: `feral_verify_candidate`, `feral_retest_proof`,
`feral_endpoint_coverage` and `feral_ingest_sarif`. Each call re-checks the
engagement scope, authorization window and allowed classes; an out-of-scope
target returns a tool error, not a protocol error.

The scope guard refuses active tools on hosts the engagement does not name.
Loopback and Docker-internal names are always allowed; a public host runs only
when `scope.targets` names it (exactly, by wildcard or by CIDR) and no
`scope.exclude` rule matches. Destructive methods (`DELETE`, `PURGE`) and the
per-host request rate are enforced in Rust, not in a prompt.

### Sample Output (Confirmed IDOR Proof)

From the deterministic demo above (`mock` planner, Image `bkimminich/juice-shop:v17.1.1`),
`/rest/basket/7` is not just flagged — it is replayed inside a fresh container
with two throwaway accounts and the controls below:

```text
Severity: High — one account can read another account's data
Endpoint: GET http://127.0.0.1:3000/rest/basket/7
Proof:    data_leak

role                          request                  status  result
anonymous                     GET /rest/basket/7       401     login required
user_a (attacker)             GET /rest/basket/7       200     $.data.UserId = 23 (user_b's basket)
user_b (owner)                GET /rest/basket/7       200     identical document
user_a (own-object control)   GET /rest/basket/6       200     $.data.UserId = 22 (user_a's basket)
user_a (missing-object ctrl)  GET /rest/basket/100007  200     {"status":"success","data":null}
```

The differential is exactly the ownership field: the attacker's read matches
the owner's view of basket 7 byte-for-byte, and differs from the attacker's own
object only where the data belongs to someone else.

```diff
--- GET /rest/basket/7 as user_a
+++ GET /rest/basket/6 as user_a
@@
-  "UserId": 23,
+  "UserId": 22,
@@
-  "id": 7,
+  "id": 6,
```

Ready-to-run PoC (the token is a throwaway demo credential; every real report
masks it as `<redacted>`):

```bash
# user_a logs in, then reads the basket id owned by user_b
TOKEN=$(curl -sS -X POST http://127.0.0.1:3000/rest/user/login \
  -H 'Content-Type: application/json' \
  -d '{"email":"feral-user-a@example.test","password":"Harness-Passw0rd!"}' \
  | jq -r .authentication.token)

curl -i -sS -H "Authorization: Bearer $TOKEN" \
  'http://127.0.0.1:3000/rest/basket/7'
# HTTP/1.1 200 OK
# {"status":"success","data":{"id":7,"UserId":23,...}}
# Drop the header and the same request is refused with 401.
```

The harness-emitted reproduction carries the attacking role's live header on the
attacked object, masked to an environment variable:

```bash
curl -i -sS -X GET 'http://127.0.0.1:3000/rest/basket/7' -H 'Authorization: $AUTHORIZATION'
```

Full report and the raw differential capture:
[`benchmarks/reports/juice-shop-demo.md`](benchmarks/reports/juice-shop-demo.md).

### Measured Live Run

Live runs against local Docker targets. Only measured values are shown.

| benchmark | planner / provider | confirmed / rejected / inconclusive | wall clock | total tokens | tokens per confirmed | notes |
|---|---|---|---|---|---|---|
| Juice Shop | `llama3.2:3b` on Ollama (`openai_compatible`) | 2 / 1 / 0 | 100 s | 2590 | 1295 | Live LLM, 2 planner calls, temperature 0; both confirmations come from seeded lab cases because planner probes were `recon` / `info_disclosure`. [Report](benchmarks/reports/juice-shop-live.md) |
| DVGA | mock planner (no LLM; 0 model tokens) | 0 / 6 / 0 (1 likely) | 20.2 s | 0 | n/a | 5 live GraphQL operations seeded and sent; DVGA exposes anonymous queries, so no authentication boundary could be confirmed. [Report](benchmarks/reports/dvga-live.md) |
| OWASP crAPI | `llm` planner with `replay` provider (recorded cassette; no local model installed) | 3 / 4 / 0 | 6.0 s | 0 | 0 | Live two-role login captures tokens and injects `Authorization: Bearer` headers (`extract -> inject`); 5-state `MatrixSweep` ran at 0 tokens (1 rejected matrix row); 3 cross-account reads confirmed. [Report](benchmarks/reports/crapi-live.md) |

DVGA and crAPI run receipts pass `feral attest --verify` and contain no local
paths or JWTs: [`benchmarks/reports/dvga-attestation.json`](benchmarks/reports/dvga-attestation.json)
and [`benchmarks/reports/crapi-attestation.json`](benchmarks/reports/crapi-attestation.json).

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

### CSRF, session refresh and browser sessions

- `csrf` fetches a fresh anti-CSRF token with the role's session before every
  state-changing replay, extracts it by JSON pointer, response header or regex,
  and injects it as a header or body field. Tokens are fetched per request
  because applications rotate them.
- An HTTP `401` (or a body matching `expired_regex`) triggers exactly one
  re-login through the role's `login` flow and one retry. Concurrent workers
  share a refresh generation, so a slow token never causes a login storm.
- Targets behind SSO/OAuth/MFA do not need a replayable login. Log in once in a
  browser, then import the session:

```bash
# Playwright storageState (cookies + localStorage bearer token)
harness auth import --role user_a --playwright state.json --out secrets/roles.toml

# Netscape cookies.txt from a browser extension or curl -c
harness auth import --role user_a --cookies cookies.txt

# Raw headers copied from DevTools or Burp Repeater
harness auth import --role user_a --headers headers.txt
```

The importer validates the credentials, prints only header names and lengths
(never values), and writes a `[[verify.auth.roles]]` snippet. `--token-key`
selects a non-standard localStorage key. The output file holds live credentials:
keep it out of git.

### Wildcard scopes, exclusions and pacing

```toml
[scope]
targets = ["*.example.com", "10.20.0.0/16"]
exclude = ["billing.example.com", "*/logout", "*/delete-account"]
max_requests_per_sec = 3
```

`*.example.com` matches `api.example.com` and `staging.v2.example.com` but not
`notexample.com` or `evil-example.com`; exclusions always win. Discovery
expands wildcards once: configured recon MCP adapters (`subfinder`, `httpx`,
`amass`, `dnsx`) are asked first, then the apex and every reported host are
probed over HTTPS/HTTP. Each live base URL, status code and tech fingerprint is
persisted as an attack-surface row and joins the planner's targets. Pacing is
per host, so a wide scope cannot concentrate requests on one server.

Set `[tools] discovery_role = "user_a"` to replay all crawl requests through
that role's live session: a JWT that expires mid-crawl is refreshed exactly as
it is during verification, and CSRF tokens are fetched per state-changing
request.

### Out-of-band callbacks (OAST)

```toml
[verify.oast]
provider = "interactsh"
server_url = "https://oast.example.net"
token = "registration-secret"
```

`loopback` (the default) starts a local listener and works for Docker and
localhost targets. `interactsh` registers a correlation session, mints
`https://<nonce>.<correlation>.<host>` probes and polls `/poll` for DNS/HTTP
interactions whose id carries the nonce; the protocol, source address and raw
request are attached to the proof artifact. Registration publishes an ephemeral
RSA-2048 key and the polled payload is decrypted in the upstream hybrid
envelope: the base64 `aes_key` is unwrapped with RSA-OAEP-SHA256, and each
`data` item is `16-byte IV || AES-256-CFB ciphertext` of the interaction JSON.
The provider deregisters (`POST /deregister`) when verification finishes, and
plaintext `data` items still parse for lightweight mock servers. `token` is sent
as the `Authorization` header during registration.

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
       │ Confirmed + ProofArtifact · Likely · Inconclusive  │
       │ Rejected (reason recorded for every unproven lead) │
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
| `crates/auth` | auth contexts, request templates, HTTP replay probes, session importers |
| `crates/verify` | JSON diffing, verifiers, sandbox |
| `crates/adapters` | `web` (native HTTP + OpenAPI/HAR/Burp/SARIF import), `burp`, `nuclei`, `semgrep`, `mcp`, `mock` |
| `crates/cli` | `harness` binary, MCP stdio server, reporting (Markdown/JSON/SARIF), benchmark runner |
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
- Public hosts run only when the engagement names them in `scope.targets`;
  everything else is refused before an adapter is invoked.
- Wildcard discovery asks configured recon adapters and otherwise probes the
  apex plus hosts they report; it does not brute-force a subdomain wordlist.
- The interactsh provider implements the upstream hybrid envelope
  (RSA-OAEP-SHA256 + AES-256-CFB) and was verified against an encrypting mock
  server, not against a live `oast.pro` instance.

## Verifying release binaries

Tagged releases (`v*`) publish prebuilt archives plus a `SHA256SUMS` manifest
for each target:

```bash
curl -fsSLO https://github.com/godly-raam/feral/releases/latest/download/SHA256SUMS
curl -fsSLO https://github.com/godly-raam/feral/releases/latest/download/feral-v0.1.0-x86_64-unknown-linux-gnu.tar.gz
sha256sum -c SHA256SUMS --ignore-missing   # macOS: shasum -a 256 -c SHA256SUMS
tar -xzf feral-v0.1.0-x86_64-unknown-linux-gnu.tar.gz
./harness --help
```

Each archive contains the `harness` binary, `README.md`, `LICENSE` and
`SECURITY.md`. Build from source if a listed archive does not match its digest.

## License

Apache-2.0. See [LICENSE](LICENSE).
