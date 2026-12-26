<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/feral-hero-dark.gif">
    <img alt="Animated pixel-art hero: FERAL, an ember fox mascot in an emerald scarf with a gold star badge, blinks and wags her tail beside the FERAL wordmark and the four-step proof gate" src="assets/feral-hero-light.gif" width="900">
  </picture>
</p>

<h3 align="center">Security findings need independent proof, not LLM self-report.</h3>
<p align="center">
  One Rust binary. Candidates go in; a proof artifact or a written reason comes out.<br>
  The fox stays on a leash.
</p>

<p align="center">
  <a href="https://github.com/godly-raam/FERAL/actions/workflows/ci.yml"><img src="https://github.com/godly-raam/FERAL/actions/workflows/ci.yml/badge.svg" alt="CI status"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue.svg" alt="License: Apache-2.0"></a>
  <img src="https://img.shields.io/badge/MSRV-1.89.0-informational.svg" alt="MSRV 1.89.0">
</p>

<p align="center">
  <a href="#mascot">Mascot</a> ·
  <a href="#install">Install</a> ·
  <a href="#try-it">Try it</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#results">Results</a> ·
  <a href="#status-at-a-glance">Limits</a> ·
  <a href="#learn-more">Docs</a>
</p>

FERAL takes candidates from an LLM, scanner, or agent and confirms them only when deterministic replay produces a proof artifact. If replay does not produce one, the candidate is rejected, marked likely, or left inconclusive with a reason in the ledger.

<p align="center">
  <img src="assets/feral-divider.svg" alt="" width="760">
</p>

## Mascot

<p align="center">
  <img src="assets/feral-mascot.gif" alt="Animated pixel-art portrait of FERAL, an ember fox with big emerald eyes, teal inner ears, a gold star hair clip, an emerald scarf, a gold star badge, and a gold chain leash" width="300">
</p>

<p align="center">
  <strong>FERAL</strong> is the ember fox of the proof gate. She hunts candidates, wears the emerald scarf of a proof keeper,<br>
  and keeps her gold star badge bright. She can propose anything. The scope leash stays on her collar,<br>
  and the gate opens only when replay returns a proof artifact.
</p>

## Install

> **Prebuilt GitHub releases are not published yet.** Build FERAL from source with the [source build](#source-build) steps below until release assets are published.

Linux releases target x86_64 and aarch64. Docker is required for lab benchmarks and verifier sandboxes; building from source needs Rust 1.89 or newer.

### Release installer

```bash
curl -fsSLO https://raw.githubusercontent.com/godly-raam/FERAL/main/scripts/install.sh
sh install.sh
```

The installer checks Linux OS and architecture, downloads only over HTTPS, verifies the SHA-256 checksum, and verifies the Ed25519 signature when `SHA256SUMS.sig` is published. It sends no telemetry. Set `FERAL_INSTALL_DIR` to change the install directory.

### cargo binstall

```bash
cargo binstall feral-cli
```

`cargo binstall` uses the `[package.metadata.binstall]` Linux archive mapping. It needs `cargo-binstall` installed first.

### Release tarball

Download `feral-<target>-v<version>.tar.gz` and `SHA256SUMS` from GitHub Releases, verify them, then install the binary:

```bash
sha256sum -c SHA256SUMS --ignore-missing
tar -xzf feral-x86_64-unknown-linux-gnu-v0.1.0.tar.gz feral
install -m 0755 feral ~/.local/bin/feral
```

See [SECURITY.md](SECURITY.md) for the Ed25519 signature verification steps. Releases require Linux x86_64 or aarch64.

### Source build

```bash
cargo build --release --locked -p feral-cli
install -m 0755 target/release/feral ~/.local/bin/feral
```

The source build was verified on Linux x86_64. See [Platform support](#platform-support).

`feral update --check` fetches the latest signed release manifest over HTTPS and verifies the pinned Ed25519 release key and SHA-256. `feral update` replaces the current binary atomically when the target directory is writable, or prints explicit manual upgrade steps. Updates are opt-in and never run in the background.

## Try it

Run two seeded Juice Shop checks and print the confirmed and rejected sections. No API key is needed.

```bash
feral benchmark --benchmark benchmarks/juice-shop.yaml --out reports/juice-shop.md
sed -n '/^## Confirmed findings/,/^## Rejected candidates/p' reports/juice-shop.md
sed -n '/^## Rejected candidates/,/^## Attempts/p' reports/juice-shop.md
```

Docker must be running; the first run pulls `bkimminich/juice-shop:v17.1.1`. Checked-in output from the same benchmark is [juice-shop-demo.md](benchmarks/reports/juice-shop-demo.md).

For your own target, start from [configs/engagement.example.toml](configs/engagement.example.toml), set `[scope]`, `[planner]`, and roles, then use `feral project add`, `feral use`, `feral engage`, `feral verify`, and `feral report`. After `feral use <project>`, stateful commands use that project's config and state unless you pass `--config` or `--state`.

## How it works

<p align="center">
  <img src="assets/feral-divider.svg" alt="" width="760">
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/feral-flow-dark.gif">
    <img alt="Animated pixel-art FERAL proof gate: the fox mascot hops across four cards for scope, hunt, replay, and proof or reason" src="assets/feral-flow-light.gif" width="900">
  </picture>
</p>

The fox is the planner: she can propose anything. The leash is the scope policy: she cannot leave the named targets. The proof gate is the only way a candidate becomes `confirmed`.

1. **Propose:** a planner, scanner, imported spec, SARIF file, or MCP client supplies a candidate target, class, and technique.
2. **Guard:** Rust scope and policy checks run before any adapter or verifier. They enforce named targets and exclusions, disallowed classes, authorization expiry, testing window, destructive-method blocking, and per-host rate limits. See [ADR 0009](docs/adr/0009-rust-enforced-scope-policy.md).
3. **Replay:** each candidate gets a fresh disposable container on a random loopback port, with capabilities dropped, `no-new-privileges`, and memory/PID caps. The container is removed on every exit path. See [ADR 0007](docs/adr/0007-disposable-sandbox-per-candidate.md).
4. **Prove or reject:** a verifier compares named roles and negative controls, or requires the exact callback nonce and a silent control, or reproduces a source finding and then checks that a fix clears it. Empty or ambiguous results never become confirmations. See [ADR 0002](docs/adr/0002-differential-verification-with-negative-controls.md), [ADR 0008](docs/adr/0008-oast-attribution-and-interactsh-envelope.md), and [ADR 0012](docs/adr/0012-evidence-redaction.md).
5. **Record:** the ledger keeps the proof artifacts and rejection reasons. `feral attest` writes a tamper-evident receipt with SHA-256 digests for the manifest, input artifacts, and proofs, over a receipt that includes the verdict summary and policy audit; `feral attest --verify` fails if the receipt was changed.

`#![forbid(unsafe_code)]` and the workspace lint forbid unsafe Rust. [deny.toml](deny.toml) enforces version, source, and layering policy with `cargo-deny`. Proof and attestation artifacts have published Draft 2020-12 schemas: [feral.proof.v1](schemas/feral.proof.v1.schema.json) and [feral.attestation.v1](schemas/feral.attestation.v1.schema.json).

## Results

### Live-verified confirmations

This is not an autonomous discovery benchmark. Each row comes from a checked-in report or integration test and names the target and verifier. A confirmation means a proof artifact was produced; a rejection means a control failed or the precondition was not met.

| target | verifier / proof kind | confirmed / rejected | reproduction |
| --- | --- | ---: | --- |
| Juice Shop `v17.1.1`, live report | IDOR / BOLA (`data_leak`) | 1 / 1 | `/rest/basket/7` confirmed against `user_a`; `/api/Products/1` rejected as a public catalog. [report](benchmarks/reports/juice-shop-live.md) · [test](crates/verify/tests/suites/juice_shop_idor.rs) |
| Juice Shop `v17.1.1`, live report | auth bypass (`auth_bypass`) | 1 / 0 | `/api/Users` returned HTTP 200 to `user_a` with `user_b` identifiers and HTTP 401 without a session. The integration test also rejects protected `/api/SecurityAnswers`. [report](benchmarks/reports/juice-shop-live.md) · [test](crates/verify/tests/suites/juice_shop_auth_bypass.rs) |
| OWASP crAPI, replay run | auth bypass (`auth_bypass`) | 3 / 4 | Two community post routes and `mechanic_report?report_id=6` confirmed; the run rejected four candidates, including one matrix sweep and one IDOR seed. [report](benchmarks/reports/crapi-live.md) |
| DVGA, mock run | GraphQL / auth sweep | 0 / 6 | Five seeded GraphQL operations rejected because anonymous access was public; root path rejected by matrix sweep; GraphQL introspection recorded as one `likely` lead, not a confirmation. [report](benchmarks/reports/dvga-live.md) |
| `cmd_lab` fixture | code execution (`code_exec`) | 1 / 1 | `/run?cmd=localhost` confirmed by an out-of-band callback; `/safe?cmd=localhost` rejected. [test](crates/verify/tests/suites/cmd_lab_code_exec.rs) · [fixture](crates/verify/tests/fixtures/cmd_lab/server.py) |
| `ssrf_lab` fixture | callback / SSRF (`callback`) | 1 / 1 | `POST /fetch {"target":"{callback}"}` confirmed; `GET /safe?url={callback}` rejected. [test](crates/verify/tests/suites/ssrf_lab_callback.rs) · [fixture](crates/verify/tests/fixtures/ssrf_lab/server.py) |
| `semgrep_lab` fixture | code vulnerability (`code_vuln`) | 2 / 1 | `vuln_app.py` shell injection and hardcoded API token confirmed; `fp_app.py` rejected; an unmapped rule stayed pending in a separate test. [test](crates/verify/tests/suites/semgrep_code_vuln.rs) · [recipes](crates/verify/tests/fixtures/semgrep_lab/.harness/probes.json) |

There is no crash row because no crash verifier is shipped. Confirmed findings in the Juice Shop live report came from three seeded candidates; its three live planner hypotheses stopped at planning time because their classes had no HTTP verifier. The report therefore measures the verification pipeline end to end with a live planner call, not autonomous bug discovery.

### Recorded run scorecards

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/feral-metrics-dark.png">
    <img alt="Pixel-art scorecards for the Juice Shop live, OWASP crAPI replay, and DVGA mock runs, plus the engineering footprint" src="assets/feral-metrics-light.png" width="880">
  </picture>
</p>

| run | date | planner / provider | wall clock | confirmed | rejected / likely | tokens | tokens / confirmed | precision / recall | report |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| Juice Shop · live | 2026-12-11 | `llama3.2:3b` on local Ollama (`openai_compatible`) | 100.3 s | 2 | 1 / 0 | 2,590 | 1,295 | `n/a` | [juice-shop-live.md](benchmarks/reports/juice-shop-live.md) |
| OWASP crAPI · replay | 2026-12-15 | `llm` planner + recorded `replay` provider, HTTP adapter | 6.0 s | 3 | 4 / 0 | 0 | 0 | 100.00% / 50.00% | [crapi-live.md](benchmarks/reports/crapi-live.md) |
| DVGA · mock | 2026-12-15 | deterministic mock planner, HTTP adapter | 20.2 s | 0 | 6 / 1 | 0 | `n/a` | 0.00% / 0.00% | [dvga-live.md](benchmarks/reports/dvga-live.md) |

The Juice Shop live report records its command and setup: run `docker run -d --name feral-juice-live -p 127.0.0.1:3000:3000 bkimminich/juice-shop:v17.1.1`, run local Ollama with `llama3.2:3b` pulled, then:

```bash
./target/debug/feral benchmark --benchmark benchmarks/juice-shop-live.yaml --out benchmarks/reports/juice-shop-live.md
```

The crAPI and DVGA reports do not record their original command lines. Their specs are [benchmarks/crapi.yaml](benchmarks/crapi.yaml) and [benchmarks/dvga.yaml](benchmarks/dvga.yaml); re-run them with `feral benchmark --benchmark benchmarks/crapi.yaml --out benchmarks/reports/crapi-live.md` and `feral benchmark --benchmark benchmarks/dvga.yaml --out benchmarks/reports/dvga-live.md`. The Juice Shop report emits no precision score (`n/a`). Cost in currency was not recorded; only planner tokens are counted in the reports. The crAPI and DVGA attestation receipts are checked in at [crapi-attestation.json](benchmarks/reports/crapi-attestation.json) and [dvga-attestation.json](benchmarks/reports/dvga-attestation.json).

## Status at a glance

- **Version 0.1.0, 12 workspace crates, one binary.** The workspace lint sets `unsafe_code = "forbid"` and no workspace source contains an unsafe block. See [Cargo.toml](Cargo.toml).
- **What ran live:** IDOR and auth-bypass verification against Juice Shop; matrix sweep checks against crAPI and DVGA; code-exec, loopback SSRF callback, and code-vuln verification against local fixture targets. See [Live-verified confirmations](#live-verified-confirmations).
- **LLM planner:** one checked-in live run used local Ollama `llama3.2:3b` through the OpenAI-compatible provider. Its hypotheses stopped because the HTTP adapter had no verifier for their classes; the confirmed findings came from seeded lab candidates, not model discovery. No checked-in live run uses the Anthropic provider.
- **Implemented but not live-tested in checked-in runs:** the Anthropic planner path, LLM sensitivity triage, the Interactsh OAST provider, and the stateful chain verifier.
- **Not implemented:** crash, XSS, and deserialization verifiers. There is no crash proof kind or crash verifier module. Those candidate classes stay pending or skipped.
- **Code-vuln limit:** semgrep findings in Python are reproduced only when `.harness/probes.json` supplies a recipe and a proposed fix. Rules without a recipe stay pending. There is no general automatic SAST reproduction.

## Platform support

| platform | Rust target | status |
| --- | --- | --- |
| Linux x86_64 | `x86_64-unknown-linux-gnu` | Release target; source build verified here |
| Linux aarch64 | `aarch64-unknown-linux-gnu` | Release target; not verified here |
| macOS | — | Not supported; no release target |
| Windows | — | Not supported; no release target |

The [release workflow](.github/workflows/release.yml) builds `feral-${TARGET}-v${VERSION}.tar.gz` and `SHA256SUMS` on a version tag. Each archive contains the `feral` binary, `README.md`, `LICENSE`, and `SECURITY.md`. The release job also writes and signs `feral-release.json` and `SHA256SUMS.sig` when `FERAL_RELEASE_SIGNING_KEY` is configured. Forks without the secret publish unsigned artifacts with a warning; `feral update` refuses unsigned manifests.

## Capability support

Status key: **Done** means implemented and covered by a checked-in test or report; **Partial** means implemented with a stated limit or without a checked-in live run; **Deferred** means absent.

| verifier or planner | status | evidence and limit |
| --- | --- | --- |
| IDOR / BOLA | Done | Live Juice Shop and crAPI runs; [integration test](crates/verify/tests/suites/juice_shop_idor.rs). Requires two configured roles and captured identifiers. |
| Auth bypass | Done | Live Juice Shop and crAPI runs; [integration test](crates/verify/tests/suites/juice_shop_auth_bypass.rs). Rejects when the anonymous control is not denied or no other account's identifiers appear. |
| Callback / SSRF, loopback OAST | Done | [SSRF lab test](crates/verify/tests/suites/ssrf_lab_callback.rs). Requires the sent nonce and a silent control token. |
| Interactsh OAST provider | Partial | Provider implements the interaction protocol, but no checked-in live run uses it; loopback is the tested provider. |
| Code execution | Done | [Command-injection lab test](crates/verify/tests/suites/cmd_lab_code_exec.rs); payload must produce a callback and the control token must stay silent. |
| Code vulnerability | Partial | [Semgrep lab test](crates/verify/tests/suites/semgrep_code_vuln.rs). Python reproduction needs a `.harness/probes.json` recipe with a proposed fix; unmapped rules stay pending. |
| Stateful chain | Partial | Local fixture tests cover a dynamic create/read chain and deterministic post-delete chain proposals; no checked-in live target run. Applies to IDOR/auth-bypass candidates with a `setup`. |
| Crash, XSS, deserialization | Deferred | No verifier modules or proof kinds exist in the current tree. |
| Mock planner | Done | Deterministic baseline planner; used by the Juice Shop and DVGA benchmarks. |
| Replay planner | Done | Recorded responses; used by the crAPI run and end-to-end tests. |
| OpenAI-compatible LLM planner | Partial | Live only in the Juice Shop run with local Ollama `llama3.2:3b`; confirmed findings there came from seeded candidates, not the model. |
| Anthropic LLM planner | Partial | Provider and request path exist; no checked-in live Anthropic run. |
| LLM sensitivity triage | Partial | Unit test with the replay provider; no checked-in live model run. It only classifies ambiguous matrix results and never confirms alone. |
| MatrixSweep role differential | Done | crAPI and DVGA reports show matrix sweep rejections; unit tests cover confirmation and catalog rejection. |

| adapter or interface | status | evidence and limit |
| --- | --- | --- |
| HTTP (`http`) | Done | Used in the live Juice Shop, crAPI, and DVGA reports; role login, CSRF injection, session refresh, and rate limiting are in [crates/auth](crates/auth) and [crates/adapters/web](crates/adapters/web). |
| Mock, semgrep, SARIF, and OpenAPI/HAR/Burp XML/GraphQL import | Done | Registered in [`build_registry`](crates/cli/src/main.rs); fixture/unit tests cover each parser or adapter. CI installs real semgrep for the code-vuln test. |
| Nuclei and Burp REST bridge | Partial | CLI and passive proxy-history adapters are implemented and fixture-tested; no checked-in confirmed finding came from either adapter. |
| Custom CLI tools with `[system_clearance]` | Done | [End-to-end test](crates/cli/tests/suites/workflow_e2e.rs) runs `sh` under an allowlist and records device actions. Host execution is off by default. |
| External MCP servers (`[[mcp.servers]]`) | Partial | Adapter is registered; no checked-in live run against an external MCP server. |
| `feral mcp` stdio server | Done | [Stdio test](crates/cli/tests/suites/mcp_stdio.rs) covers tool listing, scope refusal, and mutation approval. |
| `feral auth import` | Partial | Imports Playwright `storageState`, Netscape cookies, or a DevTools header block into a role snippet; parser tests exist, console output redacts secret values, but there is no dedicated CLI integration test. |

## How FERAL compares

Larger multi-service agent platforms such as ARTEX and PentAGI cover much broader workflows, with more services, integrations, deployment surface, and maturity. FERAL is a v0.1.0, 12-crate workspace; it does not claim to match their scope, feature breadth, or operational maturity.

The property worth comparing is what makes a finding "confirmed." Systems that mark a finding verified by correlating scanner output, model reasoning, or several tool signals rely on an evidence claim. FERAL writes a confirmed verdict only when an independent replay returns a proof artifact: a structured differential with negative controls, a callback nonce with a silent control, or a code-reproduction marker that disappears after a proposed fix. Otherwise the ledger records `rejected`, `likely`, or `inconclusive` with a reason. That boundary lives in Rust in [`crates/verify`](crates/verify) and is specified in [ADR 0002](docs/adr/0002-differential-verification-with-negative-controls.md). A team that needs broad orchestration should compare scope and integrations; a team that needs a small, inspectable confirmation layer should compare this proof boundary.

## License

Apache License 2.0. See [LICENSE](LICENSE).

## Learn more

<p align="center">
  <img src="assets/feral-divider.svg" alt="" width="760">
</p>

- [Command reference](docs/commands.md): every `feral` command and flag from real `--help` output
- [Config example](configs/engagement.example.toml): scope, planner, roles, and adapters
- [Methodology playbook](methodology/idor-checklist.md): access-control and session checks loaded by skills
- [Proof schema](schemas/feral.proof.v1.schema.json) and [attestation schema](schemas/feral.attestation.v1.schema.json)
- [Architecture decision records](docs/adr/README.md)
- [Benchmark reports](benchmarks/reports/)
- [Technical debt](docs/TECH_DEBT.md): tracked debt entries and fix criteria
- [Security policy](SECURITY.md)
- [Research notes](#research-notes): related work and FERAL's contribution

Connect `feral mcp` to Claude Code or OpenAI Codex CLI with scoped local stdio templates:
[Agent integrations](docs/agent-integrations.md)

<details id="agent-integration">
<summary><code>feral mcp</code> — agent integration and mutation approval</summary>

`feral mcp` serves stdio JSON-RPC tools for `feral_verify_candidate`, `feral_retest_proof`, `feral_endpoint_coverage`, and `feral_ingest_sarif`. Scope, authorization window, and allowed classes are re-checked on every call; an out-of-scope target returns a tool error. State-changing replays require operator approval through MCP elicitation. Without a capable client they are refused unless `--allow-mutations` is passed explicitly.

```json
{
  "mcpServers": {
    "feral": {
      "command": "/absolute/path/to/feral",
      "args": ["mcp", "--config", "/absolute/path/to/configs/lab.toml", "--state", "/absolute/path/to/.feral"]
    }
  }
}
```

</details>

<details id="ingest-verify-report-chain">
<summary><code>feral ingest</code>, <code>verify</code>, <code>report</code>, and <code>chain</code></summary>

```bash
feral ingest --config configs/lab.toml --file specs/openapi.json --file captures/session.har
feral verify --config configs/lab.toml --state .feral
feral report --config configs/lab.toml --state .feral --format json --out report.json
feral chain --config configs/lab.toml
```

`ingest` imports OpenAPI, HAR, Burp XML, and GraphQL endpoints. `verify` re-runs pending ledger rows in isolated containers. `report` renders Markdown, JSON, or SARIF. `chain` proposes a second-pass chain from confirmed findings; each step still has to survive its own verifier.

</details>

<details id="attest-retest-fix-serve-drift">
<summary><code>feral attest</code>, <code>retest</code>, <code>fix</code>, <code>serve</code>, and <code>drift</code></summary>

```bash
feral attest --config configs/lab.toml --state .feral --out attestation.json
feral attest --verify attestation.json
feral retest --config configs/lab.toml --state .feral --all
feral fix --config configs/lab.toml --repo ./src --proof <proof-id> --rebuild-cmd "make"
feral serve --config configs/lab.toml --state .feral --bind 127.0.0.1:8081
feral drift --openapi specs/openapi.json --har captures/session.har --state .feral
```

`retest` replays confirmed proofs and exits non-zero if any still reproduce or error. `fix` proposes a patch, rebuilds, runs an optional `--test-cmd`, and writes the patch only after the proof retests as remediated. The optional benign-HAR gate rejects patches that break legitimate traffic. `serve` is a read-only loopback dashboard; `GET /api/graph` returns the task graph and `GET /api/events` streams one-second snapshots. For remote binds, pass `--allow-remote` and set `FERAL_DASHBOARD_TOKEN` instead of `--auth-token`, so the token stays out of shell history and `ps` output. The embedded [flow_ui.html](crates/api/src/flow_ui.html) has no CDN or npm dependency. `drift` compares documented OpenAPI routes with observed HAR traffic and can tag shadow endpoints in the ledger.

Host tools under `[[tools.custom]]` stay off until `[system_clearance]` enables an allowlist. Every invocation is scope-checked, persisted in `device_actions`, and counted in the attestation. No Rust change is needed to add a CLI adapter.

</details>

<details id="research-notes">
<summary>Research notes</summary>

FERAL's verification-first design draws on ideas explored by GraphQLer (graph-aware API exploration), PoC-Adapt (adaptive proof-of-concept generation), PATCHAGENT (LLM-assisted vulnerability patching), VulnBot (agentic vulnerability discovery), Red-MIRROR (multi-agent red teaming), and DAST-AI (LLM-guided dynamic testing). FERAL's contribution is the truth gate: deterministic differential replay, negative controls, and a tamper-evident receipt. Scope stays on web/API verification and deterministic SAST-to-DAST; there is no binary exploitation or fuzzing engine.

</details>
