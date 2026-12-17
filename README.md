<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/feral-hero-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/feral-hero-light.svg">
    <img alt="FERAL — 12/12 crates · zero unsafe · single binary" src="assets/feral-hero-light.svg" width="960">
  </picture>
</p>

<h1 align="center">The proof-backed security verification harness built for AI agents.</h1>

<p align="center">Give any LLM, scanner, or IDE agent a finding. FERAL replays it with deterministic differential oracles, refuses false positives, and signs a tamper-evident receipt.</p>

<p align="center">
  <a href="schemas/feral.proof.v1.schema.json">Schemas</a> ·
  <a href="benchmarks/reports/">Benchmarks</a> ·
  <a href="schemas/feral.attestation.v1.schema.json">Attestation Spec</a> ·
  <a href="docs/adr/README.md">Architecture</a> ·
  <a href="https://github.com/godly-raam">@godly-raam</a>
</p>

<p align="center"><img src="assets/feral-divider.svg" alt="" width="960" height="12"></p>

## ⚡ Install

```bash
curl -fsSLO https://github.com/godly-raam/feral/releases/latest/download/SHA256SUMS \
  && curl -fsSLO https://github.com/godly-raam/feral/releases/latest/download/feral-v0.1.0-x86_64-unknown-linux-gnu.tar.gz \
  && sha256sum -c SHA256SUMS --ignore-missing \
  && tar -xzf feral-v0.1.0-x86_64-unknown-linux-gnu.tar.gz harness \
  && mkdir -p ~/.local/bin && install -m 0755 harness ~/.local/bin/feral
```

The release archive ships the `harness` binary; the install step places it on your `PATH` as `feral`.

<details>
<summary>Build from source & Docker prerequisites</summary>

Requires Rust 1.89+ and Docker for disposable verification sandboxes. macOS users can verify the manifest with `shasum -a 256 -c SHA256SUMS --ignore-missing`.

```bash
cargo build --release --locked -p harness-cli
mkdir -p ~/.local/bin && install -m 0755 target/release/harness ~/.local/bin/feral
```

Offline end-to-end demo with the deterministic mock planner (no API key):

```bash
docker compose up --build
cat reports/juice-shop.md
```

Copy and edit the real engagement config at [configs/engagement.example.toml](configs/engagement.example.toml).

</details>

## 🔁 The verification loop

```bash
# 1. register the engagement and make it active
cp configs/engagement.example.toml configs/lab.toml
feral project add lab --config configs/lab.toml --state .feral --workflow full
feral use lab

# 2. run discover -> plan -> execute -> verify
feral engage

# 3. write and independently verify the signed receipt
feral attest --out attestation.json && feral attest --verify attestation.json

# 4. turn one confirmed proof into a retested source patch
feral fix --repo ./src --proof <proof-id> --rebuild-cmd "make"
```

The Rust scope guard sits below the model, so out-of-scope hosts, destructive methods and rate limits are enforced before any adapter runs. A zero-token five-state `MatrixSweep` filters role differentials, a three-point state-differential oracle confirms survivors inside a fresh RAII `SandboxGuard` container, and every unproven lead gets a recorded rejection reason.

<details>
<summary><code>feral mcp</code> — Claude Code / Cursor integration + elicitation gating</summary>

`feral mcp` serves stdio JSON-RPC for `feral_verify_candidate`, `feral_retest_proof`, `feral_endpoint_coverage` and `feral_ingest_sarif`. Scope, authorization window and allowed classes are re-checked on every call; an out-of-scope target returns a tool error, not a protocol error.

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

State-changing replays require operator approval through MCP elicitation; without a capable client they are refused unless `--allow-mutations` is passed explicitly.

</details>

<details>
<summary><code>[system_clearance]</code> &amp; declarative <code>[[tools.custom]]</code> plugins</summary>

Host tools are off by default. Enabling an allowlist lets local binaries run only inside scope, with a runtime cap, device-action logging and inclusion in `feral attest`:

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

Every invocation is scope-checked through `scope::guard_in`, persisted in `device_actions`, and counted in the attestation. No Rust change is needed to add a CLI adapter.

</details>

<details>
<summary><code>feral serve</code> — 23.5 KB zero-CDN live DAG flow UI</summary>

```bash
feral serve --config configs/lab.toml --state .feral --bind 127.0.0.1:8081
```

Read-only, loopback-only dashboard. `GET /api/graph` returns manifest, ingestion, MatrixSweep, subagent, verdict and attestation nodes; `GET /api/events` streams one-second graph snapshots over SSE. The self-contained [flow_ui.html](crates/api/src/flow_ui.html) (23,553 bytes) embeds all HTML/CSS/JS with no CDN or npm dependencies, and supports pan/zoom, Fit View (`Space`), node evidence drawers and verdict filters.

</details>

<details>
<summary><code>feral drift</code>, <code>feral replay</code>, and <code>feral gc</code></summary>

```bash
feral drift --openapi specs/openapi.json --har captures/session.har --state .feral
feral replay --state .feral
feral gc --days 7
```

`drift` classifies documented versus observed API routes and can tag shadow endpoints in the ledger. `replay` prints the recorded LLM decision timeline and rejection deltas for an engagement. `gc` removes old FERAL temp directories and build caches; add `--dry-run` to preview.

</details>

## 📊 Measured runs

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/feral-metrics-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/feral-metrics-light.svg">
    <img alt="Measured FERAL verification runs: Juice Shop live 100.3 s, 2 confirmed, 1 rejected, 1295 tokens per confirmed finding; OWASP crAPI replay 6.0 s, 3 confirmed, 4 rejected, 100.00% precision, 0 tokens; DVGA mock 20.2 s, 0 confirmed, 6 rejected, 1 likely, 0 tokens. Engineering footprint: 12 workspace crates, 308 transitive deps, 0 unsafe code, 38 comment-ratchet lines, 23.5 KB embedded DAG UI." src="assets/feral-metrics-light.svg" width="960">
  </picture>
</p>

**Methodology:** local loopback Docker labs on 2026-12-11 (Juice Shop, live `llama3.2:3b` on Ollama, 2,590 tokens / 1,295 per confirmed finding) and 2026-12-15 (OWASP crAPI with `llm` planner + recorded `replay` provider, 0 tokens; DVGA with deterministic `mock` planner, 0 tokens). Precision is `n/a` for Juice Shop because its report does not emit a precision score; host CPU/RAM is not recorded in the reports. The live run used local Ollama; Anthropic and OpenAI-compatible planner paths are covered by request/parsing tests only.

<details>
<summary>Full scorecard table &amp; raw reports</summary>

| run | planner / provider | wall clock | confirmed | rejected | likely / inconclusive | precision / recall | total tokens | tokens / confirmed | report | receipt |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- |
| Juice Shop · live | `llama3.2:3b` on Ollama (`openai_compatible`) | 100.3 s | 2 | 1 | 0 / 0 | n/a | 2,590 | 1,295 | [juice-shop-live.md](benchmarks/reports/juice-shop-live.md) | — |
| OWASP crAPI · replay | `llm` planner + recorded `replay` provider, HTTP adapter | 6.0 s | 3 | 4 | 0 / 0 | 100.00% / 50.00% | 0 | 0 | [crapi-live.md](benchmarks/reports/crapi-live.md) | [crapi-attestation.json](benchmarks/reports/crapi-attestation.json) |
| DVGA · mock | mock planner, HTTP adapter | 20.2 s | 0 | 6 | 1 / 0 | 0.00% / 0.00% | 0 | n/a | [dvga-live.md](benchmarks/reports/dvga-live.md) | [dvga-attestation.json](benchmarks/reports/dvga-attestation.json) |

Both attestation receipts verify with `feral attest --verify`. The deterministic demo and local report are also checked in: [juice-shop-demo.md](benchmarks/reports/juice-shop-demo.md), [juice-shop-local.md](benchmarks/reports/juice-shop-local.md).

</details>

## 🧱 Supply-chain & architectural invariants

| invariant | enforcement | proof |
| --- | --- | --- |
| `#![forbid(unsafe_code)]` | Workspace Rust lint `unsafe_code = "forbid"`; no unsafe blocks in workspace source. | [Cargo.toml](Cargo.toml) |
| Layering + dependency ceiling | `cargo-deny` bans wildcard versions, unknown registries/git and workspace layer leaks; only `harness-cli` may depend on `harness-verify`. | [deny.toml](deny.toml) |
| RAII `Drop` sandboxes | Every candidate replays in a fresh auto-removed container on a random loopback port with cap-drop, no-new-privileges and memory/PID caps. | [sandbox.rs](crates/verify/src/sandbox.rs) · [ADR 0007](docs/adr/0007-disposable-sandbox-per-candidate.md) |
| Open Draft 2020-12 schemas | Proof and attestation artifacts are published as versioned JSON Schema documents with no proprietary wire format. | [feral.proof.v1](schemas/feral.proof.v1.schema.json) · [feral.attestation.v1](schemas/feral.attestation.v1.schema.json) |

## 🖥️ Platform support

| platform | Rust target | release artifact | status |
| --- | --- | --- | --- |
| Linux x86_64 | `x86_64-unknown-linux-gnu` | `feral-v0.1.0-x86_64-unknown-linux-gnu.tar.gz` | Prebuilt archive + `SHA256SUMS` |
| macOS Apple Silicon | `aarch64-apple-darwin` | `feral-v0.1.0-aarch64-apple-darwin.tar.gz` | Prebuilt archive + `SHA256SUMS` |
| macOS Intel | `x86_64-apple-darwin` | `feral-v0.1.0-x86_64-apple-darwin.tar.gz` | Prebuilt archive + `SHA256SUMS` |
| Windows | — | — | Not published; no target in the release workflow |

Archives ship the `harness` binary, `README.md`, `LICENSE` and `SECURITY.md`; see [release.yml](.github/workflows/release.yml).

<details>
<summary>How FERAL compares to multi-service AI pentest stacks</summary>

Multi-service AI pentest stacks typically stitch a planner, scanner services and a report layer that trusts scanner output. FERAL keeps the loop in one Rust binary: the LLM proposes candidates, Rust enforces scope and budget, deterministic `MatrixSweep` and differential oracles replay them inside disposable sandboxes, and only a proof artifact becomes a finding. The result is a small, auditable pipeline with explicit rejections, not a scanner wrapper that turns noise into tickets.

</details>

<details>
<summary>Research foundations</summary>

FERAL's verification-first design draws on ideas explored by GraphQLer (graph-aware API exploration), PoC-Adapt (adaptive proof-of-concept generation), PATCHAGENT (LLM-assisted vulnerability patching), VulnBot (agentic vulnerability discovery), Red-MIRROR (multi-agent red teaming) and DAST-AI (LLM-guided dynamic testing). FERAL's contribution is the truth gate: deterministic state-differential replay, negative controls and a signed tamper-evident receipt. Scope stays on Web/API verification and deterministic SAST-to-DAST; there is no binary exploitation or fuzzing engine.

</details>
