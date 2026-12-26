# AGENTS.md

FERAL is a 12-crate Rust workspace that builds one binary, `feral`. Scope policy lives in `crates/core/src/scope.rs`, the proof boundary in `crates/verify`, and CLI wiring in `crates/cli`.

## Hard invariants

- **No unsafe Rust.** `Cargo.toml` sets `unsafe_code = "forbid"` and crate roots use `#![forbid(unsafe_code)]`. Keep it.
- **Zero-comment Rust.** Do not add `//` or `///` lines to `.rs` files. Put decisions in `docs/adr/` and debt in `docs/TECH_DEBT.md`. `./scripts/comment-ratchet.sh` must stay at baseline `38/38` (`.comment-ratchet.json`, `crates/cli/src/main.rs`). Never raise the baseline.
- **Single test binary per crate.** Add tests only to existing `crates/*/tests/suites/` modules wired through `crates/*/tests/integration.rs`, or to existing `#[cfg(test)] mod tests` units in a crate. Do not add standalone `tests/*.rs` binaries.
- **ADR 0010 layering.** `feral-core` depends on traits (`SecurityTool`/`ToolRegistry`, `CandidateVerifier`) and never on `feral-verify`. Only `feral-cli` may depend on `feral-verify`; no workspace crate may depend on `feral-cli`; adapters depend on `feral-core`. `deny.toml` enforces these wrapper rules.
- **MSRV `1.89.0`.** `Cargo.toml` sets `rust-version = "1.89.0"` and CI has an `msrv` job. Do not use newer std or library features.
- **Supply chain.** `cargo deny --all-features check` must pass and `deny.toml` must not be weakened. Add zero new third-party crates unless the task requires it and the dependency is reviewed.
- **Zero telemetry.** Do not add telemetry, analytics, version pings, or background network calls.
- **Git ownership.** The user alone commits and pushes. Leave all changes unstaged unless the user explicitly asks for a commit.
- **Releases are not published.** No prebuilt GitHub Release assets currently exist. `scripts/install.sh`, `crates/cli/src/update.rs`, and `SECURITY.md` pin a public key whose private half is not available. Before any future release tag, generate a fresh offline Ed25519 keypair with `feral keygen --out <dir>` (writes `feral.key` and `feral.pub` as 64-character hex), store the `feral.key` seed in the `FERAL_RELEASE_SIGNING_KEY` GitHub secret, and update the pinned public key, PEM, and fingerprint in all three files. Do not publish with the current pinned key.

## Verification gate

Run from the repository root. CI runs the default-feature gate; run the `feral-cli/browser` commands too when touching `crates/verify/src/browser.rs` or browser CLI paths.

```bash
cargo fmt --all --check
cargo check --workspace --all-targets --locked
cargo check --workspace --all-targets --locked --features feral-cli/browser
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy --workspace --all-targets --locked --features feral-cli/browser -- -D warnings
./scripts/comment-ratchet.sh
cargo deny --all-features check
cargo test --workspace --locked
cargo test --workspace --locked --features feral-cli/browser
cargo +1.89.0 check --workspace --all-targets --locked
sh -n scripts/*.sh
git diff --check
```

Full workspace tests need Docker and semgrep `1.190.0` (see `.github/workflows/ci.yml`). After a full run, remove stale temp and build artifacts with:

```bash
feral gc --days 0
```

or `cargo run -p feral-cli --locked -- gc --days 0` if the binary is not on `PATH`. It removes stale `feral-*` temp directories and old files under `target/debug/incremental` and `target/debug/deps`.

## Focused playbooks

Use `.agents/skills/` for security and CI verification passes:

- `.agents/skills/verify-proxy-and-scope/SKILL.md` — proxy header stripping, address policy, body/trailer caps, timeouts, CONNECT permits, and schemeless scope extraction.
- `.agents/skills/verify-proof-integrity/SKILL.md` — decoy handling, matrix/BOLA controls, retest setup parsing, CDP event caps, verbatim audit snippets, and Ed25519 receipts.
- `.agents/skills/verify-ci-gate/SKILL.md` — ordered local CI gate, cleanup, `prices.json` check, and untracked-file review.
