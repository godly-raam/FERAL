# Contributing to FERAL

FERAL is an offensive security harness. Use it only against systems you own or
have explicit written permission to test. See [SECURITY.md](SECURITY.md).

## Toolchain

- Rust 1.89.0 (MSRV)
- Docker for verifier and lab tests
- semgrep for the code-vulnerability test
- cargo-deny for supply-chain policy checks

## Before you open a pull request

Run the same checks as CI:

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
./scripts/comment-ratchet.sh
cargo deny --all-features check
cargo test --workspace --locked
```

## Rules

- **Zero-comment rule:** do not add `//` or `///` comments in Rust files. Put
  decisions in `docs/adr/` and debt in `docs/TECH_DEBT.md`. The comment-ratchet
  baseline stays at 38/38.
- **Single test binary:** do not add standalone `tests/*.rs` binaries. Add
  integration tests to existing `crates/*/tests/suites/` modules wired through
  `crates/*/tests/integration.rs`.
- **Policy gates:** do not weaken `deny.toml` or `.comment-ratchet.json`.
- **Commits:** use Conventional Commits, for example
  `fix(verify): include Candidate.setup field definition in engine.rs`.
- **Safe content:** do not include live credentials, customer data, or real
  target details in code, tests, reports, or issues.

Report vulnerabilities privately through the channels in
[SECURITY.md](SECURITY.md).
