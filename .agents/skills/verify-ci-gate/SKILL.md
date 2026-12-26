---
name: verify-ci-gate
description: Run FERAL's ordered local CI gate with default and browser features, MSRV 1.89.0, formatting, Clippy, comment ratchet 38/38, cargo deny, tests, shell syntax, diff hygiene, prices.json review, and feral gc --days 0 cleanup.
---

# verify-ci-gate

Run this pass before handing work back. Start with the repository state and finish with cleanup.

## 0. Preflight

```bash
git status --short
```

- Confirm only intended files changed. Leave all changes unstaged; do not commit or push.
- Review every untracked file before finishing. Remove accidental artifacts and keep `target/`, `reports/`, `state/`, `x.db*`, and private keys out of commits per `.gitignore`.
- Inspect `prices.json`: `as_of` must be a verified recent date (currently `2026-12-24`) and model rates must not be fabricated. Unknown models intentionally fail closed unless `--allow-unpriced-model` is passed.

## 1. Format and compile checks

```bash
cargo fmt --all --check
cargo check --workspace --all-targets --locked
cargo check --workspace --all-targets --locked --features feral-cli/browser
```

## 2. Clippy with warnings denied

```bash
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy --workspace --all-targets --locked --features feral-cli/browser -- -D warnings
```

CI uses a newer stable Clippy than some local toolchains. Treat any warning as a failure and fix the cause.

## 3. MSRV, policy, and shell syntax

```bash
cargo +1.89.0 check --workspace --all-targets --locked
./scripts/comment-ratchet.sh
cargo deny --all-features check
sh -n scripts/*.sh
git diff --check
```

- Install toolchain `1.89.0` with `rustup toolchain install 1.89.0` if absent.
- `./scripts/comment-ratchet.sh` must print `comment-ratchet: ok — 38 comment lines in 1 files (baseline 38)`. Never edit `.comment-ratchet.json` upward.

## 4. Tests

```bash
cargo test --workspace --locked
cargo test --workspace --locked --features feral-cli/browser
```

CI installs `semgrep==1.190.0` and pulls `bkimminich/juice-shop:v17.1.1` and `python:3.12-slim`. Docker must be running for lab and sandbox tests. For a narrow change, run only the focused suites from the relevant skill; run the full workspace gate when the task affects shared behavior.

## 5. Cleanup and final review

```bash
feral gc --days 0
git diff --check
git status --short
```

If the binary is not on `PATH`, use `cargo run -p feral-cli --locked -- gc --days 0`. This removes stale `feral-*` temp directories and old `target/debug/incremental` and `target/debug/deps` files. Finish by confirming `git status --short` shows only intended unstaged files.

Report each gate command with its result, any skipped check, and any remaining risk. Remember that prebuilt releases are not published and any future release tag requires a fresh offline keypair and updated pins in `scripts/install.sh`, `crates/cli/src/update.rs`, and `SECURITY.md`.
