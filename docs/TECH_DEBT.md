# Technical debt

Tracked debts that used to be explained by inline comments. Each entry names the
file, the problem and the fix criteria that closes it.

## [DEBT-001] Test fixture module suppresses `dead_code`

- **File:** `crates/verify/tests/support/mod.rs`
- **Problem:** every integration test binary includes the shared fixture module,
  but each binary uses only part of it, so the crate-level
  `#![allow(dead_code)]` is required. The suppression hides genuinely unused
  fixtures.
- **Fix:** move the account-seeding helpers into a small `harness-verify-testkit`
  crate (or one module per test via `#[path]`) so unused helpers are visible and
  the allow can be deleted. Close when `#![allow(dead_code)]` no longer appears
  under `crates/`.

