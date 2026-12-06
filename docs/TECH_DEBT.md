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

## [DEBT-002] Web adapter depends on the verifier crate

- **File:** `crates/adapters/web/Cargo.toml`, `crates/adapters/web/src/lib.rs`
- **Problem:** `harness-adapters-web` depends on `harness-verify` to reuse
  `AuthContext` for discovery (`[tools] discovery_role`). This inverts the
  intended layering: adapters should not depend on the verification crate.
- **Fix:** extract `AuthContext`, role configuration and the session/CSRF
  machinery into a `harness-auth` crate that both the web adapter and the
  verifier depend on. Close when `crates/adapters/web/Cargo.toml` lists no
  `harness-verify` dependency and discovery auth still passes its test.

## [DEBT-003] Interactsh registers per verified candidate

- **File:** `crates/verify/src/callback.rs`
- **Problem:** `CallbackVerifier::verify` registers a correlation session per
  candidate and deregisters at the end. For a large verification queue this is
  one RSA keypair and two HTTP round-trips per row, and self-hosted servers see
  a burst of registrations.
- **Fix:** register once per verification run and mint per-candidate nonces
  under that correlation id, deregistering once when the run ends. Close when
  the mock-server test asserts a single `/register` for multiple verified
  candidates.
