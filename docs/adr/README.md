# Architecture Decision Records

Numbered records for invariants that used to live as inline comments in
`crates/`. Each record is authoritative: if code and an ADR disagree, the ADR
is either updated deliberately or the code is a bug.

| ADR | Decision |
| --- | --- |
| [0001](0001-no-auto-redirects-in-verifiers.md) | Verifier HTTP clients never follow redirects |
| [0002](0002-differential-verification-with-negative-controls.md) | A finding needs a differential plus negative controls |
| [0003](0003-atomic-token-leases.md) | Budget tokens are leased atomically before dispatch |
| [0004](0004-tool-choice-auto-with-extended-thinking.md) | Anthropic calls use `tool_choice: auto` |
| [0005](0005-append-only-ledger-and-proof-first.md) | The ledger is append-only except for verdicts, proof written first |
| [0006](0006-per-request-csrf-and-single-refresh.md) | One CSRF token per mutation, one refresh per expiry generation |
| [0007](0007-disposable-sandbox-per-candidate.md) | Every candidate gets a fresh disposable target |
| [0008](0008-oast-attribution-and-interactsh-envelope.md) | Out-of-band proof requires the sent nonce and a silent control |
| [0009](0009-rust-enforced-scope-policy.md) | Scope, method and rate policy are enforced in Rust |
| [0010](0010-core-verify-layering.md) | Core depends on traits, never on the verifier crate |
| [0011](0011-semgrep-rule-id-locations.md) | Rule ids travel inside finding locations |
| [0012](0012-evidence-redaction.md) | Proofs carry redacted metadata, never credentials or raw bodies |
| [0013](0013-adapter-safety-defaults.md) | Adapters disable outbound side effects by default |
| [0014](0014-bounded-planner-context.md) | Planner context is a compact state graph plus matched skills |
