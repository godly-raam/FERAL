# 0010 — Core depends on traits, never on the verifier crate

## Context

The orchestrator must dispatch verification without knowing how a finding is
replayed, and `crates/core` must not pull in Docker, reqwest or verifier
dependencies. Adapters likewise must be pluggable without editing the loop.

## Decision

All tool interaction goes through `ToolRegistry`/`SecurityTool`; no adapter name
is hard-coded in the orchestrator. Verification crosses the boundary through the
`CandidateVerifier` trait, whose `verify` method returns
`Result<Option<VerifiedProof>, HarnessError>`; the CLI adapts the real engine to
it. The concrete `Verifier` trait and its `Verdict` enum stay inside
`crates/verify`, so `crates/core` never names either. Selection is
capability-driven, preferring the least intrusive enabled
adapter that covers a class. The trait stays object-safe because agents hold
`dyn SecurityTool`, and a compile-time function-pointer binding enforces it.

One deliberate inversion exists: `harness-adapters-web` depends on
`harness-verify` so discovery can reuse `AuthContext` sessions. It is recorded
as debt because the layering should eventually be fixed by extracting the auth
context into its own crate.

## Consequences

- Adding a scanner is a registration change, not an orchestrator change.
- `crates/core` stays testable without external services.
- The web adapter carries a heavier dependency graph than the other adapters.
