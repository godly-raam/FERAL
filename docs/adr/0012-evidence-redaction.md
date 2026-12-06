# 0012 — Proofs carry redacted metadata, never credentials or raw bodies

## Context

Proof artifacts are written to disk, rendered into reports and pasted into
tickets. A verifier that captures a full response body leaks session tokens,
cookies and third-party personal data.

## Decision

Evidence is built from structural paths, scalar presence, masked emails
(`a***@example.com`) and status/redirect metadata. Response bodies are never
stored. Long quoted literals in a reproduction are masked so a proof does not
echo a real credential; short values and free-form payloads are left intact.
Identifiers captured at login are used for attribution only and never for
authentication. Session material stays in process memory and is not printed by
the import commands, which show header names only.

## Consequences

- Evidence stays small and safe to share.
- Debugging a failed verification may require rerunning it with logging; the
  artifact alone will not contain the body.
