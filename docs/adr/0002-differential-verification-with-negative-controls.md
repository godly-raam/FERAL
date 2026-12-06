# 0002 — A finding needs a differential plus negative controls

## Context

A scanner reports "200 OK with JSON" for both a real cross-account read and a
public catalog endpoint. Body equality alone is not evidence of anything: two
roles reading the same account-independent resource see identical documents by
design, and a shared-inventory endpoint would otherwise confirm as IDOR.

## Decision

Each verifier replays a full request template as named roles and compares
structure, not raw strings (`diff_json`, scalar paths only). Confirmation needs
all of:

- the attacked read returns data attributable to another actor (identity
  values captured at login, excluding the identifier echoed from the path);
- an anonymous control is denied;
- the attacker's own object read succeeds (the session is genuinely valid);
- the attacked document differs from the attacker's own object (ownership
  variance), so account-independent resources never confirm;
- a fabricated identifier fails.

A missing second identity leaves the row pending instead of guessing.

## Consequences

- Shared resources and noisy `200 OK` responses cannot be confirmed.
- Verifiers need at least two configured roles; single-role engagements get
  pending rows rather than false confirmations.
- Evidence is structural paths and scalars, which keeps proofs small and
  redaction-safe (see ADR 0012).
