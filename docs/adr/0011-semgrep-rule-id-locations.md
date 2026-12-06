# 0011 — Rule ids travel inside finding locations

## Context

A semgrep hit is not a finding. Verification needs the exact rule that fired so
it can find the reproduction recipe for it, but the ledger's location column is
the only field adapters share with verifiers.

## Decision

Semgrep findings encode the rule as `<path>:<line>#semgrep:<check_id>`, and the
code verifier parses that marker. Rule ids are matched on a suffix, because
semgrep prefixes ids with the config namespace. Only rows carrying the marker
are handled by the code verifier, so no other class verifier is shadowed.
Reproduction recipes come from `<code_root>/.harness/probes.json`; without a
recipe the row stays pending for a human rather than being guessed at. A hit is
confirmed only when the vulnerable run observes the flaw and the fixed run does
not, inside a networkless container with the source mounted read-only.

## Consequences

- SARIF import can queue per-finding rows without a bespoke schema.
- Changing the location format requires updating both the adapter and the
  verifier parser in one change.
