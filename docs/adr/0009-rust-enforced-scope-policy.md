# 0009 — Scope, method and rate policy are enforced in Rust

## Context

A planner is a model: it can be persuaded, confused or simply wrong. Asking it
to stay in scope is not an authorization boundary, and a wide wildcard scope
concentrates traffic on single hosts if pacing is global.

## Decision

`Scope` and `Policy` live in Rust and are consulted before every adapter
invocation. A target is touched only when the operator configured it (exact
URL/host, `*.example.com` wildcard, CIDR) and no exclusion matches; exclusions
win, including destructive route globs such as `*/logout`. Destructive methods
are blocked unless explicitly opted in. Wildcard patterns are expanded once
through discovery and never handed to the planner as URLs. Pacing is per host,
so a wide scope cannot burst one target; the limiter never admits two callers
inside the same interval.

## Consequences

- Model output cannot widen the engagement.
- Discovery must resolve wildcards before planning, and a pattern that never
  resolves simply contributes no targets.
- Intrusive adapters are only registered for lab targets; the guard returns the
  inspected address for evidence.
