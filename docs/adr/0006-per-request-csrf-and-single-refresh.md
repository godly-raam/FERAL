# 0006 — One CSRF token per mutation, one refresh per expiry generation

## Context

Applications rotate anti-CSRF tokens and expire sessions mid-engagement.
Re-fetching a token per replay is required for correctness (a reused token is
rejected), while re-logging-in per request would hammer the target and race
between concurrent workers.

## Decision

`AuthContext` fetches a fresh token before every state-changing replay (from a
configured page/endpoint, extracted by JSON pointer, header or regex) and
injects it into the configured header or field. When a response is a 401 or
matches the role's `expired_regex`, the context re-authenticates exactly once
and retries once. Refreshes are guarded by a generation counter, so concurrent
workers sharing the context refresh at most once between them; a worker that
finds the generation already advanced keeps the new token. Permanently invalid
credentials surface the second 401 instead of looping.

## Consequences

- Sessions survive rotation without unbounded login traffic.
- A verifier never degrades to anonymous probing: a broken login is a hard
  error.
- Tokens stay in process memory and are never included in proofs.
