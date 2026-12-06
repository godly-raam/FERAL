# 0001 — Verifier HTTP clients never follow redirects

## Context

Security decisions in this harness are made by comparing responses. Reqwest's
default policy follows redirects, which silently rewrites the evidence: a
request that was denied with `302 -> /login` arrives as the `200 OK` of the
signed-out login page. A verifier that only checks for a successful status
would then report an authenticated bypass that does not exist.

## Decision

Every verifier client (and the web adapter's replay path) is built with
`redirect::Policy::none()`. A `301/302/303/307/308` whose `Location` points at a
login or SSO route is classified as a denial, not a success. Verifiers decide on
the status, `Location` and body of the first hop only.

## Consequences

- A denied request can never be mistaken for a served resource.
- Endpoints that legitimately require a redirect hop must be verified by
  targeting the final URL directly; the harness will not resolve it.
- Tests that assert a negative control must assert the redirect (or 401/403),
  not merely "not 200".
