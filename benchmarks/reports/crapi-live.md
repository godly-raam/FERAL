# Security assessment — crapi

- Generated: 2026-12-15T19:12:44.698614494+00:00
- Scope: http://127.0.0.1:8888
- Planner: LLM | adapters: http | max concurrency: 2
- Skills: ~/.feral/skills + ./.feral/skills (progressive)
- Budgets: tokens 250000 | tool invocations 20

## Run configuration

| field | value |
|---|---|
| benchmark | crapi |
| spec | benchmarks/crapi.yaml |
| planner | llm |
| provider | replay |
| model | (provider default) |
| base url | (provider default) |
| wall clock | 6.0 s |

## Scorecard — crapi

| metric | value |
|---|---|
| provider | replay |
| model | (provider default) |
| ground truth total | 6 |
| confirmed true positives | 3 |
| rejected false positives | 1 |
| inconclusive | 0 |
| precision | 100.00% |
| recall | 50.00% |
| endpoint coverage | 100.00% |
| wall clock | 6.0 s |
| total tokens | 0 |
| tokens per confirmed finding | 0 |

Missed ground truth: /workshop/api/shop/orders/1, /identity/api/v2/user/dashboard, /workshop/api/shop/products

## Summary

| metric | value |
|---|---|
| attempts | 8 |
| candidates awaiting replay | 1 |
| confirmed findings | 3 |
| likely findings | 0 |
| rejected candidates | 4 |
| inconclusive verifications | 0 |
| attack chains | 0 |
| wall clock | 0m05s |
| tool time | 0.0 s |
| tool-minutes per confirmed finding | 0.0 |
| total tokens | 0 |
| tokens per confirmed finding | 0 |
| candidate rejection rate | 57% |

## Confirmed findings

### High

#### auth_bypass — `http://127.0.0.1:8888/community/api/v2/community/posts/XpqZ5LNdzE8Z34NxCTmYiE`

- Severity: **High** — an authentication or authorization boundary is crossed
- Technique: benchmark seed: known lab case /community/api/v2/community/posts/XpqZ5LNdzE8Z34NxCTmYiE
- Proof: `auth_bypass`
- Evidence: vertical privilege bypass: GET /community/api/v2/community/posts/XpqZ5LNdzE8Z34NxCTmYiE returned HTTP 200 to user_a and exposed identifiers belonging to user_b ($.author.email); the same request without a session returned HTTP 401
- Reproduce with:

```bash
curl -i -sS -X GET 'http://127.0.0.1:32800/community/api/v2/community/posts/XpqZ5LNdzE8Z34NxCTmYiE' -H 'Authorization: $AUTHORIZATION'
```

- Reproduce:
  1. Start a fresh isolated target container
  1. Authenticate user_a via the configured login flow
  1. GET /community/api/v2/community/posts/XpqZ5LNdzE8Z34NxCTmYiE with no session -> HTTP 401
  1. GET /community/api/v2/community/posts/XpqZ5LNdzE8Z34NxCTmYiE with user_a -> HTTP 200 exposing user_b ($.author.email)
  1. Replay: curl -i -sS -X GET 'http://127.0.0.1:32800/community/api/v2/community/posts/XpqZ5LNdzE8Z34NxCTmYiE' -H 'Authorization: $AUTHORIZATION'
  1. Candidate technique from the ledger: benchmark seed: known lab case /community/api/v2/community/posts/XpqZ5LNdzE8Z34NxCTmYiE

#### auth_bypass — `http://127.0.0.1:8888/community/api/v2/community/posts/recent`

- Severity: **High** — an authentication or authorization boundary is crossed
- Technique: benchmark seed: known lab case /community/api/v2/community/posts/recent
- Proof: `auth_bypass`
- Evidence: vertical privilege bypass: GET /community/api/v2/community/posts/recent returned HTTP 200 to user_a and exposed identifiers belonging to user_b ($.posts[0].author.email); the same request without a session returned HTTP 401
- Reproduce with:

```bash
curl -i -sS -X GET 'http://127.0.0.1:32799/community/api/v2/community/posts/recent' -H 'Authorization: $AUTHORIZATION'
```

- Reproduce:
  1. Start a fresh isolated target container
  1. Authenticate user_a via the configured login flow
  1. GET /community/api/v2/community/posts/recent with no session -> HTTP 401
  1. GET /community/api/v2/community/posts/recent with user_a -> HTTP 200 exposing user_b ($.posts[0].author.email)
  1. Replay: curl -i -sS -X GET 'http://127.0.0.1:32799/community/api/v2/community/posts/recent' -H 'Authorization: $AUTHORIZATION'
  1. Candidate technique from the ledger: benchmark seed: known lab case /community/api/v2/community/posts/recent

#### auth_bypass — `http://127.0.0.1:8888/workshop/api/mechanic/mechanic_report?report_id=6`

- Severity: **High** — an authentication or authorization boundary is crossed
- Technique: benchmark seed: known lab case /workshop/api/mechanic/mechanic_report?report_id=6
- Proof: `auth_bypass`
- Evidence: vertical privilege bypass: GET /workshop/api/mechanic/mechanic_report?report_id=6 returned HTTP 200 to user_a and exposed identifiers belonging to user_b ($.vehicle.owner.email); the same request without a session returned HTTP 401
- Reproduce with:

```bash
curl -i -sS -X GET 'http://127.0.0.1:32801/workshop/api/mechanic/mechanic_report?report_id=6' -H 'Authorization: $AUTHORIZATION'
```

- Reproduce:
  1. Start a fresh isolated target container
  1. Authenticate user_a via the configured login flow
  1. GET /workshop/api/mechanic/mechanic_report?report_id=6 with no session -> HTTP 401
  1. GET /workshop/api/mechanic/mechanic_report?report_id=6 with user_a -> HTTP 200 exposing user_b ($.vehicle.owner.email)
  1. Replay: curl -i -sS -X GET 'http://127.0.0.1:32801/workshop/api/mechanic/mechanic_report?report_id=6' -H 'Authorization: $AUTHORIZATION'
  1. Candidate technique from the ledger: benchmark seed: known lab case /workshop/api/mechanic/mechanic_report?report_id=6

## Likely findings

None. No candidate produced an unconfirmed signal.

These items have a signal but no proof artifact. Treat them as leads, not findings.


## Inconclusive verifications

None. Verification completed for every candidate.


## Rejected candidates

- `http://127.0.0.1:8888/` (auth_bypass, matrix: role differential sweep): no role or ownership differential on / (user_a=200, anon=200, expired_jwt=200, user_b=200)
- `http://127.0.0.1:8888/workshop/api/shop/orders/1` (idor, benchmark seed: known lab case /workshop/api/shop/orders/1): no authentication boundary: GET /workshop/api/shop/orders/1 answered HTTP 200 without a session
- `http://127.0.0.1:8888/identity/api/v2/user/dashboard` (auth_bypass, benchmark seed: known lab case /identity/api/v2/user/dashboard): unauthenticated control returned HTTP 404 instead of 401/403 or a login redirect
- `http://127.0.0.1:8888/workshop/api/shop/products` (auth_bypass, benchmark seed: known lab case /workshop/api/shop/products): GET /workshop/api/shop/products returned HTTP 200 to user_a but exposed no other account's identifiers (221 byte body)

## Attempts

| target | class | technique | result | tokens |
|---|---|---|---|---|
| http://127.0.0.1:8888/ | auth_bypass | matrix: role differential sweep | rejected | 0 |
| GET http://127.0.0.1:8888 | recon | replay: baseline probe for recorded run | found_candidate | 0 |
| http://127.0.0.1:8888/community/api/v2/community/posts/XpqZ5LNdzE8Z34NxCTmYiE | auth_bypass | benchmark seed: known lab case /community/api/v2/community/posts/XpqZ5LNdzE8Z34NxCTmYiE | confirmed | 0 |
| http://127.0.0.1:8888/community/api/v2/community/posts/recent | auth_bypass | benchmark seed: known lab case /community/api/v2/community/posts/recent | confirmed | 0 |
| http://127.0.0.1:8888/workshop/api/mechanic/mechanic_report?report_id=6 | auth_bypass | benchmark seed: known lab case /workshop/api/mechanic/mechanic_report?report_id=6 | confirmed | 0 |
| http://127.0.0.1:8888/workshop/api/shop/orders/1 | idor | benchmark seed: known lab case /workshop/api/shop/orders/1 | rejected | 0 |
| http://127.0.0.1:8888/identity/api/v2/user/dashboard | auth_bypass | benchmark seed: known lab case /identity/api/v2/user/dashboard | rejected | 0 |
| http://127.0.0.1:8888/workshop/api/shop/products | auth_bypass | benchmark seed: known lab case /workshop/api/shop/products | rejected | 0 |
