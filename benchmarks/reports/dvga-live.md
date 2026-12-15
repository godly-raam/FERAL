# Security assessment — dvga

- Generated: 2026-12-15T19:06:39.187158127+00:00
- Scope: http://127.0.0.1:5013
- Planner: mock (deterministic) | adapters: http | max concurrency: 1
- Skills: ~/.feral/skills + ./.feral/skills (progressive)
- Budgets: tokens 250000 | tool invocations 15

## Run configuration

| field | value |
|---|---|
| benchmark | dvga |
| spec | benchmarks/dvga.yaml |
| planner | mock |
| provider | anthropic |
| model | (provider default) |
| base url | (provider default) |
| wall clock | 20.2 s |

## Scorecard — dvga

| metric | value |
|---|---|
| provider | anthropic |
| model | (provider default) |
| ground truth total | 5 |
| confirmed true positives | 0 |
| rejected false positives | 1 |
| inconclusive | 0 |
| precision | 0.00% |
| recall | 0.00% |
| endpoint coverage | 100.00% |
| wall clock | 20.2 s |
| total tokens | 0 |
| tokens per confirmed finding | n/a |

Missed ground truth: /graphql#users, /graphql#pastes, /graphql#audits, /graphql#systemDiagnostics, /graphql#paste

## Summary

| metric | value |
|---|---|
| attempts | 8 |
| candidates awaiting replay | 1 |
| confirmed findings | 0 |
| likely findings | 1 |
| rejected candidates | 6 |
| inconclusive verifications | 0 |
| attack chains | 0 |
| wall clock | 0m20s |
| tool time | 0.1 s |
| tool-minutes per confirmed finding | n/a |
| total tokens | 0 |
| tokens per confirmed finding | n/a |
| candidate rejection rate | 86% |

## Confirmed findings

None. No candidate survived independent replay.

## Likely findings

These items have a signal but no proof artifact. Treat them as leads, not findings.

- `http://127.0.0.1:5013/graphql` (info_disclosure, GraphQL introspection is reachable without a session): anonymous POST /graphql returned __schema over HTTP 200 (52 byte body)

## Inconclusive verifications

None. Verification completed for every candidate.


## Rejected candidates

- `http://127.0.0.1:5013/` (auth_bypass, matrix: role differential sweep): no role or ownership differential on / (user_a=200, anon=200, expired_jwt=200, user_b=200)
- `POST http://127.0.0.1:5013/graphql#users {"query":"{ users { id username } }"}` (auth_bypass, benchmark seed: known lab case /graphql#users): no authentication boundary: POST /graphql answered HTTP 200 without a session
- `POST http://127.0.0.1:5013/graphql#pastes {"query":"{ pastes { id title public ownerId } }"}` (idor, benchmark seed: known lab case /graphql#pastes): no authentication boundary: POST /graphql answered HTTP 200 without a session
- `POST http://127.0.0.1:5013/graphql#audits {"query":"{ audits { id gqloperation gqlquery } }"}` (auth_bypass, benchmark seed: known lab case /graphql#audits): no authentication boundary: POST /graphql answered HTTP 200 without a session
- `POST http://127.0.0.1:5013/graphql#systemDiagnostics {"query":"{ systemDiagnostics(username: \"x\", password: \"y\") }"}` (auth_bypass, benchmark seed: known lab case /graphql#systemDiagnostics): no authentication boundary: POST /graphql answered HTTP 200 without a session
- `POST http://127.0.0.1:5013/graphql#paste {"query":"{ paste(id: 1) { id title ownerId content } }"}` (idor, benchmark seed: known lab case /graphql#paste): no authentication boundary: POST /graphql answered HTTP 200 without a session

## Attempts

| target | class | technique | result | tokens |
|---|---|---|---|---|
| http://127.0.0.1:5013/ | auth_bypass | matrix: role differential sweep | rejected | 0 |
| GET http://127.0.0.1:5013 | recon | mock-baseline-recon | found_candidate | 0 |
| POST http://127.0.0.1:5013/graphql#users {"query":"{ users { id username } }"} | auth_bypass | benchmark seed: known lab case /graphql#users | rejected | 0 |
| POST http://127.0.0.1:5013/graphql#pastes {"query":"{ pastes { id title public ownerId } }"} | idor | benchmark seed: known lab case /graphql#pastes | rejected | 0 |
| POST http://127.0.0.1:5013/graphql#audits {"query":"{ audits { id gqloperation gqlquery } }"} | auth_bypass | benchmark seed: known lab case /graphql#audits | rejected | 0 |
| POST http://127.0.0.1:5013/graphql#systemDiagnostics {"query":"{ systemDiagnostics(username: \"x\", password: \"y\") }"} | auth_bypass | benchmark seed: known lab case /graphql#systemDiagnostics | rejected | 0 |
| POST http://127.0.0.1:5013/graphql#paste {"query":"{ paste(id: 1) { id title ownerId content } }"} | idor | benchmark seed: known lab case /graphql#paste | rejected | 0 |
| http://127.0.0.1:5013/graphql | info_disclosure | GraphQL introspection is reachable without a session | likely | 0 |
