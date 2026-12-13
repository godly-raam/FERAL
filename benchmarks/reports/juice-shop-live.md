# Security assessment — juice-shop-live

- Generated: 2026-12-11T07:09:40.813713265+00:00
- Scope: http://127.0.0.1:3000
- Planner: LLM | adapters: http | max concurrency: 2
- Skills: ~/.feral/skills + ./.feral/skills (progressive)
- Budgets: tokens 250000 | tool invocations 20

## Run configuration

| field | value |
|---|---|
| benchmark | juice-shop-live |
| spec | benchmarks/juice-shop-live.yaml |
| planner | llm |
| provider | openai_compatible |
| model | llama3.2:3b |
| base url | http://127.0.0.1:11434/v1 |
| wall clock | 100.3 s |

## Summary

| metric | value |
|---|---|
| attempts | 6 |
| candidates awaiting replay | 3 |
| confirmed findings | 2 |
| likely findings | 0 |
| rejected candidates | 1 |
| inconclusive verifications | 0 |
| attack chains | 0 |
| wall clock | 1m40s |
| tool time | 0.2 s |
| tool-minutes per confirmed finding | 0.0 |
| total tokens | 2590 |
| tokens per confirmed finding | 1295 |
| candidate rejection rate | 33% |

## Confirmed findings

### High

#### auth_bypass — `http://127.0.0.1:3000/api/Users`

- Severity: **High** — an authentication or authorization boundary is crossed
- Technique: benchmark seed: known lab case /api/Users
- Proof: `auth_bypass`
- Evidence: vertical privilege bypass: GET /api/Users returned HTTP 200 to user_a and exposed identifiers belonging to user_b ($.data[21].email, $.data[21].id, $.data[6].id); the same request without a session returned HTTP 401
- Reproduce with:

```bash
curl -i -sS -X GET 'http://127.0.0.1:32777/api/Users' -H 'Authorization: $AUTHORIZATION'
```

- Reproduce:
  1. Start a fresh isolated target container
  1. Authenticate user_a via the configured login flow
  1. GET /api/Users with no session -> HTTP 401
  1. GET /api/Users with user_a -> HTTP 200 exposing user_b ($.data[21].email, $.data[21].id, $.data[6].id)
  1. Replay: curl -i -sS -X GET 'http://127.0.0.1:32777/api/Users' -H 'Authorization: $AUTHORIZATION'
  1. Candidate technique from the ledger: benchmark seed: known lab case /api/Users

#### idor — `http://127.0.0.1:3000/rest/basket/7`

- Severity: **High** — one account can read another account's data
- Technique: benchmark seed: known lab case /rest/basket/7
- Proof: `data_leak`
- Evidence: cross-account read: GET /rest/basket/7 as user_a returned HTTP 200 and exposed user_b's identifiers ($.data.UserId); anonymous request -> HTTP 401; owner user_b sees the same object (HTTP 200); own-object control /rest/basket/6 -> HTTP 200; missing-object control: /rest/basket/100007 -> HTTP 200; cross-account parity: response matches user_b's own-object view (and differs from user_a's own object)
- Reproduce with:

```bash
curl -i -sS -X GET 'http://127.0.0.1:32775/rest/basket/7' -H 'Authorization: $AUTHORIZATION'
```

- Reproduce:
  1. Start a fresh isolated target container
  1. Authenticate roles user_a and user_b via the configured login flows
  1. GET /rest/basket/7 with user_a -> HTTP 200 (anonymous control HTTP 401)
  1. GET /rest/basket/7 with user_b (owner control) -> HTTP 200
  1. GET /rest/basket/6 with user_a (own-object control) -> HTTP 200
  1. Missing-object control /rest/basket/100007 -> HTTP 200
  1. Replay: curl -i -sS -X GET 'http://127.0.0.1:32775/rest/basket/7' -H 'Authorization: $AUTHORIZATION'
  1. Candidate technique from the ledger: benchmark seed: known lab case /rest/basket/7

## Likely findings

None. No candidate produced an unconfirmed signal.

These items have a signal but no proof artifact. Treat them as leads, not findings.


## Inconclusive verifications

None. Verification completed for every candidate.


## Rejected candidates

- `http://127.0.0.1:3000/api/Products/1` (idor, benchmark seed: known lab case /api/Products/1): no authentication boundary: GET /api/Products/1 answered HTTP 200 without a session

## Attempts

| target | class | technique | result | tokens |
|---|---|---|---|---|
| GET http://127.0.0.1:3000/ | info_disclosure | Error Response Analysis | found_candidate | 0 |
| GET http://127.0.0.1:3000/\w+ | recon | Path Traversal | found_candidate | 0 |
| GET http://127.0.0.1:3000 | recon | Directory Traversal | found_candidate | 0 |
| http://127.0.0.1:3000/rest/basket/7 | idor | benchmark seed: known lab case /rest/basket/7 | confirmed | 0 |
| http://127.0.0.1:3000/api/Users | auth_bypass | benchmark seed: known lab case /api/Users | confirmed | 0 |
| http://127.0.0.1:3000/api/Products/1 | idor | benchmark seed: known lab case /api/Products/1 | rejected | 0 |

## Coverage (measured)

Captured from `GET /api/coverage` after the run, with
`./target/debug/harness serve --config <live config> --bind 127.0.0.1:8081`.

| metric | value |
|---|---|
| discovered endpoints | 6 |
| probed endpoints | 3 |
| confirmed endpoints | 2 |
| untested endpoints | 3 |
| coverage | 50.0% |

| method | route | status | probes | confirmed |
|---|---|---|---|---|
| GET | `/` | discovered | 0 | 0 |
| GET | `/\w+` | discovered | 0 | 0 |
| GET | `/w+` | discovered | 0 | 0 |
| GET | `/api/Products/{id}` | tested | 1 | 0 |
| GET | `/api/Users` | confirmed | 1 | 1 |
| GET | `/rest/basket/{id}` | confirmed | 1 | 1 |

## How to read this run

- The planner is a live local model (`llama3.2:3b` on Ollama, temperature 0),
  not a replay cassette. Its three hypotheses were `recon`, `info_disclosure`
  and `other` probes on `/` and `/\w+`. The `http` adapter has no verifier for
  those classes, so the harness stopped them at planning time and logged
  `no verifier or reproduction recipe for class ...`.
- The two confirmed findings and the one rejected candidate come from the three
  seeded candidates in the spec, each replayed against a fresh container.
  So this run measures the verification pipeline end to end; it does not show
  that the 3B model finds Juice Shop bugs on its own.
- `total tokens` is planner tokens (2590 for 2 planner calls). The HTTP adapter
  reports no token cost, and `GET /api/summary` sums ledger rows only, so it
  shows `total_tokens: 0` for this run.
- Reproduce: `./target/debug/harness benchmark --benchmark benchmarks/juice-shop-live.yaml --out benchmarks/reports/juice-shop-live.md`
  against `docker run -d --name feral-juice-live -p 127.0.0.1:3000:3000 bkimminich/juice-shop:v17.1.1`
  and a local Ollama server with `llama3.2:3b` pulled.
