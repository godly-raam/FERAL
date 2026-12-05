# Engagement report — juice-shop-local

- Generated: 2026-11-30T21:20:58.755258609+00:00
- Scope: http://127.0.0.1:3000
- Wall clock: 1m43s
- Attempts: 3 | candidates: 1 | confirmed: 1 | discarded: 1
- Tool time: 94.4s | tool-seconds per confirmed: 94.4
- Tokens: 0 | tokens per confirmed: 0.0
- Candidate rejection rate: 50% (raw noise filtered; 0% confirmed false positives)

## Techniques tried

| target | class | technique | result | tokens |
|---|---|---|---|---|
| http://127.0.0.1:3000 | recon | mock-baseline-recon | found_candidate | 0 |
| http://127.0.0.1:3000/rest/basket/7 | idor | benchmark seed: known lab case /rest/basket/7 | confirmed | 0 |
| http://127.0.0.1:3000/api/Products/1 | idor | benchmark seed: known lab case /api/Products/1 | discarded | 0 |

## Confirmed findings

### idor — http://127.0.0.1:3000/rest/basket/7

- Technique: benchmark seed: known lab case /rest/basket/7
- Proof: `data_leak`
- Evidence: cross-account read: session A (user 26) received basket 7 owned by user 27 (h***@example.test); own-basket control returned user 26; missing basket 100007 returned no data
- Reproduce:
  1. Start a fresh isolated target container
  1. Register two users (h***@example.test, h***@example.test)
  1. Log in as both users via POST /rest/user/login
  1. GET /rest/basket/7 with user A's bearer token -> HTTP 200, UserId=27
  1. GET /rest/basket/6 with user A's bearer token -> HTTP 200, UserId=26 (own-data control)
  1. GET /rest/basket/100007 with user A's bearer token -> data:null (negative control)
  1. Candidate technique from the ledger: benchmark seed: known lab case /rest/basket/7

## Discarded candidates

- http://127.0.0.1:3000/api/Products/1 (idor, benchmark seed: known lab case /api/Products/1): identical responses for two different accounts: no cross-user data
