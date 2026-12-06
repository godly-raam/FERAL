# 0003 — Token leases are reserved atomically before dispatch

## Context

Concurrent agents previously overspent: each task read the remaining budget,
then spent it, so N in-flight tasks could all pass the same check. Serialising
dispatch with a mutex (`concurrency = 1`) made the numbers correct but removed
the point of the loop.

## Decision

`TokenLedger` keeps two atomics: `reserved`, the leases held by in-flight tasks,
and `spent`, the tokens already charged. Before dispatch a task reserves a fixed
lease (`agents.token_lease` in the config, defaulting to `budget.max_tokens /
max_concurrency`); `try_reserve` refuses the reservation while `spent +
reserved + lease` would exceed `budget.max_tokens`, which leaves the task
queued. On completion the task settles its lease to its actual spend.
`Orchestrator::run` also charges the planner's token delta to `spent` on every
iteration, including the tokens spent before the first dispatch. A task that
never reached an adapter refunds its whole lease, so a cap of one invocation
does not hide the remaining failures.

## Consequences

- Concurrent dispatch cannot overshoot the token or invocation caps: no
  reservation is granted when `spent + reserved + lease` would exceed the limit.
- Planner tokens are charged as they are consumed, so the cap covers planning
  and tool work rather than tool work alone.
- Tests assert both settlement and refund; the ledger summary reports the
  partial run when a cap stopped dispatch.
