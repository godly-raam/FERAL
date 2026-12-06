# 0007 — Every candidate gets a fresh disposable target

## Context

Verification replays untrusted payloads. Reusing one target across candidates
lets a previous attempt change the state a later verdict depends on, and lets
an exploit leak into unrelated evidence. Pulling images on demand is also
needed on a fresh machine, where the lab image is not yet local.

## Decision

`Sandbox` starts one container per candidate, published only on a random
loopback port, with resource, memory, pid and capability limits applied
uniformly. The container is force-removed on every exit path, including error
and panic paths; a container that never became reachable is removed by the
spawn path because no owner object exists yet. Missing images are pulled on
demand, draining the progress stream before retrying. Verifiers that bring
their own runtime (a code-replay image) declare that they skip the spawn.

## Consequences

- Verdicts cannot depend on another candidate's side effects.
- Each verification pays container start-up; the benchmark reports wall time.
- Cleanup failures are logged, never fatal, so one stuck container does not
  abort a run.
