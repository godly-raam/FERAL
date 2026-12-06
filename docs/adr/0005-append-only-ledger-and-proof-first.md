# 0005 — The ledger is append-only except for verdicts, proof written first

## Context

Agents dedupe by reading the ledger, and a crashed engagement must be
resumable by replaying it. Mutable rows would let an agent rewrite history, and
a confirmed row without evidence is an unverifiable claim.

## Decision

Attempt rows are append-only. The single permitted mutation is a verifier
verdict: a `found_candidate` row may move to `confirmed` or `discarded`, and
discarded rows keep the verifier's reason. Chain linking only sets `chain_id`.
The proof artifact is written before the verdict that depends on it, so a
confirmed row can never exist without one. Schema changes are additive
(`ALTER TABLE ... ADD COLUMN` guarded by `pragma_table_info`), because older
ledgers must keep opening.

## Consequences

- Concurrent agents claim work through the dedupe key, not by locking rows.
- Reports can always reconstruct how a finding was confirmed.
- Refactoring the schema requires a migration path for existing databases.
