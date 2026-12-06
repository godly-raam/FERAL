# 0014 — Planner context is a compact state graph plus matched skills

## Context

Long engagements produce more raw scanner output than any context window can
hold, and injecting every playbook on every turn drowns the actual state.
Embeddings and a vector store add a service dependency for a retrieval problem
that signals already solve.

## Decision

The supervisor reads a compact engagement state (endpoints, actors,
hypotheses, verdicts) built from the ledger; raw response bodies are never
stored there. Skills are Markdown files with flat YAML frontmatter matched on
observed technology and vulnerability-class signals; only matched playbooks are
injected, plus a character-capped notes excerpt (default cap enforced in
config). A skill without targeting metadata is always relevant. Chain reasoning
proposes steps as `found_candidate` rows sharing a `chain_id`, and each step
must survive its own verifier.

## Consequences

- Planner context stays bounded and reproducible without an external service.
- Recall depends on recon producing signals; unmatched playbooks stay out.
- Chain proposals cannot become findings without independent replay.
