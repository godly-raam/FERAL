# 0004 — Anthropic calls use `tool_choice: auto`

## Context

The planner needs exactly one tool call per turn. Requesting a forced tool
choice (`{"type": "tool"}`) is rejected by the Messages API when extended
thinking is enabled, which silently breaks the planner for thinking models.

## Decision

The Anthropic provider sends `"tool_choice": {"type": "auto",
"disable_parallel_tool_use": true}` and validates the response: a completion
without exactly one `tool_use` block is an error, and prose is kept only for
diagnostics. Parallel tool use is disabled so one turn cannot fan out into
ambiguous plans.

## Consequences

- Extended-thinking models work without a fallback path.
- Model misbehaviour (no tool call, two tool calls) surfaces as a planner error
  instead of being reinterpreted from prose.
