# 0013 — Adapters disable outbound side effects by default

## Context

Scanners reach the network on their own: update checks, telemetry, template
downloads and out-of-band callback servers all produce traffic the operator did
not authorize, and the last can confirm findings against infrastructure the
engagement never scoped.

## Decision

Every subprocess adapter passes the flags that remove those side effects:
nuclei runs with interactsh and the update check disabled; semgrep runs with
telemetry and version checks off and a bounded scan; Burp history is read from
a loopback-only REST bridge and only for the target host; MCP servers are
configured, never special-cased in Rust. Output that is entirely malformed is
an error, while individual malformed lines are skipped so a noisy scan still
yields its valid findings. A run that read no file is not reported as clean.

## Consequences

- Adapter traffic is limited to the configured target.
- Blind findings must go through the harness's own OAST provider.
- Adapter updates that add new outbound features need an explicit flag review.
