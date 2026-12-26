# Agent integrations

Connect an agent to FERAL through the existing `feral mcp` stdio server. The server uses local JSON-RPC over stdin/stdout. It does not open a network listener, and it sends no telemetry.

## Prerequisites

1. Build FERAL locally. Prebuilt GitHub releases are not published yet.

   ```bash
   cargo build --release --locked
   ```

   The binary is at `target/release/feral`. Docker is required for verifier sandboxes. Rust 1.89 or newer is required to build.

2. Prepare a scoped engagement config. Copy `configs/engagement.example.toml` to a private path and edit it for the engagement:
   - Set `[scope] targets`, `exclude`, `allowed_classes`, and `expires_at` or `testing_window`.
   - Keep `[scope] allow_destructive = false` unless the engagement explicitly permits destructive requests.
   - Set `[verify] image` and `port`, `[ledger] path`, and `[budget] max_cost_usd`.
   - Create the state directory, for example `mkdir -p /absolute/path/to/.feral`.

   Use absolute paths for `--config` and `--state`. MCP clients launch the server from another directory, so relative paths can point at the wrong project. Do not omit `--config` or `--state` in agent configs: `feral mcp` requires a state directory unless an active project was selected with `feral use`, and a scoped config keeps the server from running against an unintended target.

The server command is:

```text
feral mcp --config /absolute/path/to/configs/engagement.toml --state /absolute/path/to/.feral
```

`--allow-mutations` is optional and is not included in the templates. Without it, state-changing replays require operator approval through MCP elicitation; clients that do not support elicitation get `mutation_not_approved`. Destructive methods `DELETE` and `PURGE` stay blocked unless the engagement config sets `[scope] allow_destructive = true`.

## Claude Code

Use the one-liner from your project directory:

```bash
claude mcp add --transport stdio feral -- \
  /absolute/path/to/feral mcp \
  --config /absolute/path/to/configs/engagement.toml \
  --state /absolute/path/to/.feral
```

Or copy the project-scoped template into the repository root where Claude Code runs:

```bash
cp configs/mcp/claude-code.mcp.json.example .mcp.json
```

Edit the absolute `command` and `args` paths in `.mcp.json` before use. The template uses `"type": "stdio"` and an empty `"env"` object. Add only real FERAL environment variables if the engagement needs them, and never put tokens or secrets in a committed `.mcp.json`. Project-scoped `.mcp.json` servers show an approval prompt when Claude Code opens the project; review and approve the server before use. Keep `.mcp.json` out of version control when it contains private paths or project details.

Check the configured server with:

```bash
claude mcp list
```

## OpenAI Codex CLI

Use the one-liner:

```bash
codex mcp add feral -- \
  /absolute/path/to/feral mcp \
  --config /absolute/path/to/configs/engagement.toml \
  --state /absolute/path/to/.feral
```

Or merge `configs/mcp/codex.config.toml.example` into `~/.codex/config.toml` and edit the absolute paths:

```bash
cat configs/mcp/codex.config.toml.example >> ~/.codex/config.toml
```

Do not append the block twice; edit the existing `[mcp_servers.feral]` entry instead. The example has an empty `env = {}`. Add only real FERAL environment variables your engagement needs, such as `FERAL_MAILBOX_TOKEN` or a provider key variable named by your config.

Check the configured server with:

```bash
codex mcp list
```

Or run `/mcp` inside the Codex TUI to see its MCP server status.

## Tools exposed and safety boundary

These are the four tools advertised by `feral mcp`:

| Tool | Boundary | Notes |
| --- | --- | --- |
| `feral_endpoint_coverage` | Read-only (ledger only) | Returns endpoint coverage and per-route rows from the engagement ledger. It does not contact the target. |
| `feral_ingest_sarif` | Local file read and ledger write | Reads a SARIF 2.1.0 file from the server host and imports verification candidates. It does not contact the target. |
| `feral_verify_candidate` | Target-touching | Re-checks scope, authorization window, allowed classes, and side-effect policy. Runs verification in a fresh Docker sandbox. A state-changing method requires MCP elicitation approval unless `--allow-mutations` is passed; destructive methods still need `[scope] allow_destructive = true`. Writes the verdict and proof to the ledger. |
| `feral_retest_proof` | Target-touching | Replays one confirmed proof by `proof_id` or all confirmed proofs with `all = true`. Re-checks scope, rate limits, and the mutation approval gate. Writes retest records to the ledger. |

Scope is enforced in Rust before every active probe or retest. An out-of-scope target or location returns an `out_of_scope` tool error. Authorization windows, allowed classes, rate limits, and side-effect policy also apply on each call. Set `[budget] max_cost_usd` in the engagement config to cap paid LLM spending (`0.0` disables paid LLM calls); this cap applies to FERAL commands that use LLM providers. Keep `--allow-mutations` off unless a human operator is ready to review each state-changing request.
