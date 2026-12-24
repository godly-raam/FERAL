# FERAL command reference

Generated from the compiled `feral` binary `--help` output.

## Top-level help

```text
FERAL: code-assisted web/API exploit verification harness

Usage: feral <COMMAND>

Commands:
  engage       Run one closed-loop engagement from a config file
  verify       Re-run FoundCandidate ledger rows in isolated containers before confirming
  replay       Print the recorded decision trace and rejection deltas from a ledger
  audit        Audit a source tree with verbatim-gated LLM review and council triage
  code         Scan a source tree with semgrep and queue each hit for code verification
  ingest       Import OpenAPI, HAR or Burp XML endpoints into the attack surface
  chain        Second planning pass: propose multi-step chains from confirmed findings
  proxy        Run an optional scope-enforcing HTTP/HTTPS CONNECT egress proxy
  serve        Serve the live ledger dashboard (read-only, loopback)
  report       Render a report from the ledger and proof artifacts
  auth         Import a browser-captured session and mint a role snippet
  retest       Replay confirmed proofs and exit non-zero if any still reproduce
  benchmark    Run a lab benchmark described by a YAML file, then write its report
  mcp          Serve the FERAL verification tools over stdio MCP
  fix          Propose a patch, rebuild, retest the proof, and write the patch on success
  keygen       Generate an Ed25519 signing key pair for receipts
  update       Check for or install a signed Linux release update (opt-in, never automatic)
  attest       Write, sign, or verify a tamper-evident engagement attestation
  gc           Remove stale FERAL temp directories and old build artifacts
  project      Add and list engagement projects
  use          Set the active project for stateful commands
  drift        Compare OpenAPI routes with observed HAR traffic; --state tags shadow endpoints
  completions  Generate shell completion scripts for bash, zsh, fish, powershell, or elvish
  help         Print this message or the help of the given subcommand(s)

Options:
  -h, --help     Print help
  -V, --version  Print version
```

## `feral engage`

```text
Run one closed-loop engagement from a config file

Usage: feral engage [OPTIONS]

Options:
      --config <CONFIG>

      --state <STATE>

      --workflow <WORKFLOW>

      --tools <TOOLS>
          Comma-separated adapter allowlist, overriding tools.enabled
      --budget-tokens <BUDGET_TOKENS>
          Override budget.max_tokens
      --budget-invocations <BUDGET_INVOCATIONS>
          Override budget.max_tool_invocations
      --allow-unpriced-model
          Allow models missing from prices.json and budget.model_prices (records zero USD)
  -h, --help
          Print help
```

## `feral verify`

```text
Re-run FoundCandidate ledger rows in isolated containers before confirming

Usage: feral verify [OPTIONS]

Options:
      --config <CONFIG>
      --state <STATE>
      --sarif <SARIF>                  Queue findings from a semgrep SARIF file before replaying
      --cdp-url <CDP_URL>              External CDP WebSocket URL for browser proof oracles (requires --features browser)
      --allow-remote-cdp               Allow a non-loopback CDP WebSocket URL
      --browser-proxy <BROWSER_PROXY>  Route Chromium browser contexts through a FERAL egress proxy URL
  -h, --help                           Print help
```

## `feral replay`

```text
Print the recorded decision trace and rejection deltas from a ledger

Usage: feral replay [OPTIONS]

Options:
      --state <STATE>
  -h, --help           Print help
```

## `feral audit`

```text
Audit a source tree with verbatim-gated LLM review and council triage

Usage: feral audit [OPTIONS] <PATH>

Arguments:
  <PATH>

Options:
      --config <CONFIG>
      --state <STATE>
      --allow-unpriced-model  Allow models missing from prices.json and budget.model_prices (records zero USD)
  -h, --help                  Print help
```

## `feral code`

```text
Scan a source tree with semgrep and queue each hit for code verification

Usage: feral code [OPTIONS]

Options:
      --config <CONFIG>
      --state <STATE>
      --target <TARGET>  Source tree to scan; defaults to the first scope target
      --rules <RULES>    semgrep rule config: "auto" (registry) or a local file/directory [default: auto]
  -h, --help             Print help
```

## `feral ingest`

```text
Import OpenAPI, HAR or Burp XML endpoints into the attack surface

Usage: feral ingest [OPTIONS] --file <FILES>

Options:
      --config <CONFIG>
      --state <STATE>
      --file <FILES>
  -h, --help             Print help
```

## `feral chain`

```text
Second planning pass: propose multi-step chains from confirmed findings

Usage: feral chain [OPTIONS]

Options:
      --config <CONFIG>
      --state <STATE>
      --allow-unpriced-model  Allow models missing from prices.json and budget.model_prices (records zero USD)
  -h, --help                  Print help
```

## `feral proxy`

```text
Run an optional scope-enforcing HTTP/HTTPS CONNECT egress proxy

Usage: feral proxy [OPTIONS] --config <CONFIG>

Options:
      --config <CONFIG>
      --bind <BIND>              [default: 127.0.0.1:8888]
      --allow-remote             Explicitly allow a non-loopback bind; requires a proxy auth token
      --auth-token <AUTH_TOKEN>  Require this token for proxy requests; prefer FERAL_PROXY_TOKEN to avoid shell history
  -h, --help                     Print help
```

## `feral serve`

```text
Serve the live ledger dashboard (read-only, loopback)

Usage: feral serve [OPTIONS]

Options:
      --config <CONFIG>
      --state <STATE>
      --bind <BIND>              [default: 127.0.0.1:8081]
      --allow-remote             Explicitly allow a non-loopback bind; requires an auth token
      --auth-token <AUTH_TOKEN>  Require this token for dashboard requests; prefer FERAL_DASHBOARD_TOKEN to avoid shell history
  -h, --help                     Print help
```

## `feral report`

```text
Render a report from the ledger and proof artifacts

Usage: feral report [OPTIONS]

Options:
      --config <CONFIG>
      --state <STATE>
      --out <OUT>
      --format <FORMAT>          markdown (default), json or sarif [default: markdown]
      --export-poc <EXPORT_POC>  Export per-proof repro.sh, repro.py and agent-handoff.md bundles
  -h, --help                     Print help
```

## `feral auth`

```text
Import a browser-captured session and mint a role snippet

Usage: feral auth <COMMAND>

Commands:
  import  Import storageState / cookies.txt / DevTools headers as a named role
  help    Print this message or the help of the given subcommand(s)

Options:
  -h, --help  Print help
```

## `feral retest`

```text
Replay confirmed proofs and exit non-zero if any still reproduce

Usage: feral retest [OPTIONS] [PROOF_ID]

Arguments:
  [PROOF_ID]

Options:
      --config <CONFIG>
      --state <STATE>
      --proof <PROOF>
      --all
      --json
  -h, --help             Print help
```

## `feral benchmark`

```text
Run a lab benchmark described by a YAML file, then write its report

Usage: feral benchmark [OPTIONS] --benchmark <BENCHMARK>

Options:
      --benchmark <BENCHMARK>
      --out <OUT>
      --json
      --markdown
  -h, --help                   Print help
```

## `feral mcp`

```text
Serve the FERAL verification tools over stdio MCP

Usage: feral mcp [OPTIONS]

Options:
      --config <CONFIG>
      --state <STATE>
      --allow-mutations
  -h, --help             Print help
```

## `feral fix`

```text
Propose a patch, rebuild, retest the proof, and write the patch on success

Usage: feral fix [OPTIONS] --repo <REPO> --proof <PROOF> --rebuild-cmd <REBUILD_CMD>

Options:
      --config <CONFIG>

      --state <STATE>

      --repo <REPO>

      --proof <PROOF>

      --out <OUT>

      --rebuild-cmd <REBUILD_CMD>

      --secondary-provider <SECONDARY_PROVIDER>

      --secondary-model <SECONDARY_MODEL>

      --secondary-api-base <SECONDARY_API_BASE>

      --secondary-api-key-env <SECONDARY_API_KEY_ENV>

      --test-cmd <TEST_CMD>

      --benign-har <BENIGN_HAR>

      --allow-unpriced-model
          Allow models missing from prices.json and budget.model_prices (records zero USD)
  -h, --help
          Print help
```

## `feral keygen`

```text
Generate an Ed25519 signing key pair for receipts

Usage: feral keygen --out <OUT>

Options:
      --out <OUT>
  -h, --help       Print help
```

## `feral update`

```text
Check for or install a signed Linux release update (opt-in, never automatic)

Usage: feral update [OPTIONS]

Options:
      --check
      --manifest-url <MANIFEST_URL>
      --pubkey <PUBKEY>
  -h, --help                         Print help
```

## `feral attest`

```text
Write, sign, or verify a tamper-evident engagement attestation

Usage: feral attest [OPTIONS] [COMMAND]

Commands:
  sign    Sign a proof or attestation bundle with Ed25519
  verify  Verify a signed proof or attestation bundle offline
  help    Print this message or the help of the given subcommand(s)

Options:
      --config <CONFIG>
      --state <STATE>
      --out <OUT>
      --verify <VERIFY>
  -h, --help             Print help
```

## `feral gc`

```text
Remove stale FERAL temp directories and old build artifacts

Usage: feral gc [OPTIONS]

Options:
      --days <DAYS>  [default: 7]
      --dry-run
  -h, --help         Print help
```

## `feral project`

```text
Add and list engagement projects

Usage: feral project <COMMAND>

Commands:
  add   Register a project with its config, state directory, and default workflow
  list  List registered projects and mark the active one
  help  Print this message or the help of the given subcommand(s)

Options:
  -h, --help  Print help
```

## `feral use`

```text
Set the active project for stateful commands

Usage: feral use <NAME>

Arguments:
  <NAME>

Options:
  -h, --help  Print help
```

## `feral drift`

```text
Compare OpenAPI routes with observed HAR traffic; --state tags shadow endpoints

Usage: feral drift [OPTIONS] --openapi <OPENAPI> --har <HAR>

Options:
      --openapi <OPENAPI>
      --har <HAR>
      --state <STATE>
      --json
  -h, --help               Print help
```

## `feral completions`

```text
Generate shell completion scripts for bash, zsh, fish, powershell, or elvish

Usage: feral completions <SHELL>

Arguments:
  <SHELL>  [possible values: bash, elvish, fish, powershell, zsh]

Options:
  -h, --help  Print help
```

## `feral auth import`

```text
Import storageState / cookies.txt / DevTools headers as a named role

Usage: feral auth import [OPTIONS] --role <ROLE>

Options:
      --role <ROLE>
      --playwright <PLAYWRIGHT>  Playwright `storageState` JSON exported from a logged-in browser
      --token-key <TOKEN_KEY>    localStorage key holding the bearer token
      --cookies <COOKIES>        Netscape cookies.txt (browser extension or `curl -c`)
      --headers <HEADERS>        Raw header block copied from DevTools or Burp Repeater
      --out <OUT>                Write the role snippet here instead of stdout
  -h, --help                     Print help
```

## `feral project add`

```text
Register a project with its config, state directory, and default workflow

Usage: feral project add [OPTIONS] --config <CONFIG> --state <STATE> <NAME>

Arguments:
  <NAME>

Options:
      --config <CONFIG>
      --state <STATE>
      --workflow <WORKFLOW>
  -h, --help                 Print help
```

## `feral project list`

```text
List registered projects and mark the active one

Usage: feral project list

Options:
  -h, --help  Print help
```

## `feral attest sign`

```text
Sign a proof or attestation bundle with Ed25519

Usage: feral attest sign [OPTIONS] --in <INPUT> --out <OUT>

Options:
      --in <INPUT>
      --key <KEY>
      --out <OUT>
      --cosign
      --raw         Sign the raw input bytes instead of a JSON bundle
  -h, --help        Print help
```

## `feral attest verify`

```text
Verify a signed proof or attestation bundle offline

Usage: feral attest verify --in <INPUT> --pubkey <PUBKEY>

Options:
      --in <INPUT>
      --pubkey <PUBKEY>
  -h, --help             Print help
```
