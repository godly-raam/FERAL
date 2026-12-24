# Security Policy

`feral` is an offensive security harness: it discovers and verifies web, API
and SAST findings against targets the operator is authorised to test. Two
things are in scope for this policy: **vulnerabilities in feral itself**, and
**reports of abuse** where feral is pointed at systems the operator does not
own.

## Authorized use

Running feral is only permitted against systems you own or have explicit
written permission to test. The scope guard in `crates/core/src/scope.rs`
enforces this mechanically — active tools run only when `scope.targets` names
the host (exactly, by wildcard or by CIDR) and no `scope.exclude` rule matches.
Loopback and Docker-internal names are always allowed so the shipped labs work
without configuration.

The guard is a safety rail, not a grant of authorisation. Editing `scope.toml`
or `engagement.toml` to add a host does not give you permission to test it, and
out-of-scope testing is not a supported use of this project. Do not report
findings that require an out-of-scope target, and do not include third-party
data, credentials or live tokens in a report.

## Reporting a vulnerability in feral

Report privately. Do **not** open a public issue, discussion or pull request
for a suspected vulnerability.

- Preferred: GitHub Security Advisories —
  `https://github.com/godly-raam/feral/security/advisories/new`
- Alternative: a private message to the maintainer through their GitHub
  profile (`https://github.com/godly-raam`), asking for an encrypted channel
  before sending details if the report is sensitive.

Please include:

- affected version or commit, platform and Rust toolchain;
- a minimal reproduction (config fragment, target type, command line);
- the impact you believe it has, and whether it allows escaping the scope
  guard, reading credentials the harness handled, or executing code outside a
  verifier's disposable container;
- whether you intend to publish, and any deadline you are working to.

Never include live engagement credentials, captured customer data or
third-party scope details in a report. Redact tokens; a description of the
shape is enough.

## What we consider a vulnerability

- **Scope-guard bypass** — any path where an adapter, discovery crawl, redirect
  or callback reaches a host that `scope.targets` does not name, or where an
  `exclude` rule is ignored.
- **Credential or secret leakage** — tokens, cookies, captured role values or
  API keys appearing in reports, logs, dashboards, proof artifacts or `curl`
  output that is not masked.
- **Verifier escape** — a confirmed candidate whose replay executes code on the
  host, escapes the sandbox container, or writes outside its temporary
  directory.
- **Report integrity** — a way to make feral emit a confirmed finding without
  the proof artifact satisfying its stated controls, or to forge evidence.
- **Memory-safety or panics in the harness** reachable from target responses or
  imported artifacts (OpenAPI, HAR, Burp XML, SARIF).

Out of scope: findings that require a malicious local operator who can already
edit the config or run code on the host; vulnerabilities in Juice Shop, the
bundled lab images or other third-party targets (report those upstream); and
findings produced by feral against a target (those go to the target's owner
through their own disclosure channel).

## Timelines

| stage | target |
| --- | --- |
| acknowledgement of report | 3 business days |
| initial triage and severity assessment | 10 business days |
| fix or documented mitigation for critical/high | 30 days |
| fix or documented mitigation for medium/low | 90 days |
| public disclosure | coordinated, after a fix ships |

We will keep you updated at each stage, credit you in the advisory unless you
ask otherwise, and coordinate disclosure timing with you. If a report is
declined as out of scope, we will say why and, where useful, point at the
component that should own it.

## Supported versions

Fixes land on `main` and in the latest tagged release. Only the latest release
receives security fixes; older tags are best-effort.

## Release verification

Linux release archives, `SHA256SUMS`, signed `feral-release.json`, and, when
`FERAL_RELEASE_SIGNING_KEY` is configured, `SHA256SUMS.sig` are published from
the release workflow. The pinned Ed25519 release public key is:

- public key hex: `04c1642193c261b225beba4c9c2e00f5567eddbe9de5651e74a2becc93f72257`
- SHA-256 fingerprint: `b6e3bbebe98bd1ab418d7865d0a2a48ac8b8fe2159a0d6b11df4bb376159e554`
- public key PEM:

```text
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEABMFkIZPCYbIlvrpMnC4A9VZ+3b6d5WUedKK+zJP3Ilc=
-----END PUBLIC KEY-----
```

Verify the checksum manifest and archive from the directory that contains
the downloaded release files:

```bash
sha256sum -c SHA256SUMS --ignore-missing
# or: shasum -a 256 -c SHA256SUMS
```

If `SHA256SUMS.sig` is published, verify the Ed25519 signature over the exact
`SHA256SUMS` bytes. Save the public key above as `feral-release-pubkey.pem`,
then run:

```bash
openssl pkeyutl -verify -rawin -pubin \
  -inkey feral-release-pubkey.pem \
  -sigfile SHA256SUMS.sig \
  -in SHA256SUMS
```

The command must print `Signature Verified Successfully`. The installer runs
the same checks and fails closed on a checksum or signature mismatch.
`feral update --check` and `feral update` fetch the latest signed release
manifest over HTTPS, verify it with the pinned key above, reject downgrades,
and verify the archive SHA-256 before replacing the binary. Updates are
opt-in only and send no telemetry; `feral update` writes a temporary file
alongside the binary and renames it into place, or prints manual upgrade
instructions when the directory is not writable.

## Hardening notes for operators

- Install binaries from the official GitHub Releases only, and check the
  archive against the published `SHA256SUMS` before running it
  (`sha256sum -c SHA256SUMS --ignore-missing`, or `shasum -a 256 -c`). Verify
  `SHA256SUMS.sig` with the pinned Ed25519 key when it is present.
- Keep engagement configs, imported sessions (`secrets/*.toml`,
  `*.storageState.json`, `cookies.txt`) and the ledger database out of version
  control; `.gitignore` covers the defaults.
- The dashboard is read-only and loopback-only; do not expose it through a
  proxy. If you must use `--allow-remote`, set `FERAL_DASHBOARD_TOKEN`
  instead of passing `--auth-token` on the command line, so the token stays
  out of shell history and `ps` output.
- Verifier containers run with dropped capabilities, `no-new-privileges`,
  memory/PID caps and a random loopback port. Leave the sandbox settings at
  their defaults unless the target genuinely needs a change.
