use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use crate::error::FeralError;
use crate::ledger::{redact_secrets, AttemptResult, ConfirmedProof, LedgerEntry, ProofRecord};
use crate::tool::VulnClass;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PocBundle {
    pub repro_sh: String,
    pub repro_py: String,
    pub agent_handoff: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum HeaderValue {
    Token(String),
    Cookie,
    Literal(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct HttpStep {
    method: String,
    path: String,
    headers: Vec<(String, HeaderValue)>,
    body: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct HandoffCommands {
    replay: String,
    retest: String,
    fix: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct HandoffFields {
    root_cause: String,
    diff_summary: String,
    suggested_fix: String,
    endpoint: String,
    file: Option<String>,
    line: Option<u64>,
    commands: HandoffCommands,
}

pub fn bundle(entry: &LedgerEntry, proof: &ProofRecord) -> PocBundle {
    let steps = parse_curl_steps(&curl_source(proof));
    let fields = handoff_fields(entry, proof);
    PocBundle {
        repro_sh: render_shell(&steps),
        repro_py: render_python(&steps),
        agent_handoff: render_handoff(entry, proof, &fields),
    }
}

pub fn agent_payload(entry: &LedgerEntry, proof: &ProofRecord) -> Value {
    let bundle = bundle(entry, proof);
    let fields = handoff_fields(entry, proof);
    json!({
        "schema_version": "feral.agent-handoff.v1",
        "proof_id": proof.id,
        "parent_proof_id": proof.parent_proof_id,
        "variant_of": proof.variant_of,
        "verdict": proof.outcome.as_str(),
        "kind": proof.kind,
        "vuln_class": entry.hypothesis.as_str(),
        "endpoint": fields.endpoint,
        "technique": redact_secrets(&entry.technique),
        "root_cause_summary": fields.root_cause,
        "diff_summary": fields.diff_summary,
        "affected": {
            "endpoint": fields.endpoint,
            "file": fields.file,
            "line": fields.line,
        },
        "suggested_fix": fields.suggested_fix,
        "commands": {
            "replay": fields.commands.replay,
            "retest": fields.commands.retest,
            "fix": fields.commands.fix,
        },
        "agent_handoff_markdown": bundle.agent_handoff,
        "repro_sh": bundle.repro_sh,
        "repro_py": bundle.repro_py,
        "redacted": true,
    })
}

pub fn export_confirmed(dir: &Path, proofs: &[ConfirmedProof]) -> Result<Vec<PathBuf>, FeralError> {
    std::fs::create_dir_all(dir)?;
    let mut written = Vec::new();
    for item in proofs {
        if item.proof.outcome != AttemptResult::Confirmed {
            continue;
        }
        let bundle = bundle(&item.finding, &item.proof);
        let target = dir.join(item.proof.id.to_string());
        std::fs::create_dir_all(&target)?;
        for (name, content) in [
            ("repro.sh", bundle.repro_sh.as_str()),
            ("repro.py", bundle.repro_py.as_str()),
            ("agent-handoff.md", bundle.agent_handoff.as_str()),
        ] {
            let path = target.join(name);
            std::fs::write(&path, content)?;
            written.push(path);
        }
    }
    Ok(written)
}

fn handoff_fields(entry: &LedgerEntry, proof: &ProofRecord) -> HandoffFields {
    let endpoint = redact_secrets(&entry.endpoint_or_target);
    let evidence = compact_text(&proof.evidence, 280);
    let (root_cause, suggested_fix) = cause_and_fix(entry.hypothesis, proof.kind.as_deref());
    let (file, line) = affected_location(&entry.endpoint_or_target);
    let diff_summary = match (file.as_deref(), line) {
        (Some(file), Some(line)) => format!(
            "No source diff is embedded in the proof artifact. Map the fix to {file}:{line}, apply the patch, and prove it with `feral fix`."
        ),
        _ => format!(
            "No source diff is embedded in the proof artifact. The finding is an HTTP proof for {endpoint}; apply the server-side fix and prove it with `feral fix`."
        ),
    };
    HandoffFields {
        root_cause: format!("{root_cause} Evidence: {evidence}"),
        diff_summary,
        suggested_fix: suggested_fix.to_string(),
        endpoint,
        file,
        line,
        commands: HandoffCommands {
            replay: "feral replay".to_string(),
            retest: format!("feral retest --proof {}", proof.id),
            fix: format!(
                "feral fix --proof {} --repo <path-to-repo> --rebuild-cmd '<rebuild-command>'",
                proof.id
            ),
        },
    }
}

fn cause_and_fix(class: VulnClass, kind: Option<&str>) -> (&'static str, &'static str) {
    match (class, kind.unwrap_or_default()) {
        (VulnClass::Idor, _) | (_, "data_leak") => (
            "The endpoint authenticates the caller but does not bind the requested object to that caller. A server-side ownership check is missing before the object is read or changed.",
            "Load the object by ID, compare its owner or tenant with the authenticated principal, and return 403/404 before serializing when they differ. Add cross-account regression tests for this route and every sibling resource.",
        ),
        (VulnClass::AuthBypass, _) | (_, "auth_bypass") | (_, "browser_spa_auth") => (
            "The endpoint allows a request past an authentication or role boundary because the server does not enforce the authorization rule.",
            "Enforce authentication and role authorization in the server handler or middleware, deny anonymous and expired sessions fail-closed, and add tests proving lower roles receive 401/403.",
        ),
        (VulnClass::Ssrf, _) | (_, "callback") => (
            "Server-side request logic accepts attacker-controlled destinations without an allowlist or egress restriction.",
            "Resolve and validate the destination before fetching, allow only required schemes and hosts, block loopback/private/link-local ranges, and disable redirects to untrusted hosts.",
        ),
        (VulnClass::Xss, _) | (_, "browser_xss") => (
            "User-controlled content reaches an executable browser context without context-aware output encoding.",
            "Escape output for the target HTML context, remove unsafe DOM sinks, and enforce a restrictive Content-Security-Policy.",
        ),
        (VulnClass::Rce, _) | (_, "code_exec") => (
            "Attacker-controlled input reaches a command execution sink without separation from interpreter syntax.",
            "Use parameterized process APIs without a shell, validate arguments against an allowlist, and run the operation with least privilege.",
        ),
        (VulnClass::Deserialization, _) => (
            "Untrusted serialized data is deserialized into arbitrary types without a type allowlist.",
            "Restrict deserialization to explicit safe types, reject unknown polymorphic fields, and avoid native object deserialization on request data.",
        ),
        (_, "code_vuln") => (
            "A source-level flaw is reachable through the generated reproduction and crosses a security boundary.",
            "Apply the minimal validation or sanitization fix at the mapped source location, rebuild the target, and rerun `feral retest`.",
        ),
        (VulnClass::InfoDisclosure, _) => (
            "The endpoint exposes non-public information without an adequate authorization or data-minimization check.",
            "Remove sensitive fields from the response, require authorization for the resource, and return only fields required by the caller.",
        ),
        _ => (
            "The deterministic verifier confirmed the reported behavior against the target.",
            "Add server-side validation or authorization at the affected endpoint, rebuild, and prove the patch with `feral fix` or `feral retest`.",
        ),
    }
}

fn affected_location(location: &str) -> (Option<String>, Option<u64>) {
    let head = location.split('#').next().unwrap_or(location).trim();
    if head.starts_with("http://") || head.starts_with("https://") {
        return (None, None);
    }
    if let Some((file, line)) = head.rsplit_once(':') {
        if !file.is_empty() && !file.contains("://") {
            if let Ok(line) = line.trim().parse::<u64>() {
                if line > 0 {
                    return (Some(file.to_string()), Some(line));
                }
            }
        }
    }
    (None, None)
}

fn render_handoff(entry: &LedgerEntry, proof: &ProofRecord, fields: &HandoffFields) -> String {
    let mut out = String::new();
    out.push_str("# Agent handoff\n\n");
    out.push_str(&format!(
        "{} at `{}`\n\n",
        entry.hypothesis.as_str(),
        fields.endpoint
    ));
    out.push_str(&format!("- Proof ID: `{}`\n", proof.id));
    if let Some(parent) = proof.parent_proof_id {
        out.push_str(&format!("- Parent proof ID: `{parent}`\n"));
    }
    if let Some(variant_of) = &proof.variant_of {
        out.push_str(&format!("- Variant of: `{}`\n", redact_secrets(variant_of)));
    }
    out.push_str(&format!(
        "- Verdict: **{}** (`{}`)\n",
        verdict_label(proof.outcome),
        proof.outcome.as_str()
    ));
    out.push_str(&format!(
        "- Proof kind: `{}`\n\n",
        proof.kind.as_deref().unwrap_or("unspecified")
    ));
    out.push_str("## Root cause summary\n\n");
    out.push_str(&fields.root_cause);
    out.push_str("\n\n## Exact proof verdict\n\n");
    out.push_str(&format!("- Verdict: {}\n", verdict_label(proof.outcome)));
    out.push_str(&format!(
        "- Kind: {}\n",
        proof.kind.as_deref().unwrap_or("unspecified")
    ));
    out.push_str(&format!(
        "- Evidence: {}\n",
        compact_text(&proof.evidence, 800)
    ));
    out.push_str("\n## Diff summary\n\n");
    out.push_str(&fields.diff_summary);
    out.push_str("\n\n## Affected endpoint/file/line\n\n");
    out.push_str(&format!("- Endpoint: {}\n", fields.endpoint));
    out.push_str(&format!(
        "- File: {}\n",
        fields.file.as_deref().unwrap_or("not mapped")
    ));
    out.push_str(&format!(
        "- Line: {}\n",
        fields
            .line
            .map(|line| line.to_string())
            .unwrap_or_else(|| "not mapped".to_string())
    ));
    out.push_str("\n## Suggested fix\n\n");
    out.push_str(&fields.suggested_fix);
    out.push_str("\n\n## Reproduction\n\n");
    out.push_str("`repro.sh` (standalone curl) and `repro.py` (Python 3 standard library only) read `$TARGET_BASE_URL`, `$FERAL_TOKEN_A`, and optional `$FERAL_COOKIE_A`. They never embed captured credentials.\n");
    out.push_str("\n## Commands\n\n```sh\n");
    out.push_str(&fields.commands.replay);
    out.push('\n');
    out.push_str(&fields.commands.retest);
    out.push('\n');
    out.push_str(&fields.commands.fix);
    out.push_str("\n```\n");
    out
}

fn verdict_label(outcome: AttemptResult) -> &'static str {
    match outcome {
        AttemptResult::Confirmed => "Confirmed",
        other => other.as_str(),
    }
}

fn compact_text(text: &str, max: usize) -> String {
    let redacted = redact_secrets(text);
    let joined = redacted.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut out: String = joined.chars().take(max).collect();
    if joined.chars().count() > max {
        out.push_str("...");
    }
    out
}

fn curl_source(proof: &ProofRecord) -> String {
    if let Some(curl) = proof
        .curl
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        return curl.to_string();
    }
    for step in &proof.steps {
        if let Some(index) = step.find("curl ") {
            return step[index..].to_string();
        }
    }
    String::new()
}

fn parse_curl_steps(source: &str) -> Vec<HttpStep> {
    let mut joined = Vec::new();
    let mut buffer = String::new();
    for line in source.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(head) = trimmed.strip_suffix('\\') {
            buffer.push_str(head.trim_end());
            buffer.push(' ');
        } else {
            buffer.push_str(trimmed);
            joined.push(std::mem::take(&mut buffer));
        }
    }
    if !buffer.trim().is_empty() {
        joined.push(buffer);
    }
    joined
        .iter()
        .filter_map(|line| parse_curl_line(line))
        .collect()
}

fn parse_curl_line(line: &str) -> Option<HttpStep> {
    let index = line.find("curl ")?;
    let tokens = shell_tokens(&line[index..]);
    let mut method = "GET".to_string();
    let mut headers = Vec::new();
    let mut body = None;
    let mut url = None;
    let mut index = 1usize;
    while index < tokens.len() {
        match tokens[index].as_str() {
            "-X" | "--request" => {
                let Some(value) = tokens.get(index + 1) else {
                    break;
                };
                method = value.to_ascii_uppercase();
                index += 2;
            }
            "-H" | "--header" => {
                let Some(value) = tokens.get(index + 1) else {
                    break;
                };
                if let Some((name, header_value)) = value.split_once(':') {
                    let name = name.trim();
                    if !name.is_empty() {
                        headers
                            .push((name.to_string(), classify_header(name, header_value.trim())));
                    }
                }
                index += 2;
            }
            "--data" | "--data-raw" | "--data-binary" | "-d" => {
                let Some(value) = tokens.get(index + 1) else {
                    break;
                };
                body = Some(redact_secrets(value));
                index += 2;
            }
            "-u" | "--user" => {
                index += 2;
            }
            value
                if value.starts_with("http://")
                    || value.starts_with("https://")
                    || value.starts_with('/') =>
            {
                url = Some(value.to_string());
                index += 1;
            }
            value if value.starts_with('-') => {
                index += 1;
            }
            value => {
                if url.is_none() {
                    url = Some(value.to_string());
                }
                index += 1;
            }
        }
    }
    let url = url?;
    let path = curl_path(&url);
    if body.is_some() && method == "GET" && line.contains("--data") {
        method = "POST".to_string();
    }
    Some(HttpStep {
        method,
        path,
        headers,
        body,
    })
}

fn curl_path(url: &str) -> String {
    let raw = match url::Url::parse(url) {
        Ok(parsed) => {
            let mut path = parsed.path().to_string();
            if path.is_empty() {
                path.push('/');
            }
            if let Some(query) = parsed.query() {
                path.push('?');
                path.push_str(query);
            }
            path
        }
        Err(_) if url.starts_with('/') => url.to_string(),
        Err(_) => format!("/{}", url.trim_start_matches('/')),
    };
    redact_secrets(&raw)
}

fn classify_header(name: &str, value: &str) -> HeaderValue {
    let lower = name.to_ascii_lowercase();
    let value_lower = value.to_ascii_lowercase();
    if lower.contains("cookie") {
        return HeaderValue::Cookie;
    }
    let sensitive = lower.contains("authorization")
        || lower.contains("token")
        || lower.contains("api-key")
        || lower.contains("apikey")
        || lower.contains("secret")
        || lower.contains("session")
        || value.contains("<redacted>")
        || value.starts_with('$');
    if sensitive {
        let prefix = if lower.contains("authorization") {
            if value_lower.starts_with("basic ") {
                "Basic "
            } else {
                "Bearer "
            }
        } else {
            ""
        };
        return HeaderValue::Token(prefix.to_string());
    }
    HeaderValue::Literal(sanitize_literal(value))
}

fn sanitize_literal(value: &str) -> String {
    redact_secrets(value)
        .replace(['\r', '\n'], " ")
        .trim()
        .to_string()
}

fn shell_tokens(line: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut chars = line.chars().peekable();
    let mut quote: Option<char> = None;
    let mut started = false;
    while let Some(ch) = chars.next() {
        match quote {
            Some('\'') => {
                if ch == '\'' {
                    quote = None;
                } else {
                    current.push(ch);
                }
            }
            Some('"') => {
                if ch == '"' {
                    quote = None;
                } else if ch == '\\' {
                    if let Some(next) = chars.next() {
                        current.push(next);
                    }
                } else {
                    current.push(ch);
                }
            }
            _ => {
                if ch == '\'' || ch == '"' {
                    quote = Some(ch);
                    started = true;
                } else if ch == '\\' {
                    if let Some(next) = chars.next() {
                        current.push(next);
                        started = true;
                    }
                } else if ch.is_whitespace() {
                    if started {
                        tokens.push(std::mem::take(&mut current));
                    }
                    started = false;
                } else {
                    current.push(ch);
                    started = true;
                }
            }
        }
    }
    if started || !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

fn shell_single_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn escape_double(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('$', "\\$")
        .replace('`', "\\`")
}

fn render_shell(steps: &[HttpStep]) -> String {
    let mut out = String::from(
        "#!/bin/sh\nset -eu\n: \"${TARGET_BASE_URL:?set TARGET_BASE_URL}\"\nBASE_URL=\"$TARGET_BASE_URL\"\nBASE_URL=\"${BASE_URL%/}\"\n: \"${FERAL_TOKEN_A:?set FERAL_TOKEN_A}\"\n: \"${FERAL_COOKIE_A:=}\"\n",
    );
    if steps.is_empty() {
        out.push_str("printf '%s\\n' 'No HTTP reproduction command was captured for this proof; use feral retest --proof <id>.'\n");
        return out;
    }
    for step in steps {
        let mut command = format!(
            "curl -i -sS -X {} \"$BASE_URL\"{}",
            step.method,
            shell_single_quote(&step.path)
        );
        for (name, value) in &step.headers {
            let header = match value {
                HeaderValue::Token(prefix) => format!(
                    "\"{}: {}$FERAL_TOKEN_A\"",
                    escape_double(name),
                    escape_double(prefix)
                ),
                HeaderValue::Cookie => {
                    format!("\"{}: $FERAL_COOKIE_A\"", escape_double(name))
                }
                HeaderValue::Literal(value) => shell_single_quote(&format!("{name}: {value}")),
            };
            command.push_str(&format!(" -H {header}"));
        }
        if let Some(body) = &step.body {
            command.push_str(&format!(" --data {}", shell_single_quote(body)));
        }
        out.push_str(&command);
        out.push('\n');
    }
    out
}

fn python_string(value: &str) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| "\"\"".to_string())
}

fn render_python(steps: &[HttpStep]) -> String {
    let mut out = String::from(
        "#!/usr/bin/env python3\nimport os\nimport urllib.error\nimport urllib.request\n\nBASE_URL = os.environ.get(\"TARGET_BASE_URL\", \"\").rstrip(\"/\")\nTOKEN = os.environ.get(\"FERAL_TOKEN_A\", \"\")\nCOOKIE = os.environ.get(\"FERAL_COOKIE_A\", \"\")\nif not BASE_URL:\n    raise SystemExit(\"TARGET_BASE_URL is required (export $TARGET_BASE_URL)\")\nif not TOKEN:\n    raise SystemExit(\"FERAL_TOKEN_A is required (export $FERAL_TOKEN_A)\")\n\n\ndef send(method, path, headers, body):\n    data = body.encode(\"utf-8\") if body is not None else None\n    request = urllib.request.Request(BASE_URL + path, data=data, headers=headers, method=method)\n    try:\n        with urllib.request.urlopen(request, timeout=20) as response:\n            print(response.status)\n            print(response.read().decode(\"utf-8\", \"replace\"))\n    except urllib.error.HTTPError as error:\n        print(error.code)\n        print(error.read().decode(\"utf-8\", \"replace\"))\n\n",
    );
    if steps.is_empty() {
        out.push_str("print(\"No HTTP reproduction command was captured for this proof; use feral retest --proof <id>.\")\n");
        return out;
    }
    for step in steps {
        let headers = step
            .headers
            .iter()
            .map(|(name, value)| {
                let expr = match value {
                    HeaderValue::Token(prefix) if prefix.is_empty() => "TOKEN".to_string(),
                    HeaderValue::Token(prefix) => format!(
                        "{} + TOKEN",
                        python_string(&format!("{} ", prefix.trim_end()))
                    ),
                    HeaderValue::Cookie => "COOKIE".to_string(),
                    HeaderValue::Literal(value) => python_string(value),
                };
                format!("{}: {}", python_string(name), expr)
            })
            .collect::<Vec<_>>()
            .join(", ");
        let body = step
            .body
            .as_deref()
            .map(python_string)
            .unwrap_or_else(|| "None".to_string());
        out.push_str(&format!(
            "send({}, {}, {{{}}}, {})\n",
            python_string(&step.method),
            python_string(&step.path),
            headers,
            body
        ));
    }
    out
}
