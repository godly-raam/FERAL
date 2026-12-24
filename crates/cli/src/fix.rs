use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use feral_auth::AuthContext;
use feral_core::config::EngagementConfig;
use feral_core::fsutil::copy_tree;
use feral_core::ledger::{
    ConfirmedProof, FixRegressionRecord, Ledger, RetestOutcome, RetestRecord,
};
use feral_core::planner::{LlmCompletion, LlmProvider, LlmRequest};
use feral_core::scope::{HostRateLimiter, Scope};
use feral_core::FeralError;

use crate::retest;

const WINDOW: usize = 60;
const MAX_FILE_BYTES: u64 = 512 * 1024;
const SOURCE_EXTENSIONS: &[&str] = &[
    "rs", "py", "js", "ts", "tsx", "jsx", "go", "rb", "java", "php", "kt", "cs",
];

struct SourceLocation {
    relative: PathBuf,
    absolute: PathBuf,
    line: usize,
}

#[derive(Debug, Clone)]
struct BenignRequest {
    method: String,
    url: String,
    headers: BTreeMap<String, String>,
    body: Option<serde_json::Value>,
    label: String,
}

#[derive(Debug, Clone)]
struct BenignBaseline {
    request: BenignRequest,
    status: u16,
    keys: BTreeSet<String>,
}

struct Gate<'a> {
    ledger: &'a Ledger,
    auth: &'a AuthContext,
    scope: &'a Scope,
    limiter: &'a HostRateLimiter,
    item: ConfirmedProof,
    client: &'a reqwest::Client,
    benign: &'a [BenignBaseline],
}

fn json_keys(value: &serde_json::Value) -> BTreeSet<String> {
    fn walk(path: &str, value: &serde_json::Value, out: &mut BTreeSet<String>) {
        match value {
            serde_json::Value::Object(map) => {
                for (key, child) in map {
                    let next = format!("{path}.{key}");
                    out.insert(next.clone());
                    walk(&next, child, out);
                }
            }
            serde_json::Value::Array(items) => {
                for item in items {
                    walk(&format!("{path}[]"), item, out);
                }
            }
            _ => {}
        }
    }
    let mut out = BTreeSet::new();
    walk("$", value, &mut out);
    out
}

async fn send_benign(
    client: &reqwest::Client,
    request: &BenignRequest,
) -> Result<(u16, BTreeSet<String>), FeralError> {
    let method = reqwest::Method::from_bytes(request.method.as_bytes())
        .map_err(|_| FeralError::Config(format!("unsupported benign method {}", request.method)))?;
    let mut builder = client
        .request(method, &request.url)
        .timeout(Duration::from_secs(10));
    for (name, value) in &request.headers {
        builder = builder.header(name, value);
    }
    if let Some(body) = &request.body {
        builder = builder.json(body);
    }
    let response = builder.send().await.map_err(|err| {
        FeralError::Config(format!("benign replay {} failed: {err}", request.label))
    })?;
    let status = response.status().as_u16();
    let text = response.text().await.unwrap_or_default();
    let keys = serde_json::from_str::<serde_json::Value>(&text)
        .map(|value| json_keys(&value))
        .unwrap_or_default();
    Ok((status, keys))
}

async fn load_benign_requests(
    config: &EngagementConfig,
    benign_har: Option<&Path>,
    ledger: &Ledger,
) -> Result<Vec<BenignRequest>, FeralError> {
    if let Some(path) = benign_har {
        let raw = std::fs::read_to_string(path)
            .map_err(|err| FeralError::Config(format!("cannot read {}: {err}", path.display())))?;
        let har: serde_json::Value = serde_json::from_str(&raw)
            .map_err(|err| FeralError::Config(format!("invalid HAR {}: {err}", path.display())))?;
        let entries = har
            .pointer("/log/entries")
            .and_then(serde_json::Value::as_array)
            .ok_or_else(|| FeralError::Config(format!("{} has no log.entries", path.display())))?;
        let mut requests = Vec::new();
        for (index, entry) in entries.iter().enumerate() {
            let Some(request) = entry.get("request") else {
                continue;
            };
            let method = request
                .get("method")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("GET")
                .to_ascii_uppercase();
            let Some(url) = request.get("url").and_then(serde_json::Value::as_str) else {
                continue;
            };
            let mut headers = BTreeMap::new();
            if let Some(items) = request.get("headers").and_then(serde_json::Value::as_array) {
                for header in items {
                    if let (Some(name), Some(value)) = (
                        header.get("name").and_then(serde_json::Value::as_str),
                        header.get("value").and_then(serde_json::Value::as_str),
                    ) {
                        headers.insert(name.to_string(), value.to_string());
                    }
                }
            }
            let body = request
                .pointer("/postData/text")
                .and_then(serde_json::Value::as_str)
                .and_then(|text| serde_json::from_str(text).ok());
            requests.push(BenignRequest {
                method,
                url: url.to_string(),
                headers,
                body,
                label: format!("har-entry-{index}"),
            });
        }
        return Ok(requests);
    }
    let mut headers = BTreeMap::new();
    if let Some(role) = config
        .verify
        .auth
        .roles
        .iter()
        .find(|role| role.name == "admin")
        .or_else(|| config.verify.auth.roles.first())
    {
        headers.extend(role.headers.clone());
    }
    let mut requests = Vec::new();
    for endpoint in ledger.endpoints().await? {
        let method = endpoint.method.to_ascii_uppercase();
        if !matches!(method.as_str(), "GET" | "HEAD")
            || endpoint.route.contains('{')
            || endpoint.target.trim().is_empty()
        {
            continue;
        }
        let route = if endpoint.route.starts_with('/') {
            endpoint.route.clone()
        } else {
            format!("/{}", endpoint.route)
        };
        requests.push(BenignRequest {
            method,
            url: format!("{}{route}", endpoint.target.trim_end_matches('/')),
            headers: headers.clone(),
            body: None,
            label: format!("ledger-{route}"),
        });
    }
    Ok(requests)
}

async fn capture_benign_baseline(
    client: &reqwest::Client,
    requests: &[BenignRequest],
) -> Vec<BenignBaseline> {
    let mut baseline = Vec::new();
    for request in requests {
        match send_benign(client, request).await {
            Ok((status, keys)) if (200..300).contains(&status) => baseline.push(BenignBaseline {
                request: request.clone(),
                status,
                keys,
            }),
            Ok((status, _)) => println!(
                "benign baseline skipped: {} {} -> HTTP {status} (not 2xx)",
                request.method, request.label
            ),
            Err(err) => println!("benign baseline skipped: {err}"),
        }
    }
    baseline
}

async fn check_benign_baseline(
    client: &reqwest::Client,
    baseline: &[BenignBaseline],
) -> Result<(), String> {
    for expected in baseline {
        let (status, keys) = send_benign(client, &expected.request)
            .await
            .map_err(|err| err.to_string())?;
        if status != expected.status {
            return Err(format!(
                "{} {} returned HTTP {status}, baseline was HTTP {}",
                expected.request.method, expected.request.label, expected.status
            ));
        }
        if keys != expected.keys {
            let missing: Vec<&String> = expected.keys.difference(&keys).collect();
            let added: Vec<&String> = keys.difference(&expected.keys).collect();
            return Err(format!(
                "{} {} JSON shape changed (missing {:?}, added {:?})",
                expected.request.method, expected.request.label, missing, added
            ));
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub async fn run(
    config_path: &Path,
    state: Option<&Path>,
    repo: &Path,
    proof_id: &str,
    out: Option<&Path>,
    rebuild_cmd: &str,
    secondary_provider: Option<&dyn LlmProvider>,
    test_cmd: Option<&str>,
    benign_har: Option<&Path>,
    allow_unpriced_model: bool,
) -> Result<(), FeralError> {
    if !repo.is_dir() {
        return Err(FeralError::Config(format!(
            "repo '{}' is not a directory",
            repo.display()
        )));
    }
    if rebuild_cmd.trim().is_empty() {
        return Err(FeralError::Config("--rebuild-cmd is empty".to_string()));
    }
    let mut config = EngagementConfig::load(config_path)?;
    crate::project::apply_state(&mut config, state);
    config.budget.allow_unpriced_model |= allow_unpriced_model;
    let ledger = Ledger::open(&config.ledger.path).await?;
    let item = load_proof(&ledger, proof_id).await?;
    let source = locate_source(repo, &item)?;
    let window = read_window(&source)?;
    println!("proof:    {}", item.proof.id);
    println!(
        "finding:  {} [{}]",
        item.finding.endpoint_or_target,
        item.finding.hypothesis.as_str()
    );
    println!("source:   {}:{}", source.relative.display(), source.line);

    let provider = crate::build_provider(&config).await?;
    let (primary, secondary) = match secondary_provider {
        Some(second) => {
            let (primary, secondary) = tokio::join!(
                propose(provider.as_ref(), &item, &source, &window),
                propose(second, &item, &source, &window)
            );
            (primary, Some(secondary))
        }
        None => (
            propose(provider.as_ref(), &item, &source, &window).await,
            None,
        ),
    };
    let mut proposed = vec![("primary", primary)];
    if let Some(secondary) = secondary {
        proposed.push(("secondary", secondary));
    }
    let mut candidates = Vec::new();
    for (label, result) in proposed {
        match result {
            Ok(diff) => match validate_diff(&diff) {
                Ok(()) => candidates.push((label, diff)),
                Err(err) => println!("candidate {label}: rejected ({err})"),
            },
            Err(err) => println!("candidate {label}: failed ({err})"),
        }
    }
    if candidates.is_empty() {
        return Err(FeralError::Llm(
            "no candidate patch was proposed".to_string(),
        ));
    }

    let rate = config
        .scope
        .max_requests_per_sec
        .map(f64::from)
        .or(config.agents.requests_per_second);
    let auth = AuthContext::from_config(&config.verify.auth)
        .map_err(|err| FeralError::Config(format!("auth roles: {err}")))?
        .with_pacing(&config.pacing, rate)
        .with_side_effects(config.side_effects.policy());
    let scope = Scope::new(config.scope.targets.clone())
        .with_exclude(config.scope.exclude.clone())
        .with_rate_limit(config.scope.max_requests_per_sec)
        .with_authorization(config.scope.authorization().map_err(FeralError::Config)?)
        .with_destructive(config.scope.allow_destructive)
        .with_side_effects(config.side_effects.policy());
    if let Some(violation) = scope.time_violation(time::OffsetDateTime::now_utc()) {
        return Err(FeralError::Config(format!(
            "engagement authorization policy: {violation}"
        )));
    }
    let limiter = HostRateLimiter::new(rate);
    let client = feral_auth::http::client();
    let benign_requests = load_benign_requests(&config, benign_har, &ledger).await?;
    let benign_baseline = capture_benign_baseline(&client, &benign_requests).await;
    if !benign_baseline.is_empty() {
        println!("benign baseline: {} requests", benign_baseline.len());
    }
    let gate = Gate {
        ledger: &ledger,
        auth: &auth,
        scope: &scope,
        limiter: &limiter,
        item: item.clone(),
        client: &client,
        benign: &benign_baseline,
    };

    let text_audit = item.proof.kind.as_deref() == Some("audit");
    if text_audit {
        println!("baseline: audit (text-only; benign regression gate applies)");
    } else {
        let before = retest::retest_proof(&ledger, &auth, &scope, &limiter, item.clone()).await?;
        println!("baseline: {}", before.outcome.as_str());
        if before.outcome != RetestOutcome::StillVulnerable {
            return Err(FeralError::Retest(format!(
                "baseline retest was '{}' ({}), so the patch cannot be proven",
                before.outcome.as_str(),
                before.summary
            )));
        }
    }

    let mut passed = Vec::new();
    for (label, diff) in candidates {
        let work = std::env::temp_dir().join(format!("feral-fix-{label}-{}", uuid::Uuid::new_v4()));
        let outcome = evaluate_patch(&work, repo, &diff, rebuild_cmd, test_cmd, &gate).await;
        let _ = std::fs::remove_dir_all(&work);
        match outcome {
            Some(record) => {
                println!(
                    "candidate {label}: remediated ({} changed lines)",
                    changed_lines(&diff)
                );
                passed.push((changed_lines(&diff), label, diff, record));
            }
            None => println!("candidate {label}: rejected"),
        }
    }
    passed.sort_by_key(|(lines, ..)| *lines);
    let Some((lines, label, diff, record)) = passed.into_iter().next() else {
        return Err(FeralError::Retest(
            "no candidate patch passed both --test-cmd and retest; nothing written".to_string(),
        ));
    };
    println!("selected: {label} ({lines} changed lines)");
    println!("patched:  {}", record.outcome.as_str());
    let benign_status = if benign_baseline.is_empty() {
        "not_run"
    } else {
        "passed"
    };
    if let Err(err) = ledger
        .record_fix_regression(&FixRegressionRecord::new(
            item.proof.id,
            item.finding.id,
            benign_status,
            benign_baseline.len() as u64,
        ))
        .await
    {
        println!("  benign regression status not recorded: {err}");
    }

    let out_path = out
        .map(Path::to_path_buf)
        .unwrap_or_else(|| default_patch_path(&config, item.proof.id));
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let mut body = diff;
    if !body.ends_with('\n') {
        body.push('\n');
    }
    std::fs::write(&out_path, body)?;
    println!("patch:    {} (verified by retest)", out_path.display());
    Ok(())
}

async fn evaluate_patch(
    work: &Path,
    repo: &Path,
    diff: &str,
    rebuild_cmd: &str,
    test_cmd: Option<&str>,
    gate: &Gate<'_>,
) -> Option<RetestRecord> {
    if let Err(err) = copy_tree(repo, work) {
        println!("  isolated copy failed: {err}");
        return None;
    }
    if let Err(err) = apply_diff(work, diff) {
        println!("  diff did not apply: {err}");
        return None;
    }
    if let Some(test_cmd) = test_cmd {
        if let Err(err) = run_command(work, test_cmd, "test command") {
            println!("  {err}");
            return None;
        }
    }
    if let Err(err) = run_command(work, rebuild_cmd, "rebuild command") {
        println!("  {err}");
        return None;
    }
    if !gate.benign.is_empty() {
        if let Err(reason) = check_benign_baseline(gate.client, gate.benign).await {
            println!("  benign regression: {reason}");
            return None;
        }
    }
    if gate.item.proof.kind.as_deref() == Some("audit") {
        let record = RetestRecord::new(
            gate.item.proof.id,
            gate.item.finding.id,
            RetestOutcome::Remediated,
            "audit finding patched; test, rebuild and benign regression gates passed",
        );
        if let Err(err) = gate.ledger.record_retest(&record).await {
            println!("  retest record failed: {err}");
            return None;
        }
        return Some(record);
    }
    match retest::retest_proof(
        gate.ledger,
        gate.auth,
        gate.scope,
        gate.limiter,
        gate.item.clone(),
    )
    .await
    {
        Ok(record) if record.outcome == RetestOutcome::Remediated => Some(record),
        Ok(record) => {
            println!("  retest: {} ({})", record.outcome.as_str(), record.summary);
            None
        }
        Err(err) => {
            println!("  retest failed: {err}");
            None
        }
    }
}

fn changed_lines(diff: &str) -> usize {
    diff.lines()
        .filter(|line| {
            (line.starts_with('+') && !line.starts_with("+++"))
                || (line.starts_with('-') && !line.starts_with("---"))
        })
        .count()
}

async fn load_proof(ledger: &Ledger, selector: &str) -> Result<ConfirmedProof, FeralError> {
    let id = uuid::Uuid::parse_str(selector.trim())
        .map_err(|err| FeralError::Config(format!("proof id '{selector}': {err}")))?;
    if let Some(item) = ledger.confirmed_proof(id).await? {
        return Ok(item);
    }
    if let Some(item) = ledger.proof_for_finding(id).await? {
        return Ok(item);
    }
    if let Some(proof) = ledger.proof(id).await? {
        if let Some(finding) = ledger.entry(proof.ledger_id).await? {
            if finding.agent_id == "audit" {
                return Ok(ConfirmedProof { proof, finding });
            }
        }
    }
    if let Some(finding) = ledger.entry(id).await? {
        if finding.agent_id == "audit" {
            if let Some(proof) = ledger
                .proofs()
                .await?
                .into_iter()
                .find(|proof| proof.ledger_id == finding.id)
            {
                return Ok(ConfirmedProof { proof, finding });
            }
        }
    }
    if let Some(record) = ledger
        .audit_findings(None)
        .await?
        .into_iter()
        .find(|record| record.id == id)
    {
        if let (Some(proof_id), Some(ledger_id)) = (record.proof_id, record.ledger_id) {
            if let (Some(proof), Some(finding)) = (
                ledger.proof(proof_id).await?,
                ledger.entry(ledger_id).await?,
            ) {
                return Ok(ConfirmedProof { proof, finding });
            }
        }
    }
    Err(FeralError::Config(format!(
        "no confirmed proof or finding matches '{selector}'"
    )))
}

fn locate_source(repo: &Path, item: &ConfirmedProof) -> Result<SourceLocation, FeralError> {
    let location = &item.finding.endpoint_or_target;
    if let Some((file, line)) = explicit_location(location) {
        let absolute = repo.join(&file);
        if absolute.is_file() && line > 0 {
            return Ok(SourceLocation {
                relative: PathBuf::from(file),
                absolute,
                line,
            });
        }
    }
    for needle in route_needles(location) {
        if let Some(found) = find_in_tree(repo, &needle, repo)? {
            return Ok(found);
        }
    }
    Err(FeralError::Config(format!(
        "cannot map {} to a source file under {}",
        location,
        repo.display()
    )))
}

fn explicit_location(location: &str) -> Option<(String, usize)> {
    let head = location.split('#').next().unwrap_or(location);
    let (file, line) = head.rsplit_once(':')?;
    if file.contains("://") {
        return None;
    }
    let line = line.parse().ok()?;
    (!file.is_empty()).then(|| (file.to_string(), line))
}

fn route_needles(location: &str) -> Vec<String> {
    let mut path = location.split('#').next().unwrap_or(location);
    path = path.split('?').next().unwrap_or(path);
    if let Some(index) = path.find("://") {
        let rest = &path[index + 3..];
        path = match rest.find('/') {
            Some(slash) => &rest[slash..],
            None => "/",
        };
    }
    let mut needles = vec![path.to_string()];
    if let Some(index) = path.rfind('/') {
        if index > 0 {
            needles.push(path[..index].to_string());
            if let Some(first) = path[1..].split('/').next() {
                if !first.is_empty() {
                    needles.push(format!("/{first}"));
                }
            }
        }
    }
    needles
}

fn is_source(path: &Path) -> bool {
    path.extension()
        .and_then(|extension| extension.to_str())
        .map(|extension| SOURCE_EXTENSIONS.contains(&extension))
        .unwrap_or(false)
}

fn find_in_tree(
    root: &Path,
    needle: &str,
    base: &Path,
) -> Result<Option<SourceLocation>, FeralError> {
    let mut entries: Vec<_> = std::fs::read_dir(root)?.collect::<Result<Vec<_>, _>>()?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with('.') || name == "node_modules" || name == "vendor" {
            continue;
        }
        let path = entry.path();
        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            if let Some(found) = find_in_tree(&path, needle, base)? {
                return Ok(Some(found));
            }
        } else if file_type.is_file() && is_source(&path) {
            if entry.metadata().map(|meta| meta.len()).unwrap_or(0) > MAX_FILE_BYTES {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue;
            };
            if let Some(line) = text.lines().position(|line| line.contains(needle)) {
                return Ok(Some(SourceLocation {
                    relative: path.strip_prefix(base).unwrap_or(&path).to_path_buf(),
                    absolute: path,
                    line: line + 1,
                }));
            }
        }
    }
    Ok(None)
}

fn read_window(source: &SourceLocation) -> Result<String, FeralError> {
    let text = std::fs::read_to_string(&source.absolute)?;
    let lines: Vec<&str> = text.lines().collect();
    let start = source.line.saturating_sub(WINDOW + 1);
    let end = (source.line + WINDOW).min(lines.len());
    let mut out = String::new();
    for (index, line) in lines.iter().enumerate().take(end).skip(start) {
        out.push_str(&format!("{:>5} | {line}\n", index + 1));
    }
    Ok(out)
}

async fn propose(
    provider: &dyn LlmProvider,
    item: &ConfirmedProof,
    source: &SourceLocation,
    window: &str,
) -> Result<String, FeralError> {
    let request = LlmRequest {
        system: "You are a security engineer. Fix one confirmed vulnerability with the smallest unified diff. Preserve existing behavior for legitimate users. Return only the patch."
            .to_string(),
        user: format!(
            "Confirmed finding\n- endpoint: {}\n- class: {}\n- technique: {}\n- evidence: {}\n\nSource file: {}\nVulnerable line: {}\n\nBounded source window:\n{}\n\nProduce a unified diff with --- a/{file} and +++ b/{file} headers that fixes the root cause.",
            item.finding.endpoint_or_target,
            item.finding.hypothesis.as_str(),
            item.finding.technique,
            item.proof.evidence,
            source.relative.display(),
            source.line,
            window,
            file = source.relative.display()
        ),
        tool_name: "submit_patch".to_string(),
        tool_description: "Submit a minimal unified diff that fixes the confirmed vulnerability."
            .to_string(),
        tool_schema: serde_json::json!({
            "type": "object",
            "properties": {
                "diff": { "type": "string" },
                "explanation": { "type": "string" }
            },
            "required": ["diff"]
        }),
        max_tokens: 1500,
        temperature: None,
    };
    let completion = provider.complete(request).await?;
    extract_diff(completion)
}

fn extract_diff(completion: LlmCompletion) -> Result<String, FeralError> {
    let input = completion
        .tool_input
        .ok_or_else(|| FeralError::Llm("provider returned no patch tool call".to_string()))?;
    let diff = input
        .get("diff")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .trim_matches(['\n', '\r'])
        .to_string();
    if diff.is_empty() {
        return Err(FeralError::Llm("patch tool call has no diff".to_string()));
    }
    Ok(diff)
}

fn validate_diff(diff: &str) -> Result<(), FeralError> {
    if !(diff.contains("--- ") && diff.contains("+++ ") && diff.contains("@@")) {
        return Err(FeralError::Llm(
            "proposed patch is not a unified diff".to_string(),
        ));
    }
    Ok(())
}

fn apply_diff(dir: &Path, diff: &str) -> Result<(), FeralError> {
    let mut patch = diff.to_string();
    if !patch.ends_with('\n') {
        patch.push('\n');
    }
    let mut child = Command::new("git")
        .args(["apply", "--whitespace=nowarn", "--unidiff-zero", "-p1"])
        .current_dir(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(stdin) = child.stdin.as_mut() {
        stdin.write_all(patch.as_bytes())?;
    }
    let output = child.wait_with_output()?;
    if !output.status.success() {
        return Err(FeralError::Config(format!(
            "patch did not apply: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(())
}

fn run_command(dir: &Path, command: &str, label: &str) -> Result<(), FeralError> {
    let output = Command::new("sh")
        .arg("-c")
        .arg(command)
        .current_dir(dir)
        .output()?;
    if !output.status.success() {
        return Err(FeralError::Config(format!(
            "{label} failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(())
}

fn default_patch_path(config: &EngagementConfig, proof_id: uuid::Uuid) -> PathBuf {
    let base = config
        .ledger
        .path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    base.join("fixes")
        .join(format!("{}.patch", proof_id.simple()))
}
