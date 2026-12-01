//! Code-vulnerability verifier: prove a semgrep hit with a generated
//! reproduction program that must trigger against the vulnerable source and
//! stop triggering after the proposed fix is applied.
//!
//! Both runs happen in a disposable, networkless container with the source tree
//! mounted read-only. A proof is only produced when the pair is differential:
//! vulnerable run observes the effect, fixed run does not.
//!
//! The reproduction recipe (which symbol to drive, with which payload) comes
//! from `<code_root>/.harness/probes.json`, authored by the tester for the rules
//! in use. Without a recipe the row is left for a human: it is neither confirmed
//! nor discarded.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use serde_json::Value;

use harness_core::tool::VulnClass;

use crate::engine::{Candidate, TargetContext, Verifier};
use crate::error::VerifyError;
use crate::proof::{ProofArtifact, ProofKind, Verdict};

/// Same separator the semgrep adapter writes into a finding location.
const RULE_MARKER: &str = "#semgrep:";
const RUN_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_TAIL: usize = 240;
/// Exit code the generated reproduction uses for "flaw not observed".
const MARKER_ABSENT: i32 = 3;
const MARKER_PRESENT: i32 = 0;
/// Shortest literal that still counts as a leaked credential.
const SECRET_LENGTH: usize = 16;

#[derive(Debug, Clone)]
pub struct CodeVulnVerifier {
    image: String,
    /// Host directory holding the analysed source tree.
    root: PathBuf,
    timeout: Duration,
}

impl CodeVulnVerifier {
    pub fn new(image: impl Into<String>, root: impl Into<PathBuf>) -> Self {
        Self {
            image: image.into(),
            root: root.into(),
            timeout: RUN_TIMEOUT,
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// `docker run` vector for one reproduction pass. Network off, memory and
    /// pids bounded, source mounted read-only.
    fn command(&self, dir: &Path) -> Vec<String> {
        vec![
            "run".to_string(),
            "--rm".to_string(),
            "--network".to_string(),
            "none".to_string(),
            "--memory".to_string(),
            "256m".to_string(),
            "--pids-limit".to_string(),
            "128".to_string(),
            "-e".to_string(),
            "PYTHONDONTWRITEBYTECODE=1".to_string(),
            "-v".to_string(),
            format!("{}:/work:ro", dir.display()),
            self.image.clone(),
            "python".to_string(),
            "/work/harness_repro.py".to_string(),
        ]
    }

    async fn run(&self, dir: &Path) -> Result<RunOutput, VerifyError> {
        let args = self.command(dir);
        let mut command = tokio::process::Command::new("docker");
        command.args(&args).kill_on_drop(true);

        let output = tokio::time::timeout(self.timeout, command.output())
            .await
            .map_err(|_| {
                VerifyError::Response(format!(
                    "reproduction run timed out after {:?}",
                    self.timeout
                ))
            })?
            .map_err(|err| VerifyError::Response(format!("could not run docker: {err}")))?;

        Ok(RunOutput {
            exit_code: output.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&output.stdout).to_string(),
            stderr: String::from_utf8_lossy(&output.stderr).to_string(),
        })
    }
}

#[derive(Debug)]
struct RunOutput {
    exit_code: i32,
    stdout: String,
    stderr: String,
}

impl RunOutput {
    /// One-line tail of both streams, for the discarded reason.
    fn tail(&self) -> String {
        let text = format!("{} {}", self.stdout.trim(), self.stderr.trim());
        let compact = text.split_whitespace().collect::<Vec<_>>().join(" ");
        if compact.chars().count() <= MAX_TAIL {
            compact
        } else {
            compact.chars().take(MAX_TAIL).collect()
        }
    }

    fn observed(&self) -> bool {
        self.exit_code == MARKER_PRESENT && self.stdout.contains("MARKER_PRESENT")
    }

    fn cleared(&self) -> bool {
        self.exit_code == MARKER_ABSENT && self.stdout.contains("MARKER_ABSENT")
    }
}

#[async_trait]
impl Verifier for CodeVulnVerifier {
    fn supports(&self, _class: VulnClass) -> bool {
        true
    }

    /// The reproduction carries its own runtime; no target container is started.
    fn needs_target(&self) -> bool {
        false
    }

    /// Only semgrep candidates carry the rule marker, so no other class verifier
    /// can be shadowed by this one.
    fn applies(&self, candidate: &Candidate) -> bool {
        candidate.location.contains(RULE_MARKER)
    }

    async fn verify(
        &self,
        _target: &TargetContext,
        candidate: &Candidate,
    ) -> Result<Option<Verdict>, VerifyError> {
        let Some((relative, line, rule)) = split_location(&candidate.location) else {
            return Ok(None);
        };
        let relative = self.relative_path(&relative)?;

        let Some(spec) = probe_spec(&self.root, rule)? else {
            tracing::info!(
                %rule,
                "no reproduction recipe for semgrep rule; leaving candidate pending"
            );
            return Ok(None);
        };

        let script = reproduction_script(&relative, &spec)?;
        let fix = fix_of(&spec);

        let base = scratch_dir();
        let _guard = TempTree(base.clone());
        let source = base.join("source");
        let patched = base.join("patched");
        copy_tree(&self.root, &source)
            .map_err(|err| VerifyError::Response(format!("cannot copy source tree: {err}")))?;
        copy_tree(&self.root, &patched)
            .map_err(|err| VerifyError::Response(format!("cannot copy source tree: {err}")))?;

        std::fs::write(source.join("harness_repro.py"), &script)
            .map_err(|err| VerifyError::Response(format!("cannot write reproduction: {err}")))?;
        std::fs::write(patched.join("harness_repro.py"), &script)
            .map_err(|err| VerifyError::Response(format!("cannot write reproduction: {err}")))?;

        let vulnerable = self.run(&source).await?;
        if !vulnerable.observed() {
            return Ok(Some(Verdict::discarded(format!(
                "generated reproduction did not trigger {} (exit {}): {}",
                rule,
                vulnerable.exit_code,
                vulnerable.tail()
            ))));
        }

        // A trigger alone is not a proof: the same program has to stop firing
        // once the proposed fix is in place.
        let Some((find, replace)) = fix else {
            return Ok(Some(Verdict::discarded(format!(
                "flaw reproduced (exit {}) but the rule supplies no proposed fix, so no differential proof exists",
                vulnerable.exit_code
            ))));
        };
        apply_fix(&patched.join(&relative), &find, &replace)?;

        let fixed = self.run(&patched).await?;
        if !fixed.cleared() {
            return Ok(Some(Verdict::discarded(format!(
                "reproduction still fires after the proposed fix (exit {}): {}",
                fixed.exit_code,
                fixed.tail()
            ))));
        }

        // The proof must not echo a credential: the recipe's literal is masked.
        let evidence = redact_literals(&format!(
            "semgrep rule '{rule}' at {}:{line} reproduced in an isolated container: generated /work/harness_repro.py exited {} with MARKER_PRESENT; after applying `{find}` -> `{replace}` the same reproduction exited {} with MARKER_ABSENT",
            relative.display(),
            vulnerable.exit_code,
            fixed.exit_code
        ));
        let steps = vec![
            format!("docker {}", self.command(&source).join(" ")),
            format!("reproduction ({} bytes):\n{script}", script.len()),
            format!("marker observed: {}", marker_line(&script)),
            format!("proposed fix: `{find}` -> `{replace}`"),
            format!(
                "reproduction exit codes: vulnerable={}, fixed={}",
                vulnerable.exit_code, fixed.exit_code
            ),
            format!(
                "candidate technique from the ledger: {}",
                candidate.technique
            ),
        ]
        .into_iter()
        .map(|step| redact_literals(&step))
        .collect();

        let proof = ProofArtifact::new(ProofKind::CodeVuln, evidence, steps)?;

        Ok(Some(Verdict::Confirmed(proof)))
    }
}

impl CodeVulnVerifier {
    fn relative_path(&self, path: &str) -> Result<PathBuf, VerifyError> {
        let path = Path::new(path);
        let relative = path.strip_prefix(&self.root).unwrap_or(path);
        if relative.is_absolute() || relative.components().any(|part| part.as_os_str() == "..") {
            return Err(VerifyError::Response(format!(
                "semgrep path '{}' is outside the configured code root {}",
                path.display(),
                self.root.display()
            )));
        }
        Ok(relative.to_path_buf())
    }
}

/// `<path>:<line>#semgrep:<rule>` -> (path, line, rule).
fn split_location(location: &str) -> Option<(String, u32, &str)> {
    let (file_line, rule) = location.split_once(RULE_MARKER)?;
    let (path, line) = file_line.rsplit_once(':')?;
    Some((path.to_string(), line.parse().unwrap_or(0), rule))
}

fn probe_spec(root: &Path, rule: &str) -> Result<Option<Value>, VerifyError> {
    let path = root.join(".harness").join("probes.json");
    let raw = match std::fs::read_to_string(&path) {
        Ok(raw) => raw,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(VerifyError::Response(format!(
                "cannot read {}: {err}",
                path.display()
            )))
        }
    };
    let document: Value = serde_json::from_str(&raw)
        .map_err(|err| VerifyError::Response(format!("invalid {}: {err}", path.display())))?;
    let Some(probes) = document.get("probes").and_then(Value::as_object) else {
        return Ok(None);
    };
    if let Some(spec) = probes.get(rule) {
        return Ok(Some(spec.clone()));
    }
    // semgrep prefixes a rule id with the config namespace (for example
    // `rules.harness.python...`), so accept a suffix match.
    Ok(probes
        .iter()
        .find(|(key, _)| rule.ends_with(key.as_str()) || key.ends_with(rule))
        .map(|(_, spec)| spec.clone()))
}

fn fix_of(spec: &Value) -> Option<(String, String)> {
    let fix = spec.get("fix")?;
    Some((
        fix.get("find")?.as_str()?.to_string(),
        fix.get("replace")?.as_str()?.to_string(),
    ))
}

fn string_field(spec: &Value, key: &str) -> Result<String, VerifyError> {
    spec.get(key)
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| VerifyError::Response(format!("reproduction recipe is missing '{key}'")))
}

/// Build the program the container runs. It is a plain script, not a test
/// framework: exit 0 means the flaw was observed, exit 3 means it was not.
fn reproduction_script(relative: &Path, spec: &Value) -> Result<String, VerifyError> {
    let kind = string_field(spec, "kind")?;
    let loader = format!(
        r#"import importlib.util, os, sys
sys.dont_write_bytecode = True
TARGET = "/work/{target}"
try:
    spec = importlib.util.spec_from_file_location("harness_target", TARGET)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
except Exception as exc:
    print("LOAD_ERROR", type(exc).__name__, exc)
    sys.exit(4)
"#,
        target = relative.to_string_lossy().replace('\\', "/")
    );

    let body = match kind.as_str() {
        "call" => {
            let callable = string_field(spec, "callable")?;
            let payload = string_field(spec, "payload")?;
            let marker = string_field(spec, "marker")?;
            format!(
                r#"try:
    getattr(module, {callable})({payload})
except Exception as exc:
    print("CALL_ERROR", type(exc).__name__, exc)
if os.path.exists({marker}):
    print("MARKER_PRESENT")
    sys.exit(0)
print("MARKER_ABSENT")
sys.exit(3)
"#,
                callable = json_literal(&callable),
                payload = json_literal(&payload),
                marker = json_literal(&marker),
            )
        }
        "constant" => {
            let symbol = string_field(spec, "symbol")?;
            format!(
                r#"value = getattr(module, {symbol}, None)
length = len(value) if isinstance(value, str) else -1
print("VALUE_LENGTH", length)
if isinstance(value, str) and length >= {min} and not value.startswith("<"):
    print("MARKER_PRESENT")
    sys.exit(0)
print("MARKER_ABSENT")
sys.exit(3)
"#,
                symbol = json_literal(&symbol),
                min = SECRET_LENGTH,
            )
        }
        other => {
            return Err(VerifyError::Response(format!(
                "unsupported reproduction kind '{other}' (expected 'call' or 'constant')"
            )))
        }
    };

    Ok(format!("{loader}{body}"))
}

fn marker_line(script: &str) -> String {
    script
        .lines()
        .find(|line| line.contains("os.path.exists"))
        .map(|line| line.trim().to_string())
        .unwrap_or_else(|| "constant literal length check".to_string())
}

/// Python accepts a JSON string literal, which keeps the payload escaped.
fn json_literal(value: &str) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| "\"\"".to_string())
}

fn apply_fix(file: &Path, find: &str, replace: &str) -> Result<(), VerifyError> {
    let source = std::fs::read_to_string(file).map_err(|err| {
        VerifyError::Response(format!(
            "cannot read {} for patching: {err}",
            file.display()
        ))
    })?;
    if !source.contains(find) {
        return Err(VerifyError::Response(format!(
            "proposed fix does not apply: '{}' not found in {}",
            find,
            file.display()
        )));
    }
    std::fs::write(file, source.replacen(find, replace, 1)).map_err(|err| {
        VerifyError::Response(format!("cannot write patched {}: {err}", file.display()))
    })
}

/// Mask long quoted literals so a proof never echoes a real credential. Short
/// strings and free-form code (spaces, punctuation) are left intact.
fn redact_literals(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(ch) = chars.next() {
        out.push(ch);
        if ch != '"' {
            continue;
        }
        let mut inner = String::new();
        let mut closed = false;
        for next in chars.by_ref() {
            if next == '"' {
                closed = true;
                break;
            }
            if inner.chars().count() >= 200 {
                break;
            }
            inner.push(next);
        }
        if closed && looks_like_secret(&inner) {
            out.push_str("***");
        } else {
            out.push_str(&inner);
        }
        if closed {
            out.push('"');
        }
    }
    out
}

fn looks_like_secret(inner: &str) -> bool {
    let length = inner.chars().count();
    (16..=200).contains(&length)
        && inner
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.' | '/'))
}

fn scratch_dir() -> PathBuf {
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!("harness-code-{}-{unique}", std::process::id()))
}

fn copy_tree(src: &Path, dst: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let name = entry.file_name();
        if name == ".git" {
            continue;
        }
        let from = entry.path();
        let to = dst.join(&name);
        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            copy_tree(&from, &to)?;
        } else if file_type.is_file() {
            std::fs::copy(&from, &to)?;
        }
    }
    Ok(())
}

/// Removes the scratch tree on every exit path, including `?`.
struct TempTree(PathBuf);

impl Drop for TempTree {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_adapter_location() {
        let (path, line, rule) =
            split_location("src/app.py:42#semgrep:harness.python.command-injection-shell-true")
                .expect("parse");
        assert_eq!(path, "src/app.py");
        assert_eq!(line, 42);
        assert_eq!(rule, "harness.python.command-injection-shell-true");
        assert!(split_location("/src/app.py:1").is_none());
    }

    #[test]
    fn command_is_networkless_and_read_only() {
        let verifier = CodeVulnVerifier::new("python:3.12-slim", "/src");
        let args = verifier.command(Path::new("/tmp/scratch"));
        assert!(args.windows(2).any(|pair| pair == ["--network", "none"]));
        assert!(args
            .windows(2)
            .any(|pair| pair == ["-v", "/tmp/scratch:/work:ro"]));
        assert!(args.iter().any(|arg| arg == "python:3.12-slim"));
    }

    #[test]
    fn call_reproduction_is_a_differential_script() {
        let spec: Value = serde_json::from_str(
            r#"{"kind":"call","callable":"run","payload":"x","marker":"/tmp/m"}"#,
        )
        .expect("spec");
        let script = reproduction_script(Path::new("vuln_app.py"), &spec).expect("script");
        assert!(script.contains("TARGET = \"/work/vuln_app.py\""));
        assert!(script.contains("getattr(module, \"run\")(\"x\")"));
        assert!(script.contains("sys.exit(3)"));
    }

    #[test]
    fn constant_reproduction_measures_the_literal() {
        let spec: Value =
            serde_json::from_str(r#"{"kind":"constant","symbol":"API_TOKEN"}"#).expect("spec");
        let script = reproduction_script(Path::new("app.py"), &spec).expect("script");
        assert!(script.contains("length >= 16"));
        assert!(script.contains("getattr(module, \"API_TOKEN\", None)"));
    }

    #[test]
    fn outcome_predicates_require_the_matching_marker_and_exit() {
        let observed = RunOutput {
            exit_code: 0,
            stdout: "MARKER_PRESENT\n".to_string(),
            stderr: String::new(),
        };
        assert!(observed.observed() && !observed.cleared());

        let cleared = RunOutput {
            exit_code: 3,
            stdout: "MARKER_ABSENT\n".to_string(),
            stderr: String::new(),
        };
        assert!(cleared.cleared() && !cleared.observed());

        let crashed = RunOutput {
            exit_code: 1,
            stdout: "MARKER_PRESENT\n".to_string(),
            stderr: "Traceback".to_string(),
        };
        assert!(!crashed.observed());
    }

    #[test]
    fn proof_text_never_echoes_a_long_credential_literal() {
        let text = r#"apply `API_TOKEN = "sk_live_9f8b7c6d5e4f3a2b1c0d"` -> `os.environ`"#;
        let redacted = redact_literals(text);
        assert!(!redacted.contains("sk_live"));
        assert!(redacted.contains("API_TOKEN = \"***\""));
        // A short value and a free-form payload are not credentials.
        assert_eq!(redact_literals(r#"shell="true""#), r#"shell="true""#);
        assert_eq!(
            redact_literals(r#"payload="printf x > /tmp/m""#),
            r#"payload="printf x > /tmp/m""#
        );
    }

    #[test]
    fn a_fix_that_does_not_apply_is_an_error() {
        let dir = scratch_dir();
        std::fs::create_dir_all(&dir).expect("dir");
        let file = dir.join("app.py");
        std::fs::write(&file, "x = 1\n").expect("write");
        assert!(apply_fix(&file, "not present", "y").is_err());
        assert!(apply_fix(&file, "x = 1", "x = 2").is_ok());
        std::fs::remove_dir_all(&dir).ok();
    }
}
