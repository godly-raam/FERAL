//! Crash verifier for the binary/RE class: re-crash a sample binary under
//! AddressSanitizer in a disposable, networkless container.
//!
//! The adapter's static analysis only produces candidates. This verifier is
//! what turns a risky import into a finding: it runs the sample with a bounded
//! set of inputs and confirms only when the sanitizer reports a memory-safety
//! error, recording the exact input, the signature and the trace.

use std::time::Duration;

use async_trait::async_trait;

use harness_core::tool::VulnClass;

use crate::engine::{Candidate, TargetContext, Verifier};
use crate::error::VerifyError;
use crate::proof::{ProofArtifact, ProofKind, Verdict};

const RUN_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_INPUT: usize = 4_096;
const MAX_TRACE_LINES: usize = 8;
const SIGNATURE: &str = "ERROR: AddressSanitizer";
const SUMMARY: &str = "SUMMARY: AddressSanitizer";

/// Bounded deterministic inputs: empty, boundary, overflow, and format-string
/// shapes. The one that crashes is recorded verbatim in the proof.
fn inputs() -> Vec<String> {
    vec![
        String::new(),
        "A".to_string(),
        "A".repeat(64),
        "A".repeat(512),
        "%s%s%s%s%n".to_string(),
        "A".repeat(MAX_INPUT),
    ]
}

#[derive(Debug, Clone)]
pub struct CrashVerifier {
    image: String,
    /// Path of the sample binary inside the crash image.
    binary: String,
    timeout: Duration,
}

impl CrashVerifier {
    pub fn new(image: impl Into<String>, binary: impl Into<String>) -> Self {
        Self {
            image: image.into(),
            binary: binary.into(),
            timeout: RUN_TIMEOUT,
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// `docker run` vector for one input. Network and memory are bounded so a
    /// crashing sample cannot affect anything outside its own container.
    fn command(&self, input: &str) -> Vec<String> {
        let mut args = vec![
            "run".to_string(),
            "--rm".to_string(),
            "--network".to_string(),
            "none".to_string(),
            "--memory".to_string(),
            "256m".to_string(),
            "--pids-limit".to_string(),
            "128".to_string(),
            "-e".to_string(),
            "ASAN_OPTIONS=abort_on_error=1:detect_leaks=0".to_string(),
            self.image.clone(),
            self.binary.clone(),
        ];
        if !input.is_empty() {
            args.push(input.to_string());
        }
        args
    }

    async fn run(&self, input: &str) -> Result<RunOutput, VerifyError> {
        let args = self.command(input);
        let mut command = tokio::process::Command::new("docker");
        command.args(&args).kill_on_drop(true);

        let output = tokio::time::timeout(self.timeout, command.output())
            .await
            .map_err(|_| {
                VerifyError::Response(format!(
                    "crash replay timed out after {:?} for '{}'",
                    self.timeout, self.binary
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
    /// A sanitizer report, not just any crash: a segmentation fault without a
    /// sanitizer signature is not enough to confirm memory corruption.
    fn signature(&self) -> Option<String> {
        let text = format!("{}\n{}", self.stderr, self.stdout);
        let lines: Vec<&str> = text.lines().collect();
        let start = lines.iter().position(|line| line.contains(SIGNATURE))?;
        let mut trace: Vec<String> = lines[start..]
            .iter()
            .take(MAX_TRACE_LINES)
            .map(|line| line.trim().to_string())
            .collect();
        if let Some(summary) = lines.iter().find(|line| line.contains(SUMMARY)) {
            trace.push(summary.trim().to_string());
        }
        if self.exit_code == 0 {
            // A report with a zero exit is a sanitizer warning, not a crash.
            return None;
        }
        Some(trace.join(" | "))
    }
}

#[async_trait]
impl Verifier for CrashVerifier {
    fn supports(&self, class: VulnClass) -> bool {
        class == VulnClass::Rce
    }

    /// The sample carries its own runtime; no target container is needed.
    fn needs_target(&self) -> bool {
        false
    }

    /// Only binary-analysis candidates (`<binary>:import/<symbol>` from the
    /// radare2 adapter); web RCE candidates belong to the code-exec verifier.
    fn applies(&self, candidate: &Candidate) -> bool {
        candidate.class == VulnClass::Rce && candidate.location.contains(":import/")
    }

    async fn verify(
        &self,
        _target: &TargetContext,
        candidate: &Candidate,
    ) -> Result<Option<Verdict>, VerifyError> {
        let mut attempts = Vec::new();

        for input in inputs() {
            let run = self.run(&input).await?;
            let label = if input.is_empty() {
                "(no argument)".to_string()
            } else {
                format!("{} byte argument", input.len())
            };

            match run.signature() {
                Some(signature) => {
                    let proof = ProofArtifact::new(
                        ProofKind::CodeExec,
                        format!(
                            "memory-safety crash reproduced in the isolated container: `{}` with {label} exited {} and AddressSanitizer reported: {signature}; input: {}",
                            self.binary,
                            run.exit_code,
                            json_quote(&input)
                        ),
                        vec![
                            "Start a disposable container from the crash image (no network)".to_string(),
                            format!("Run `{} {label}`, exit code {}", self.binary, run.exit_code),
                            format!("Input that triggers the crash: {}", json_quote(&input)),
                            format!("Signature: {signature}"),
                            format!(
                                "Candidate technique from the ledger: {}",
                                candidate.technique
                            ),
                        ],
                    )?;
                    return Ok(Some(Verdict::Confirmed(proof)));
                }
                None => attempts.push(format!("{label} -> exit {}", run.exit_code)),
            }
        }

        Ok(Some(Verdict::discarded(format!(
            "no sanitizer signature for any bounded input: {}",
            attempts.join("; ")
        ))))
    }
}

/// Quote an input for evidence without letting control characters or long
/// payloads bloat the artifact.
fn json_quote(input: &str) -> String {
    let truncated: String = input.chars().take(80).collect();
    let mut quoted = serde_json::to_string(&truncated).unwrap_or_else(|_| "\"\"".to_string());
    if input.chars().count() > 80 {
        quoted.push('…');
    }
    quoted
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_is_networkless_and_bounded() {
        let verifier = CrashVerifier::new("harness-crash-lab:v1", "/vuln");
        let args = verifier.command("AAAA");
        assert!(args.windows(2).any(|pair| pair == ["--network", "none"]));
        assert!(args.windows(2).any(|pair| pair == ["--memory", "256m"]));
        assert!(args.iter().any(|arg| arg == "harness-crash-lab:v1"));
        assert!(args.iter().any(|arg| arg == "/vuln"));
        assert_eq!(args.last().map(String::as_str), Some("AAAA"));

        let empty = verifier.command("");
        assert_eq!(empty.last().map(String::as_str), Some("/vuln"));
    }

    #[test]
    fn only_a_nonzero_exit_with_a_sanitizer_report_confirms() {
        let crash = RunOutput {
            exit_code: 1,
            stdout: String::new(),
            stderr: format!("{SIGNATURE}: stack-buffer-overflow\n    #0 0x1 in main\n{SUMMARY}: AddressSanitizer"),
        };
        assert!(crash.signature().is_some());

        let warning = RunOutput {
            exit_code: 0,
            stdout: String::new(),
            stderr: format!("{SIGNATURE}: something"),
        };
        assert!(warning.signature().is_none());

        let plain_segfault = RunOutput {
            exit_code: 139,
            stdout: String::new(),
            stderr: "Segmentation fault".to_string(),
        };
        assert!(plain_segfault.signature().is_none());
    }
}
