//! Proof artifacts. A finding is only confirmed when one of these can be
//! produced by an independent replay, never from an agent's own claim.
//!
//! Evidence is metadata and redacted snippets only: no credentials, tokens or
//! full response bodies.

use crate::error::VerifyError;

const MAX_EVIDENCE: usize = 800;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofKind {
    DataLeak,
    AuthBypass,
    Callback,
    CodeExec,
    /// A source-level flaw reproduced by a generated program that stops firing
    /// after the proposed fix.
    CodeVuln,
}

impl ProofKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ProofKind::DataLeak => "data_leak",
            ProofKind::AuthBypass => "auth_bypass",
            ProofKind::Callback => "callback",
            ProofKind::CodeExec => "code_exec",
            ProofKind::CodeVuln => "code_vuln",
        }
    }
}

/// The machine-checkable record attached to a confirmed finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofArtifact {
    pub kind: ProofKind,
    /// Redacted, truncated evidence (for example masked emails and object ids).
    pub evidence: String,
    /// Commands/steps that reproduce the artifact against a fresh instance.
    pub reproducible_steps: Vec<String>,
    /// Self-contained curl command with credentials masked.
    pub curl: Option<String>,
}

impl ProofArtifact {
    pub fn new(
        kind: ProofKind,
        evidence: impl Into<String>,
        reproducible_steps: Vec<String>,
    ) -> Result<Self, VerifyError> {
        let evidence = evidence.into();
        if evidence.trim().is_empty() {
            return Err(VerifyError::Response(
                "proof artifact has empty evidence".to_string(),
            ));
        }
        if reproducible_steps.is_empty()
            || reproducible_steps.iter().all(|step| step.trim().is_empty())
        {
            return Err(VerifyError::Response(
                "proof artifact has no reproducible steps".to_string(),
            ));
        }

        Ok(Self {
            kind,
            evidence: truncate(&evidence, MAX_EVIDENCE),
            reproducible_steps,
            curl: None,
        })
    }

    pub fn with_curl(mut self, curl: impl Into<String>) -> Self {
        self.curl = Some(curl.into());
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Confirmed(ProofArtifact),
    Discarded { reason: String },
}

impl Verdict {
    pub fn discarded(reason: impl Into<String>) -> Self {
        Verdict::Discarded {
            reason: reason.into(),
        }
    }
}

/// Mask the local part of an email address: `admin@juice-sh.op` -> `a***@juice-sh.op`.
pub fn redact_email(email: &str) -> String {
    match email.split_once('@') {
        Some((local, domain)) => {
            let first = local.chars().next().unwrap_or('x');
            format!("{first}***@{domain}")
        }
        None => "***".to_string(),
    }
}

/// Mask every email-shaped token in a free-form message, so a proof snippet
/// never contains a real address even when it came from a listing endpoint.
pub fn redact_emails(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut token = String::new();
    for ch in text.chars() {
        if is_token_delimiter(ch) {
            flush_token(&mut token, &mut out);
            out.push(ch);
        } else {
            token.push(ch);
        }
    }
    flush_token(&mut token, &mut out);
    out
}

fn is_token_delimiter(ch: char) -> bool {
    ch.is_whitespace()
        || matches!(
            ch,
            '"' | '\'' | ',' | ':' | '{' | '}' | '[' | ']' | '<' | '>' | '(' | ')'
        )
}

fn flush_token(token: &mut String, out: &mut String) {
    if token.is_empty() {
        return;
    }
    let value = std::mem::take(token);
    if let Some((local, domain)) = value.split_once('@') {
        if !local.is_empty() && domain.contains('.') && !domain.contains('@') {
            out.push_str(&redact_email(&value));
            return;
        }
    }
    out.push_str(&value);
}

fn truncate(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        text.to_string()
    } else {
        text.chars().take(max).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_email_local_parts() {
        assert_eq!(redact_email("idor-b@test.local"), "i***@test.local");
        assert_eq!(redact_email("not-an-email"), "***");
    }

    #[test]
    fn rejects_artifacts_without_evidence_or_steps() {
        assert!(ProofArtifact::new(ProofKind::DataLeak, "  ", vec!["step".into()]).is_err());
        assert!(ProofArtifact::new(ProofKind::DataLeak, "evidence", vec![]).is_err());
    }

    #[test]
    fn redacts_every_email_in_a_snippet() {
        let body =
            r#"{"data":[{"email":"admin@juice-sh.op"},{"email":"b@example.test"}],"role":"admin"}"#;
        let masked = redact_emails(body);
        assert!(masked.contains("a***@juice-sh.op"));
        assert!(masked.contains("b***@example.test"));
        assert!(!masked.contains("\"email\":\"admin@"));
    }

    #[test]
    fn truncates_long_evidence() {
        let artifact = ProofArtifact::new(
            ProofKind::DataLeak,
            "x".repeat(MAX_EVIDENCE + 50),
            vec!["step".into()],
        )
        .expect("artifact");
        assert_eq!(artifact.evidence.chars().count(), MAX_EVIDENCE);
    }
}
