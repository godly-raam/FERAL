//! Native, headless web adapter.
//!
//! This is the Burp-free path: one process holds several named HTTP sessions
//! and replays request templates with them. It also owns the importers for
//! OpenAPI, HAR, Burp XML and SARIF, so a security engineer can feed the
//! harness from whichever tool they already use.
//!
//! Nothing here decides whether a finding is real: the adapter only reports
//! candidates, exactly like every other tool.

#![forbid(unsafe_code)]

pub mod import;

use std::collections::BTreeMap;
use std::time::Duration;

use async_trait::async_trait;
use serde_json::Value;

use harness_core::tool::{
    Finding, SecurityTool, ToolCapabilities, ToolError, ToolMode, ToolOutput, ToolTask, VulnClass,
};

pub use import::{
    import_file, parse_burp_xml, parse_har, parse_openapi, parse_sarif, ImportedEndpoint,
    SarifFinding,
};

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_BODY: usize = 4096;

/// One named actor and the headers that authenticate it. Tokens stay in this
/// process; adapters never log them.
#[derive(Debug, Clone, Default)]
pub struct Session {
    pub name: String,
    pub headers: BTreeMap<String, String>,
}

/// Replays one HTTP request template per task.
///
/// Task params (all optional):
/// `method`, `location` (absolute URL or path against the target),
/// `headers` (object), `body` (JSON), `actor` (session name).
pub struct HttpTool {
    name: String,
    client: reqwest::Client,
    sessions: BTreeMap<String, Session>,
    mode: ToolMode,
}

impl HttpTool {
    pub fn new() -> Self {
        Self::with_name("http")
    }

    pub fn with_name(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            client: reqwest::Client::builder()
                // A login redirect is an authentication boundary, not a success.
                .redirect(reqwest::redirect::Policy::none())
                .timeout(DEFAULT_TIMEOUT)
                .build()
                .unwrap_or_else(|_| reqwest::Client::new()),
            sessions: BTreeMap::new(),
            mode: ToolMode::Active,
        }
    }

    pub fn with_session(mut self, session: Session) -> Self {
        self.sessions.insert(session.name.clone(), session);
        self
    }

    pub fn with_mode(mut self, mode: ToolMode) -> Self {
        self.mode = mode;
        self
    }

    fn build(&self, target: &str, params: &Value) -> Result<reqwest::RequestBuilder, ToolError> {
        let method = params
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or("GET")
            .to_ascii_uppercase();
        let location = params
            .get("location")
            .and_then(Value::as_str)
            .unwrap_or(target);
        let url = if location.starts_with("http://") || location.starts_with("https://") {
            location.to_string()
        } else {
            format!(
                "{}{}",
                target.trim_end_matches('/'),
                if location.starts_with('/') {
                    location.to_string()
                } else {
                    format!("/{location}")
                }
            )
        };
        let method = reqwest::Method::from_bytes(method.as_bytes())
            .map_err(|_| ToolError::Execution(format!("unsupported HTTP method '{method}'")))?;
        let mut request = self.client.request(method, url);

        if let Some(actor) = params.get("actor").and_then(Value::as_str) {
            if let Some(session) = self.sessions.get(actor) {
                for (name, value) in &session.headers {
                    request = request.header(name, value);
                }
            }
        }
        if let Some(headers) = params.get("headers").and_then(Value::as_object) {
            for (name, value) in headers {
                if let Some(value) = value.as_str() {
                    request = request.header(name, value);
                }
            }
        }
        if let Some(body) = params.get("body") {
            if !body.is_null() {
                request = request.json(body);
            }
        }
        Ok(request)
    }
}

impl Default for HttpTool {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl SecurityTool for HttpTool {
    fn name(&self) -> &str {
        &self.name
    }

    fn capabilities(&self) -> ToolCapabilities {
        ToolCapabilities {
            categories: vec![
                VulnClass::Recon,
                VulnClass::Idor,
                VulnClass::AuthBypass,
                VulnClass::InfoDisclosure,
                VulnClass::Ssrf,
                VulnClass::Xss,
            ],
            mode: self.mode,
        }
    }

    async fn invoke(&self, task: ToolTask) -> Result<ToolOutput, ToolError> {
        let request = self.build(&task.target, &task.params)?;
        let response = request
            .send()
            .await
            .map_err(|err| ToolError::Execution(format!("request failed: {err}")))?;

        let status = response.status();
        let location = response
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_string();
        let body = response
            .text()
            .await
            .map_err(|err| ToolError::Execution(format!("cannot read body: {err}")))?;
        let snippet: String = body.chars().take(MAX_BODY).collect();
        let route = task
            .params
            .get("location")
            .and_then(Value::as_str)
            .unwrap_or(&task.target)
            .to_string();

        // A discovery task reports the surface it reached; everything else only
        // reports a candidate when the response actually varies from a plain
        // success. The verifier decides whether it is real.
        let findings = if task.vuln_class == VulnClass::Recon {
            vec![Finding::new(
                VulnClass::Recon,
                route.clone(),
                format!(
                    "{} {} -> HTTP {} ({} bytes)",
                    task.params
                        .get("method")
                        .and_then(Value::as_str)
                        .unwrap_or("GET"),
                    route,
                    status.as_u16(),
                    body.len()
                ),
                0.5,
            )]
        } else if status.is_success() && !status.is_redirection() {
            vec![Finding::new(
                task.vuln_class,
                route.clone(),
                format!(
                    "{} {} -> HTTP {} location='{}' body='{}'",
                    task.params
                        .get("method")
                        .and_then(Value::as_str)
                        .unwrap_or("GET"),
                    route,
                    status.as_u16(),
                    location,
                    snippet.chars().take(200).collect::<String>()
                ),
                0.3,
            )]
        } else {
            Vec::new()
        };

        Ok(ToolOutput::new(self.name.clone(), task.target, findings))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_absolute_and_relative_urls() {
        let tool = HttpTool::new();
        assert!(tool
            .build(
                "http://127.0.0.1:3000",
                &serde_json::json!({ "location": "/api/Users" })
            )
            .is_ok());
        assert!(tool
            .build(
                "http://127.0.0.1:3000",
                &serde_json::json!({ "location": "https://example.test/x" })
            )
            .is_ok());
        assert!(tool
            .build(
                "http://127.0.0.1:3000",
                &serde_json::json!({ "method": "TRACE" })
            )
            .is_ok());
    }
}
