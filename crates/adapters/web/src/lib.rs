#![forbid(unsafe_code)]

pub mod import;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde_json::Value;

use harness_auth::{AuthContext, RequestTemplate};
use harness_core::scope::HostRateLimiter;
use harness_core::tool::{
    Finding, SecurityTool, ToolCapabilities, ToolError, ToolMode, ToolOutput, ToolTask, VulnClass,
};

pub use import::{
    import_file, parse_burp_xml, parse_graphql_introspection, parse_har, parse_openapi,
    parse_sarif, ImportedEndpoint, SarifFinding,
};

#[derive(Debug, Clone)]
pub struct WebImportTool {
    name: String,
    endpoints: Vec<ImportedEndpoint>,
}

impl WebImportTool {
    pub fn new(name: impl Into<String>, endpoints: Vec<ImportedEndpoint>) -> Self {
        Self {
            name: name.into(),
            endpoints,
        }
    }

    pub fn from_files(
        name: impl Into<String>,
        files: &[std::path::PathBuf],
    ) -> Result<Self, String> {
        let mut endpoints = Vec::new();
        for file in files {
            endpoints.extend(import::import_file(file)?);
        }
        Ok(Self::new(name, endpoints))
    }

    pub fn endpoints(&self) -> &[ImportedEndpoint] {
        &self.endpoints
    }

    pub fn findings(&self) -> Vec<Finding> {
        self.endpoints
            .iter()
            .map(|endpoint| {
                let suffix = endpoint
                    .parameter
                    .as_deref()
                    .map(|parameter| format!("?{parameter}="))
                    .unwrap_or_default();
                let label = endpoint
                    .summary
                    .as_deref()
                    .map(|summary| format!(": {summary}"))
                    .unwrap_or_default();
                Finding::new(
                    VulnClass::Recon,
                    format!("{}{suffix}", endpoint.route),
                    format!(
                        "{} {} discovered by {}{label}",
                        endpoint.method, endpoint.route, endpoint.source
                    ),
                    0.4,
                )
            })
            .collect()
    }
}

#[async_trait]
impl SecurityTool for WebImportTool {
    fn name(&self) -> &str {
        &self.name
    }

    fn capabilities(&self) -> ToolCapabilities {
        ToolCapabilities {
            categories: vec![VulnClass::Recon],
            mode: ToolMode::Passive,
        }
    }

    async fn invoke(&self, task: ToolTask) -> Result<ToolOutput, ToolError> {
        Ok(ToolOutput::new(
            self.name.clone(),
            task.target,
            self.findings(),
        ))
    }
}

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_BODY: usize = 4096;

#[derive(Debug, Clone, Default)]
pub struct Session {
    pub name: String,
    pub headers: BTreeMap<String, String>,
}

pub struct HttpTool {
    name: String,
    client: reqwest::Client,
    sessions: BTreeMap<String, Session>,
    mode: ToolMode,
    limiter: Option<Arc<HostRateLimiter>>,
    auth: Option<Arc<AuthContext>>,
    discovery_role: Option<String>,
}

impl HttpTool {
    pub fn new() -> Self {
        Self::with_name("http")
    }

    pub fn with_name(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            client: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(DEFAULT_TIMEOUT)
                .build()
                .unwrap_or_else(|_| reqwest::Client::new()),
            sessions: BTreeMap::new(),
            mode: ToolMode::Active,
            limiter: None,
            auth: None,
            discovery_role: None,
        }
    }

    pub fn with_auth_context(mut self, auth: Arc<AuthContext>, role: impl Into<String>) -> Self {
        self.auth = Some(auth);
        self.discovery_role = Some(role.into());
        self
    }

    pub fn with_rate_limit(mut self, per_second: Option<f64>) -> Self {
        self.limiter = Some(Arc::new(HostRateLimiter::new(per_second)));
        self
    }

    pub fn with_session(mut self, session: Session) -> Self {
        self.sessions.insert(session.name.clone(), session);
        self
    }

    pub fn with_mode(mut self, mode: ToolMode) -> Self {
        self.mode = mode;
        self
    }

    fn template(&self, params: &Value) -> RequestTemplate {
        let method = params
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or("GET")
            .to_ascii_uppercase();
        let path = params
            .get("location")
            .and_then(Value::as_str)
            .unwrap_or("/")
            .to_string();
        let mut headers = BTreeMap::new();
        if let Some(map) = params.get("headers").and_then(Value::as_object) {
            for (name, value) in map {
                if let Some(value) = value.as_str() {
                    headers.insert(name.clone(), value.to_string());
                }
            }
        }
        RequestTemplate {
            method,
            path,
            headers,
            body: params.get("body").filter(|body| !body.is_null()).cloned(),
        }
    }

    async fn exchange(&self, task: &ToolTask) -> Result<(u16, String, String), ToolError> {
        if let (Some(auth), Some(default_role)) = (&self.auth, &self.discovery_role) {
            let role = task
                .params
                .get("actor")
                .and_then(Value::as_str)
                .unwrap_or(default_role);
            let template = self.template(&task.params);
            let probe = auth
                .send_named(&self.client, &task.target, &template, role, DEFAULT_TIMEOUT)
                .await
                .map_err(|err| ToolError::Execution(format!("request failed: {err}")))?;
            return Ok((probe.status, probe.location.unwrap_or_default(), probe.text));
        }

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
        Ok((status.as_u16(), location, body))
    }

    fn url_of(target: &str, params: &Value) -> String {
        let location = params
            .get("location")
            .and_then(Value::as_str)
            .unwrap_or(target);
        if location.starts_with("http://") || location.starts_with("https://") {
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
        }
    }

    fn build(&self, target: &str, params: &Value) -> Result<reqwest::RequestBuilder, ToolError> {
        let method = params
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or("GET")
            .to_ascii_uppercase();
        let url = Self::url_of(target, params);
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
        if let Some(limiter) = &self.limiter {
            limiter
                .acquire(&Self::url_of(&task.target, &task.params))
                .await;
        }
        let (status, location, body) = self.exchange(&task).await?;
        let snippet: String = body.chars().take(MAX_BODY).collect();
        let route = task
            .params
            .get("location")
            .and_then(Value::as_str)
            .unwrap_or(&task.target)
            .to_string();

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
                    status,
                    body.len()
                ),
                0.5,
            )]
        } else if (200..300).contains(&status) {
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
                    status,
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

    #[tokio::test]
    async fn auth_context_routes_discovery_requests_through_the_role_session() {
        use axum::http::{HeaderMap, StatusCode};
        use axum::routing::get;
        use axum::Router;

        async fn private(headers: HeaderMap) -> StatusCode {
            if headers
                .get("authorization")
                .and_then(|value| value.to_str().ok())
                == Some("Bearer good")
            {
                StatusCode::OK
            } else {
                StatusCode::UNAUTHORIZED
            }
        }

        let app = Router::new().route("/private", get(private));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let base = format!("http://{addr}");

        let auth = AuthContext::default().with_role(harness_auth::Role {
            name: "user_a".to_string(),
            headers: [("Authorization".to_string(), "Bearer good".to_string())]
                .into_iter()
                .collect(),
            values: BTreeMap::new(),
        });
        let tool = HttpTool::new().with_auth_context(Arc::new(auth), "user_a");
        let mut task = ToolTask::new(base.clone(), VulnClass::Recon, "discovery crawl");
        task.params = serde_json::json!({ "location": "/private" });

        let output = tool.invoke(task).await.expect("invoke");
        assert!(
            output
                .findings
                .iter()
                .any(|finding| finding.evidence.contains("HTTP 200")),
            "the role's session must be applied: {:?}",
            output.findings
        );

        let tool = HttpTool::new().with_auth_context(Arc::new(AuthContext::default()), "ghost");
        let mut task = ToolTask::new(base, VulnClass::Recon, "discovery crawl");
        task.params = serde_json::json!({ "location": "/private" });
        assert!(tool.invoke(task).await.is_err());
    }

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
