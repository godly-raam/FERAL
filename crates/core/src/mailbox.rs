use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use regex::Regex;
use serde_json::Value;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use url::Url;
use uuid::Uuid;

use crate::config::MailboxConfig;
use crate::error::FeralError;
use crate::ledger::redact_secrets;
use crate::planner::LlmRequest;

pub const MAILBOX_TOKEN_ENV: &str = "FERAL_MAILBOX_TOKEN";
pub const MAILBOX_MAX_BODY_BYTES: usize = 4 * 1024 * 1024;
pub const MAILBOX_HEADER_TIMEOUT: Duration = Duration::from_secs(2);
pub const MAILBOX_BODY_TIMEOUT: Duration = Duration::from_secs(3);
const DEFAULT_MAILPIT_URL: &str = "http://127.0.0.1:8025";
const DEFAULT_MAILBOX_DOMAIN: &str = "feral.test";
const MAX_PLANNER_BODY_CHARS: usize = 8000;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MailboxError {
    #[error("mailbox timeout: {0}")]
    Timeout(String),

    #[error("mailbox response error: {0}")]
    Response(String),

    #[error("mailbox config error: {0}")]
    Config(String),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MailMessage {
    pub id: String,
    pub subject: String,
    pub sender: String,
    pub recipients: Vec<String>,
    pub plain_body: String,
    pub html_body: String,
    pub received_at: String,
    pub verification_urls: Vec<String>,
    pub otp_codes: Vec<String>,
}

impl MailMessage {
    pub fn from_parts(
        id: impl Into<String>,
        subject: impl Into<String>,
        sender: impl Into<String>,
        recipients: Vec<String>,
        plain_body: impl Into<String>,
        html_body: impl Into<String>,
        received_at: impl Into<String>,
    ) -> Self {
        let plain_body = plain_body.into();
        let html_body = html_body.into();
        let verification_urls = extract_urls(&plain_body, &html_body);
        let otp_codes = extract_otp_codes(&plain_body, &html_body);
        Self {
            id: id.into(),
            subject: subject.into(),
            sender: sender.into(),
            recipients,
            plain_body,
            html_body,
            received_at: received_at.into(),
            verification_urls,
            otp_codes,
        }
    }

    pub fn primary_verification_url(&self) -> Option<&str> {
        let markers = [
            "verify", "confirm", "reset", "magic", "token", "activate", "signup", "auth",
        ];
        self.verification_urls
            .iter()
            .find(|url| {
                let lower = url.to_ascii_lowercase();
                markers.iter().any(|marker| lower.contains(marker))
            })
            .or_else(|| self.verification_urls.first())
            .map(String::as_str)
    }

    pub fn primary_otp(&self) -> Option<&str> {
        self.otp_codes.first().map(String::as_str)
    }

    pub fn redacted(&self) -> Self {
        Self {
            id: self.id.clone(),
            subject: redact_secrets(&self.subject),
            sender: redact_secrets(&self.sender),
            recipients: self
                .recipients
                .iter()
                .map(|recipient| redact_secrets(recipient))
                .collect(),
            plain_body: redact_secrets(&self.plain_body),
            html_body: redact_secrets(&self.html_body),
            received_at: self.received_at.clone(),
            verification_urls: self
                .verification_urls
                .iter()
                .map(|url| redact_secrets(url))
                .collect(),
            otp_codes: self.otp_codes.clone(),
        }
    }

    pub fn planner_request(&self) -> LlmRequest {
        let body = if self.plain_body.trim().is_empty() {
            &self.html_body
        } else {
            &self.plain_body
        };
        let body: String = body.chars().take(MAX_PLANNER_BODY_CHARS).collect();
        LlmRequest {
            system: "Summarize this test-mailbox message for an authorized lab engagement. Report only the sender, subject, verification links and one-time codes. Never reproduce credentials.".to_string(),
            user: format!(
                "Subject: {}\nFrom: {}\nTo: {}\nBody:\n{}",
                self.subject,
                self.sender,
                self.recipients.join(", "),
                body
            ),
            tool_name: "mailbox_summary".to_string(),
            tool_description: "Test mailbox message summary input".to_string(),
            tool_schema: serde_json::json!({ "type": "object", "properties": {} }),
            max_tokens: 0,
            temperature: None,
        }
        .redacted()
    }

    pub fn planner_summary(&self) -> String {
        self.planner_request().user
    }
}

#[async_trait]
pub trait MailboxProvider: Send + Sync {
    fn name(&self) -> &'static str;

    fn allocate_address(&self, label: &str) -> String;

    async fn poll_messages(
        &self,
        addr: &str,
        since: Option<OffsetDateTime>,
        timeout: Duration,
    ) -> Result<Vec<MailMessage>, MailboxError>;
}

fn allocate(run_id: &str, domain: &str, label: &str, seq: u64) -> String {
    let label = sanitize_label(label);
    let local = if label.is_empty() {
        format!("feral-{run_id}-{seq}")
    } else {
        format!("feral-{run_id}-{label}-{seq}")
    };
    format!("{local}@{domain}")
}

fn sanitize_label(label: &str) -> String {
    let mut out = String::new();
    for ch in label.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if !out.ends_with('-') {
            out.push('-');
        }
        if out.len() >= 24 {
            break;
        }
    }
    out.trim_matches('-').to_string()
}

fn short_run_id() -> String {
    Uuid::new_v4().simple().to_string()[..8].to_string()
}

fn token_from_env(name: Option<&str>) -> Option<String> {
    let name = name?.trim();
    if name.is_empty() {
        return None;
    }
    std::env::var(name)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap_or_else(|_| reqwest::Client::new())
}

fn endpoint(base: &str, path: &str) -> Result<String, MailboxError> {
    let base = format!("{}/", base.trim().trim_end_matches('/'));
    let base = Url::parse(&base)
        .map_err(|err| MailboxError::Config(format!("invalid mailbox URL: {err}")))?;
    base.join(path.trim_start_matches('/'))
        .map(|url| url.to_string())
        .map_err(|err| MailboxError::Config(format!("invalid mailbox URL path: {err}")))
}

async fn read_body(
    mut response: reqwest::Response,
    timeout: Duration,
) -> Result<Vec<u8>, MailboxError> {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut body = Vec::new();
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(MailboxError::Timeout(format!(
                "mailbox response body exceeded {}ms",
                timeout.as_millis()
            )));
        }
        match tokio::time::timeout(remaining, response.chunk()).await {
            Ok(Ok(Some(chunk))) => {
                if body.len() + chunk.len() > MAILBOX_MAX_BODY_BYTES {
                    return Err(MailboxError::Response(
                        "mailbox response exceeded 4 MiB cap".to_string(),
                    ));
                }
                body.extend_from_slice(&chunk);
            }
            Ok(Ok(None)) => break,
            Ok(Err(err)) if err.is_timeout() => {
                return Err(MailboxError::Timeout(format!(
                    "mailbox response body timed out: {err}"
                )));
            }
            Ok(Err(err)) => {
                return Err(MailboxError::Response(format!(
                    "cannot read mailbox response: {err}"
                )));
            }
            Err(_) => {
                return Err(MailboxError::Timeout(format!(
                    "mailbox response body exceeded {}ms",
                    timeout.as_millis()
                )));
            }
        }
    }
    Ok(body)
}

async fn get_json(
    client: &reqwest::Client,
    url: &str,
    token: Option<&str>,
    timeout: Duration,
) -> Result<Value, MailboxError> {
    let header_timeout = timeout.min(MAILBOX_HEADER_TIMEOUT);
    let mut request = client.get(url).timeout(header_timeout);
    if let Some(token) = token {
        request = request.bearer_auth(token);
    }
    let response = tokio::time::timeout(header_timeout, request.send())
        .await
        .map_err(|_| {
            MailboxError::Timeout(format!(
                "no mailbox response headers within {}ms",
                header_timeout.as_millis()
            ))
        })?
        .map_err(|err| {
            if err.is_timeout() {
                MailboxError::Timeout(format!("mailbox request timed out: {err}"))
            } else {
                MailboxError::Response(format!("mailbox request failed: {err}"))
            }
        })?;
    let status = response.status();
    let body_timeout = timeout.min(MAILBOX_BODY_TIMEOUT);
    let raw = read_body(response, body_timeout).await?;
    if !status.is_success() {
        return Err(MailboxError::Response(format!(
            "mailbox API returned HTTP {}",
            status.as_u16()
        )));
    }
    serde_json::from_slice(&raw)
        .map_err(|err| MailboxError::Response(format!("mailbox response is not JSON: {err}")))
}

async fn poll_until<F, Fut>(
    interval: Duration,
    timeout: Duration,
    mut fetch: F,
) -> Result<Vec<MailMessage>, MailboxError>
where
    F: FnMut(Duration) -> Fut,
    Fut: std::future::Future<Output = Result<Vec<MailMessage>, MailboxError>>,
{
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(MailboxError::Timeout(format!(
                "no mailbox message arrived within {}ms",
                timeout.as_millis()
            )));
        }
        let messages = fetch(remaining).await?;
        if !messages.is_empty() {
            return Ok(messages);
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(MailboxError::Timeout(format!(
                "no mailbox message arrived within {}ms",
                timeout.as_millis()
            )));
        }
        tokio::time::sleep(interval.min(remaining)).await;
    }
}

fn is_before(value: &str, since: Option<OffsetDateTime>) -> bool {
    let Some(since) = since else {
        return false;
    };
    let Ok(parsed) = OffsetDateTime::parse(value.trim(), &Rfc3339) else {
        return false;
    };
    parsed < since
}

fn object_address(value: &Value) -> String {
    match value {
        Value::String(text) => text.trim().to_string(),
        Value::Object(map) => map
            .get("Address")
            .or_else(|| map.get("address"))
            .or_else(|| map.get("email"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .trim()
            .to_string(),
        _ => String::new(),
    }
}

fn address_list(value: Option<&Value>) -> Vec<String> {
    match value {
        Some(Value::Array(items)) => items
            .iter()
            .map(object_address)
            .filter(|address| !address.is_empty())
            .collect(),
        Some(Value::String(text)) => text
            .split(',')
            .map(str::trim)
            .filter(|address| !address.is_empty())
            .map(str::to_string)
            .collect(),
        Some(other) => {
            let address = object_address(other);
            if address.is_empty() {
                Vec::new()
            } else {
                vec![address]
            }
        }
        None => Vec::new(),
    }
}

fn string_field(value: &Value, names: &[&str]) -> String {
    for name in names {
        if let Some(found) = value.get(*name) {
            match found {
                Value::String(text) => return text.clone(),
                Value::Number(number) => return number.to_string(),
                _ => {}
            }
        }
    }
    String::new()
}

fn matching_recipient(recipients: &[String], addr: &str) -> bool {
    recipients
        .iter()
        .any(|recipient| recipient.eq_ignore_ascii_case(addr))
}

pub struct MailpitProvider {
    base_url: String,
    domain: String,
    run_id: String,
    seq: AtomicU64,
    token: Option<String>,
    client: reqwest::Client,
    interval: Duration,
    discovered: AtomicBool,
}

impl MailpitProvider {
    pub fn new(base_url: impl Into<String>, domain: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into().trim().trim_end_matches('/').to_string(),
            domain: domain.into().trim().to_string(),
            run_id: short_run_id(),
            seq: AtomicU64::new(0),
            token: None,
            client: http_client(),
            interval: Duration::from_millis(250),
            discovered: AtomicBool::new(false),
        }
    }

    pub fn with_run_id(mut self, run_id: impl Into<String>) -> Self {
        self.run_id = run_id.into();
        self
    }

    pub fn with_token(mut self, token: Option<String>) -> Self {
        self.token = token
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty());
        self
    }

    pub fn with_token_env(mut self, env_name: &str) -> Self {
        self.token = token_from_env(Some(env_name));
        self
    }

    pub fn with_poll_interval(mut self, interval: Duration) -> Self {
        self.interval = interval;
        self
    }

    pub fn from_config(config: &MailboxConfig) -> Result<Self, FeralError> {
        let base_url = config
            .base_url
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .unwrap_or(DEFAULT_MAILPIT_URL);
        let domain = if config.domain.trim().is_empty() {
            DEFAULT_MAILBOX_DOMAIN
        } else {
            config.domain.trim()
        };
        let mut provider = Self::new(base_url, domain)
            .with_token(token_from_env(config.token_env.as_deref()))
            .with_poll_interval(Duration::from_millis(config.poll_interval_ms.max(1)));
        if let Some(run_id) = config
            .run_id
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            provider = provider.with_run_id(run_id);
        }
        Ok(provider)
    }

    async fn discover(&self, budget: Duration) -> Result<(), MailboxError> {
        if self.discovered.load(Ordering::SeqCst) {
            return Ok(());
        }
        let url = endpoint(&self.base_url, "api/v1/openapi.json")?;
        let spec = get_json(&self.client, &url, self.token.as_deref(), budget).await?;
        let paths = spec
            .get("paths")
            .and_then(Value::as_object)
            .ok_or_else(|| {
                MailboxError::Response("mailpit openapi.json has no paths".to_string())
            })?;
        let has_messages = paths
            .keys()
            .any(|path| path.eq_ignore_ascii_case("/api/v1/messages"));
        let has_message = paths
            .keys()
            .any(|path| path.to_ascii_lowercase().starts_with("/api/v1/message/"));
        if !has_messages || !has_message {
            return Err(MailboxError::Response(
                "mailpit openapi.json does not expose /api/v1/messages and /api/v1/message/{id}"
                    .to_string(),
            ));
        }
        self.discovered.store(true, Ordering::SeqCst);
        Ok(())
    }

    async fn fetch_once(
        &self,
        addr: &str,
        since: Option<OffsetDateTime>,
        budget: Duration,
    ) -> Result<Vec<MailMessage>, MailboxError> {
        self.discover(budget).await?;
        let list_url = endpoint(&self.base_url, "api/v1/messages?limit=100")?;
        let list = get_json(&self.client, &list_url, self.token.as_deref(), budget).await?;
        let summaries = list
            .get("messages")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let mut ids = Vec::new();
        for summary in summaries {
            let tos = address_list(summary.get("To").or_else(|| summary.get("to")));
            if !matching_recipient(&tos, addr) {
                continue;
            }
            let created = string_field(&summary, &["Created", "created", "Date", "date"]);
            if is_before(&created, since) {
                continue;
            }
            let id = string_field(&summary, &["ID", "id", "MessageID"]);
            if !id.is_empty() {
                ids.push(id);
            }
        }
        let mut messages = Vec::new();
        for id in ids {
            let directory = format!("{}/api/v1/message/", self.base_url.trim_end_matches('/'));
            let directory = Url::parse(&directory)
                .map_err(|err| MailboxError::Config(format!("invalid mailbox URL: {err}")))?;
            let detail_url = directory
                .join(&id)
                .map(|url| url.to_string())
                .map_err(|err| {
                    MailboxError::Config(format!("invalid mailbox message id '{id}': {err}"))
                })?;
            let detail = get_json(&self.client, &detail_url, self.token.as_deref(), budget).await?;
            let recipients = address_list(detail.get("To").or_else(|| detail.get("to")));
            if !recipients.is_empty() && !matching_recipient(&recipients, addr) {
                continue;
            }
            let created = string_field(&detail, &["Created", "created", "Date", "date"]);
            if is_before(&created, since) {
                continue;
            }
            let sender = detail
                .get("From")
                .or_else(|| detail.get("from"))
                .map(object_address)
                .unwrap_or_default();
            let subject = string_field(&detail, &["Subject", "subject"]);
            let plain = string_field(&detail, &["Text", "text", "Plain", "plain"]);
            let html = string_field(&detail, &["HTML", "html", "Html"]);
            messages.push(MailMessage::from_parts(
                id, subject, sender, recipients, plain, html, created,
            ));
        }
        messages.sort_by(|left, right| left.received_at.cmp(&right.received_at));
        Ok(messages)
    }
}

#[async_trait]
impl MailboxProvider for MailpitProvider {
    fn name(&self) -> &'static str {
        "mailpit"
    }

    fn allocate_address(&self, label: &str) -> String {
        let seq = self.seq.fetch_add(1, Ordering::SeqCst) + 1;
        allocate(&self.run_id, &self.domain, label, seq)
    }

    async fn poll_messages(
        &self,
        addr: &str,
        since: Option<OffsetDateTime>,
        timeout: Duration,
    ) -> Result<Vec<MailMessage>, MailboxError> {
        poll_until(self.interval, timeout, |budget| {
            self.fetch_once(addr, since, budget)
        })
        .await
    }
}

pub struct WebhookInboxProvider {
    url: String,
    domain: String,
    run_id: String,
    seq: AtomicU64,
    token: Option<String>,
    client: reqwest::Client,
    interval: Duration,
}

impl WebhookInboxProvider {
    pub fn new(url: impl Into<String>, domain: impl Into<String>) -> Self {
        Self {
            url: url.into().trim().to_string(),
            domain: domain.into().trim().to_string(),
            run_id: short_run_id(),
            seq: AtomicU64::new(0),
            token: None,
            client: http_client(),
            interval: Duration::from_millis(250),
        }
    }

    pub fn with_run_id(mut self, run_id: impl Into<String>) -> Self {
        self.run_id = run_id.into();
        self
    }

    pub fn with_token(mut self, token: Option<String>) -> Self {
        self.token = token
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty());
        self
    }

    pub fn with_token_env(mut self, env_name: &str) -> Self {
        self.token = token_from_env(Some(env_name));
        self
    }

    pub fn with_poll_interval(mut self, interval: Duration) -> Self {
        self.interval = interval;
        self
    }

    pub fn from_config(config: &MailboxConfig) -> Result<Self, FeralError> {
        let url = config
            .webhook_url
            .as_deref()
            .or(config.base_url.as_deref())
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                FeralError::Config(
                    "mailbox.webhook_url is required for provider = \"webhook\"".to_string(),
                )
            })?;
        let domain = if config.domain.trim().is_empty() {
            DEFAULT_MAILBOX_DOMAIN
        } else {
            config.domain.trim()
        };
        let mut provider = Self::new(url, domain)
            .with_token(token_from_env(config.token_env.as_deref()))
            .with_poll_interval(Duration::from_millis(config.poll_interval_ms.max(1)));
        if let Some(run_id) = config
            .run_id
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            provider = provider.with_run_id(run_id);
        }
        Ok(provider)
    }

    async fn fetch_once(
        &self,
        addr: &str,
        since: Option<OffsetDateTime>,
        budget: Duration,
    ) -> Result<Vec<MailMessage>, MailboxError> {
        let mut url = Url::parse(&self.url)
            .map_err(|err| MailboxError::Config(format!("invalid webhook mailbox URL: {err}")))?;
        {
            let mut pairs = url.query_pairs_mut();
            pairs.append_pair("address", addr);
            if let Some(since) = since {
                if let Ok(formatted) = since.format(&Rfc3339) {
                    pairs.append_pair("since", &formatted);
                }
            }
        }
        let value = get_json(&self.client, url.as_str(), self.token.as_deref(), budget).await?;
        let items = value
            .get("messages")
            .and_then(Value::as_array)
            .or_else(|| value.get("data").and_then(Value::as_array))
            .or_else(|| value.as_array())
            .cloned()
            .unwrap_or_default();
        let mut messages = Vec::new();
        for item in items {
            let recipients = address_list(
                item.get("to")
                    .or_else(|| item.get("To"))
                    .or_else(|| item.get("recipients")),
            );
            if !recipients.is_empty() && !matching_recipient(&recipients, addr) {
                continue;
            }
            let created = string_field(&item, &["created", "received_at", "date", "timestamp"]);
            if is_before(&created, since) {
                continue;
            }
            let id = string_field(&item, &["id", "ID", "message_id", "MessageID"]);
            let subject = string_field(&item, &["subject", "Subject"]);
            let sender = item
                .get("from")
                .or_else(|| item.get("sender"))
                .or_else(|| item.get("From"))
                .map(|value| {
                    let address = object_address(value);
                    if address.is_empty() {
                        value.as_str().unwrap_or_default().to_string()
                    } else {
                        address
                    }
                })
                .unwrap_or_default();
            let plain = string_field(&item, &["plain_body", "text", "plain", "body", "Text"]);
            let html = string_field(&item, &["html_body", "html", "HTML"]);
            messages.push(MailMessage::from_parts(
                id, subject, sender, recipients, plain, html, created,
            ));
        }
        messages.sort_by(|left, right| left.received_at.cmp(&right.received_at));
        Ok(messages)
    }
}

#[async_trait]
impl MailboxProvider for WebhookInboxProvider {
    fn name(&self) -> &'static str {
        "webhook"
    }

    fn allocate_address(&self, label: &str) -> String {
        let seq = self.seq.fetch_add(1, Ordering::SeqCst) + 1;
        allocate(&self.run_id, &self.domain, label, seq)
    }

    async fn poll_messages(
        &self,
        addr: &str,
        since: Option<OffsetDateTime>,
        timeout: Duration,
    ) -> Result<Vec<MailMessage>, MailboxError> {
        poll_until(self.interval, timeout, |budget| {
            self.fetch_once(addr, since, budget)
        })
        .await
    }
}

pub fn provider_from_config(
    config: &MailboxConfig,
) -> Result<Option<std::sync::Arc<dyn MailboxProvider>>, FeralError> {
    match config.provider.trim().to_ascii_lowercase().as_str() {
        "" | "none" | "disabled" => Ok(None),
        "mailpit" => Ok(Some(std::sync::Arc::new(MailpitProvider::from_config(
            config,
        )?))),
        "webhook" => Ok(Some(std::sync::Arc::new(
            WebhookInboxProvider::from_config(config)?,
        ))),
        other => Err(FeralError::Config(format!(
            "mailbox.provider must be \"none\", \"mailpit\" or \"webhook\", not '{other}'"
        ))),
    }
}

pub fn extract_urls(plain: &str, html: &str) -> Vec<String> {
    let pattern = Regex::new(r#"(?i)https?://[^\s"'<>\]\)]+"#).expect("url regex");
    let decoded = html.replace("&amp;", "&");
    let mut urls = Vec::new();
    for source in [plain, decoded.as_str()] {
        for capture in pattern.find_iter(source) {
            let trimmed = capture.as_str().trim_end_matches(|ch: char| {
                matches!(ch, '.' | ',' | ';' | ':' | '!' | '?' | ')' | ']')
            });
            if ignored_artifact_url(trimmed) {
                continue;
            }
            if !trimmed.is_empty() && !urls.iter().any(|url| url == trimmed) {
                urls.push(trimmed.to_string());
            }
        }
    }
    urls
}

fn ignored_artifact_url(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    lower.starts_with("http://127.0.0.1:8025")
        || lower.starts_with("http://localhost:8025")
        || lower.ends_with(".css")
        || lower.ends_with(".png")
        || lower.ends_with(".gif")
}

pub fn extract_otp_codes(plain: &str, html: &str) -> Vec<String> {
    let labeled = Regex::new(r"(?i)(?:code|otp|pin|passcode|token)\s*(?:is|:|=|#)?\s*(\d{4,8})\b")
        .expect("labeled otp regex");
    let trailing = Regex::new(
        r"(?i)\b(\d{4,8})\b\s+(?:is|as)\s+(?:your|the)\s+(?:verification\s+)?(?:code|otp|pin|passcode)",
    )
    .expect("trailing otp regex");
    let stripped = Regex::new(r"(?i)https?://\S+").expect("url strip regex");
    let tags = Regex::new(r"<[^>]+>").expect("tag strip regex");
    let plain_digits = Regex::new(r"\b(\d{4,8})\b").expect("otp regex");
    let mut codes = Vec::new();
    let sources = [plain, html];
    for source in sources {
        for regex in [&labeled, &trailing] {
            for captures in regex.captures_iter(source) {
                let code = captures[1].to_string();
                if !codes.contains(&code) {
                    codes.push(code);
                }
            }
        }
    }
    if !codes.is_empty() {
        return codes;
    }
    for source in sources {
        let without_urls = stripped.replace_all(source, " ");
        let without_tags = tags.replace_all(&without_urls, " ");
        for captures in plain_digits.captures_iter(&without_tags) {
            let code = captures[1].to_string();
            if !codes.contains(&code) {
                codes.push(code);
            }
        }
    }
    codes
}
