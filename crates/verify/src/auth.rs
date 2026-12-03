//! Generic authentication context and request templates.
//!
//! Nothing here knows about a particular application. Roles come from
//! `engagement.toml`: either static headers, a replayable login flow whose
//! responses are captured into `{placeholders}`, or a session imported from a
//! real browser (Playwright `storageState`, Netscape `cookies.txt`, or raw
//! DevTools headers). Verifiers replay full request templates (method, path,
//! query, headers, JSON body) as each named role.
//!
//! Two real-world behaviours live here rather than in every verifier:
//!
//! * **CSRF**: a role may configure where to fetch a fresh token, how to
//!   extract it and where to inject it. State-changing replays fetch one per
//!   request, because applications rotate tokens.
//! * **Session expiry**: an HTTP 401 (or a configured `expired_regex`) triggers
//!   exactly one transparent re-login and one retry, guarded by a generation
//!   counter so concurrent workers refresh at most once between them.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use regex::Regex;
use serde_json::Value;
use tokio::sync::RwLock;
use uuid::Uuid;

use harness_core::config::{AuthConfig, RoleConfig};
use harness_core::scope::HostRateLimiter;

use crate::error::VerifyError;
use crate::http::{self, Probe};

pub const ANON: &str = "anon";
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_SNIPPET: usize = 240;

/// localStorage keys that conventionally hold a bearer token.
pub const TOKEN_KEYS: [&str; 4] = ["token", "access_token", "id_token", "jwt"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestTemplate {
    pub method: String,
    /// Path plus query, always starting with `/` for relative requests.
    pub path: String,
    pub headers: BTreeMap<String, String>,
    pub body: Option<Value>,
}

impl RequestTemplate {
    pub fn get(path: impl Into<String>) -> Self {
        Self {
            method: "GET".to_string(),
            path: path.into(),
            headers: BTreeMap::new(),
            body: None,
        }
    }

    /// Parse a finding location. Accepts:
    /// - a URL or path: `/api/Users/7`
    /// - a method prefix: `DELETE /api/Users/7`
    /// - an inline JSON body: `POST /api/Users {"email":"x"}`
    pub fn from_location(location: &str) -> Result<Self, VerifyError> {
        let location = location.trim();
        if location.is_empty() {
            return Err(VerifyError::Response(
                "candidate location is empty".to_string(),
            ));
        }

        let mut method = "GET".to_string();
        let mut rest = location;

        if let Some((head, tail)) = location.split_once(char::is_whitespace) {
            let upper = head.to_ascii_uppercase();
            if matches!(
                upper.as_str(),
                "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS"
            ) {
                method = upper;
                rest = tail.trim();
            }
        }

        let mut body = None;
        if let Some(index) = rest.find(" {") {
            let (path_part, json_part) = rest.split_at(index);
            let json_part = json_part.trim();
            if let Ok(parsed) = serde_json::from_str::<Value>(json_part) {
                body = Some(parsed);
                rest = path_part.trim();
            }
        }

        Ok(Self {
            method,
            path: path_of(rest)?,
            headers: BTreeMap::new(),
            body,
        })
    }

    /// Substitute `{name}` placeholders in the path and body.
    pub fn render(&self, values: &BTreeMap<String, String>) -> Self {
        let mut rendered = self.clone();
        rendered.path = substitute(&self.path, values);
        for value in rendered.headers.values_mut() {
            *value = substitute(value, values);
        }
        rendered.body = self.body.as_ref().map(|body| render_json(body, values));
        rendered
    }

    pub fn to_curl(&self, base_url: &str) -> String {
        let url = if self.path.starts_with("http://") || self.path.starts_with("https://") {
            self.path.clone()
        } else {
            format!("{}{}", base_url.trim_end_matches('/'), self.path)
        };
        let mut out = format!("curl -i -sS -X {} '{}'", self.method, url);
        for (name, value) in &self.headers {
            let shown = if is_secret_header(name) || looks_secret(value) {
                format!("${}", sanitize_env(name))
            } else {
                value.clone()
            };
            out.push_str(&format!(" -H '{}: {}'", name, shown));
        }
        if let Some(body) = &self.body {
            out.push_str(&format!(
                " -H 'Content-Type: application/json' --data '{}'",
                body
            ));
        }
        out
    }

    /// Methods that mutate server state and therefore usually need a fresh
    /// anti-CSRF token.
    pub fn is_state_changing(&self) -> bool {
        matches!(
            self.method.to_ascii_uppercase().as_str(),
            "POST" | "PUT" | "PATCH" | "DELETE"
        )
    }
}

fn is_secret_header(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name.contains("authorization")
        || name.contains("cookie")
        || name.contains("token")
        || name.contains("api-key")
        || name.contains("apikey")
}

fn looks_secret(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    lower.starts_with("bearer ") || lower.contains("token=") || value.len() > 120
}

fn sanitize_env(name: &str) -> String {
    name.chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() {
                ch.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect()
}

/// Absolute URL -> path (+ query); bare paths pass through.
pub fn path_of(location: &str) -> Result<String, VerifyError> {
    if location.starts_with('/') {
        return Ok(location.to_string());
    }

    let url = url::Url::parse(location).map_err(|err| {
        VerifyError::Response(format!("candidate location is not a URL or path: {err}"))
    })?;
    let mut path = url.path().to_string();
    if let Some(query) = url.query() {
        path.push('?');
        path.push_str(query);
    }
    Ok(path)
}

fn substitute(text: &str, values: &BTreeMap<String, String>) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find('{') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let Some(end) = after.find('}') else {
            out.push_str(&rest[start..]);
            return out;
        };
        let key = &after[..end];
        match values.get(key) {
            Some(value) => out.push_str(value),
            None => {
                out.push('{');
                out.push_str(key);
                out.push('}');
            }
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    out
}

fn render_json(value: &Value, values: &BTreeMap<String, String>) -> Value {
    match value {
        Value::String(text) => Value::String(substitute(text, values)),
        Value::Array(items) => {
            Value::Array(items.iter().map(|item| render_json(item, values)).collect())
        }
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(key, value)| (key.clone(), render_json(value, values)))
                .collect(),
        ),
        other => other.clone(),
    }
}

/// One authenticated (or anonymous) actor.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Role {
    pub name: String,
    pub headers: BTreeMap<String, String>,
    /// Captured non-secret identifiers used to attribute data to this actor.
    pub values: BTreeMap<String, String>,
}

impl Role {
    pub fn anon() -> Self {
        Self {
            name: ANON.to_string(),
            headers: BTreeMap::new(),
            values: BTreeMap::new(),
        }
    }

    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.insert(name.into(), value.into());
        self
    }

    pub fn with_value(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.values.insert(name.into(), value.into());
        self
    }

    /// Identifiers that may appear in a response when this actor's data leaks.
    /// Credentials and tokens are never included: proofs must not echo them.
    pub fn identity_values(&self) -> Vec<String> {
        self.values
            .iter()
            .filter(|(name, value)| !is_secret_name(name) && !value.trim().is_empty())
            .map(|(_, value)| value.clone())
            .collect()
    }

    pub fn numeric_values(&self) -> Vec<String> {
        self.identity_values()
            .into_iter()
            .filter(|value| value.chars().all(|ch| ch.is_ascii_digit()))
            .collect()
    }

    /// The identifier most likely to address this actor's own object on
    /// `path`: a numeric capture whose name appears in the route (for example
    /// `basket` for `/rest/basket/7`) wins over an unrelated numeric id.
    pub fn preferred_numeric_value(&self, path: &str) -> Option<String> {
        let lower = path.to_ascii_lowercase();
        let mut fallback = None;
        for (name, value) in &self.values {
            if is_secret_name(name) || !value.chars().all(|ch| ch.is_ascii_digit()) {
                continue;
            }
            let name = name.to_ascii_lowercase();
            if name.len() > 2 && lower.contains(&name) {
                return Some(value.clone());
            }
            fallback.get_or_insert_with(|| value.clone());
        }
        fallback
    }
}

fn is_secret_name(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name.contains("token")
        || name.contains("secret")
        || name.contains("password")
        || name.contains("cookie")
        || name.contains("authorization")
        || name.contains("session")
}

#[derive(Debug, Clone)]
struct SessionEntry {
    role: Role,
    generation: u64,
}

/// Named roles resolved for one verification run, plus their live sessions.
#[derive(Debug, Clone)]
pub struct AuthContext {
    pub roles: BTreeMap<String, Role>,
    pub configured: bool,
    /// Login steps and static headers, kept so a verifier can authenticate a
    /// fresh target itself.
    pub config: AuthConfig,
    /// Live sessions: refreshed tokens replace the snapshot in `roles` without
    /// mutating it, so proofs still see the identifiers captured at login.
    sessions: Arc<RwLock<BTreeMap<String, SessionEntry>>>,
    /// Optional per-host pacing shared by every replay through this context.
    rate: Option<Arc<HostRateLimiter>>,
}

impl Default for AuthContext {
    fn default() -> Self {
        Self {
            roles: BTreeMap::new(),
            configured: false,
            config: AuthConfig::default(),
            sessions: Arc::new(RwLock::new(BTreeMap::new())),
            rate: None,
        }
    }
}

impl AuthContext {
    /// Load roles, including any browser-captured session files. A missing or
    /// malformed file fails here instead of degrading to anonymous probes.
    pub fn from_config(config: &AuthConfig) -> Result<Self, VerifyError> {
        let mut roles = BTreeMap::new();
        let mut sessions = BTreeMap::new();
        for role in &config.roles {
            let resolved = Role {
                name: role.name.clone(),
                headers: initial_headers(role)?,
                values: BTreeMap::new(),
            };
            sessions.insert(
                resolved.name.clone(),
                SessionEntry {
                    role: resolved.clone(),
                    generation: 0,
                },
            );
            roles.insert(resolved.name.clone(), resolved);
        }
        Ok(Self {
            configured: !roles.is_empty(),
            roles,
            config: config.clone(),
            sessions: Arc::new(RwLock::new(sessions)),
            rate: None,
        })
    }

    /// Pace every replay this context performs, per host.
    pub fn with_rate_limit(mut self, per_second: Option<f64>) -> Self {
        self.rate = Some(Arc::new(HostRateLimiter::new(per_second)));
        self
    }

    pub fn with_role(mut self, role: Role) -> Self {
        self.configured = true;
        self.roles.insert(role.name.clone(), role);
        self
    }

    pub fn role(&self, name: &str) -> Option<&Role> {
        self.roles.get(name)
    }

    pub fn anon(&self) -> Role {
        Role::anon()
    }

    /// The role's current session, including any token refreshed since the
    /// context was built.
    pub async fn live_role(&self, name: &str) -> Option<Role> {
        let sessions = self.sessions.read().await;
        match sessions.get(name) {
            Some(entry) => Some(entry.role.clone()),
            None => self.roles.get(name).cloned(),
        }
    }

    async fn generation(&self, name: &str) -> u64 {
        self.sessions
            .read()
            .await
            .get(name)
            .map(|entry| entry.generation)
            .unwrap_or(0)
    }

    fn role_config(&self, name: &str) -> Option<&RoleConfig> {
        self.config.roles.iter().find(|role| role.name == name)
    }

    /// Authenticated roles in a stable order, preferring the conventional
    /// `user_a`, `user_b`, `admin` names when present.
    pub fn session_roles(&self) -> Vec<&Role> {
        let mut roles: Vec<&Role> = self
            .roles
            .values()
            .filter(|role| role.name != ANON)
            .collect();
        roles.sort_by_key(|role| match role.name.as_str() {
            "user_a" => 0,
            "user_b" => 1,
            "admin" => 2,
            _ => 3,
        });
        roles
    }

    /// Replay configured login flows. Fails loudly: a verifier must never
    /// silently degrade to anonymous probes because a login broke.
    pub async fn authenticate(
        &self,
        client: &reqwest::Client,
        base_url: &str,
    ) -> Result<Self, VerifyError> {
        let base = base_url.trim_end_matches('/');
        let mut resolved = Self {
            roles: BTreeMap::new(),
            configured: self.configured,
            config: self.config.clone(),
            sessions: Arc::new(RwLock::new(BTreeMap::new())),
            rate: self.rate.clone(),
        };

        let mut sessions = BTreeMap::new();
        for role in &self.config.roles {
            let role = login_role(client, base, role).await?;
            sessions.insert(
                role.name.clone(),
                SessionEntry {
                    role: role.clone(),
                    generation: 0,
                },
            );
            resolved.roles.insert(role.name.clone(), role);
        }
        resolved.sessions = Arc::new(RwLock::new(sessions));
        Ok(resolved)
    }

    /// Send as a role looked up by name, for adapters that only know the name
    /// from configuration (for example discovery crawling).
    pub async fn send_named(
        &self,
        client: &reqwest::Client,
        base_url: &str,
        template: &RequestTemplate,
        role_name: &str,
        timeout: Duration,
    ) -> Result<Probe, VerifyError> {
        let role = if role_name == ANON {
            Role::anon()
        } else {
            self.live_role(role_name).await.ok_or_else(|| {
                VerifyError::Response(format!(
                    "role '{role_name}' is not configured in verify.auth.roles"
                ))
            })?
        };
        self.send(client, base_url, template, &role, timeout).await
    }

    /// Send one template as `role`, with CSRF refresh and one transparent
    /// re-login on expiry.
    pub async fn send(
        &self,
        client: &reqwest::Client,
        base_url: &str,
        template: &RequestTemplate,
        role: &Role,
        timeout: Duration,
    ) -> Result<Probe, VerifyError> {
        let mut session = match self.live_role(&role.name).await {
            Some(live) => live,
            None => role.clone(),
        };
        let mut generation = self.generation(&session.name).await;
        let mut refreshed = false;

        loop {
            let prepared = self
                .prepare_csrf(client, base_url, template, &session)
                .await?;
            let probe = http::send(client, base_url, &prepared, &session, timeout).await?;

            if refreshed || !self.is_expired(&probe, &session.name) {
                return Ok(probe);
            }
            let Some(config) = self.role_config(&session.name) else {
                return Ok(probe);
            };
            if config.login.is_empty() {
                return Ok(probe);
            }

            // Exactly one refresh per replay: a permanently invalid credential
            // surfaces the second 401 instead of looping.
            self.refresh(client, base_url, config, generation).await?;
            refreshed = true;
            generation = self.generation(&session.name).await;
            session = self.live_role(&session.name).await.unwrap_or(session);
        }
    }

    fn is_expired(&self, probe: &Probe, role_name: &str) -> bool {
        if probe.status == 401 {
            return true;
        }
        let Some(config) = self.role_config(role_name) else {
            return false;
        };
        config
            .expired_regex
            .as_deref()
            .and_then(|pattern| Regex::new(pattern).ok())
            .map(|regex| regex.is_match(&probe.text))
            .unwrap_or(false)
    }

    /// Fetch and inject a fresh token before a state-changing replay.
    async fn prepare_csrf(
        &self,
        client: &reqwest::Client,
        base_url: &str,
        template: &RequestTemplate,
        session: &Role,
    ) -> Result<RequestTemplate, VerifyError> {
        if !template.is_state_changing() {
            return Ok(template.clone());
        }
        let Some(config) = self.role_config(&session.name) else {
            return Ok(template.clone());
        };
        let Some(csrf) = &config.csrf else {
            return Ok(template.clone());
        };
        let Some(fetch_path) = &csrf.fetch_path else {
            return Ok(template.clone());
        };

        let fetch = RequestTemplate::get(fetch_path.clone()).render(&session.values);
        if let Some(rate) = &self.rate {
            rate.acquire(base_url).await;
        }
        let probe = http::send(client, base_url, &fetch, session, REQUEST_TIMEOUT).await?;
        if !probe.is_success() {
            return Err(VerifyError::Response(format!(
                "CSRF token fetch {} returned HTTP {}",
                fetch.path, probe.status
            )));
        }
        let token = extract_csrf_token(&probe, &csrf.extract)?;

        let mut prepared = template.clone();
        if let Some(header) = &csrf.inject.header {
            prepared.headers.insert(header.clone(), token.clone());
        }
        if let Some(field) = &csrf.inject.field {
            let mut object = match prepared.body {
                Some(Value::Object(map)) => map,
                _ => serde_json::Map::new(),
            };
            object.insert(field.clone(), Value::String(token));
            prepared.body = Some(Value::Object(object));
            if !prepared
                .headers
                .keys()
                .any(|name| name.eq_ignore_ascii_case("content-type"))
            {
                prepared
                    .headers
                    .insert("Content-Type".to_string(), "application/json".to_string());
            }
        }
        Ok(prepared)
    }

    /// Re-login once, unless another worker already refreshed this generation.
    async fn refresh(
        &self,
        client: &reqwest::Client,
        base_url: &str,
        config: &RoleConfig,
        seen: u64,
    ) -> Result<(), VerifyError> {
        let mut sessions = self.sessions.write().await;
        if let Some(entry) = sessions.get(&config.name) {
            if entry.generation != seen {
                // Someone else already replaced the token we saw expire.
                return Ok(());
            }
        }
        let role = login_role(client, base_url.trim_end_matches('/'), config).await?;
        sessions.insert(
            config.name.clone(),
            SessionEntry {
                role,
                generation: seen.saturating_add(1),
            },
        );
        Ok(())
    }
}

fn extract_csrf_token(
    probe: &Probe,
    extract: &harness_core::config::CsrfExtractConfig,
) -> Result<String, VerifyError> {
    if let Some(pointer) = &extract.json_pointer {
        return probe
            .body
            .pointer(pointer)
            .map(scalar)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                VerifyError::Response(format!(
                    "CSRF JSON pointer '{pointer}' is absent from the fetch response"
                ))
            });
    }
    if let Some(header) = &extract.header {
        return probe
            .headers
            .get(&header.to_ascii_lowercase())
            .cloned()
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                VerifyError::Response(format!(
                    "CSRF header '{header}' is absent from the fetch response"
                ))
            });
    }
    if let Some(pattern) = &extract.regex {
        let regex = Regex::new(pattern).map_err(|err| {
            VerifyError::Response(format!("invalid csrf.extract.regex '{pattern}': {err}"))
        })?;
        let token = regex
            .captures(&probe.text)
            .and_then(|captures| captures.get(1).or_else(|| captures.get(0)))
            .map(|matched| matched.as_str().to_string());
        return token.filter(|value| !value.is_empty()).ok_or_else(|| {
            VerifyError::Response(format!(
                "CSRF regex '{pattern}' did not match the fetch response"
            ))
        });
    }
    Err(VerifyError::Response(
        "csrf.extract needs json_pointer, header or regex".to_string(),
    ))
}

/// Headers declared in the role config, before `{placeholder}` substitution.
fn initial_headers(config: &RoleConfig) -> Result<BTreeMap<String, String>, VerifyError> {
    let mut headers = load_role_session(config)?.headers;
    headers.extend(config.headers.clone());
    Ok(headers)
}

async fn login_role(
    client: &reqwest::Client,
    base: &str,
    config: &RoleConfig,
) -> Result<Role, VerifyError> {
    let nonce = Uuid::new_v4().simple().to_string();
    let mut values: BTreeMap<String, String> = BTreeMap::new();
    values.insert("nonce".to_string(), nonce.clone());
    values.insert(
        "email".to_string(),
        config
            .email_template
            .clone()
            .unwrap_or_else(|| format!("feral-{}-{nonce}@example.test", config.name))
            .replace("{nonce}", &nonce),
    );
    if let Some(password) = &config.password {
        values.insert("password".to_string(), password.clone());
    }

    let mut last_body = Value::Null;
    let mut last_headers = None;

    for step in &config.login {
        let template = RequestTemplate {
            method: if step.method.trim().is_empty() {
                "POST".to_string()
            } else {
                step.method.to_ascii_uppercase()
            },
            path: step.path.clone(),
            headers: step.headers.clone(),
            body: step.body.clone(),
        }
        .render(&values);

        let url = if template.path.starts_with("http") {
            template.path.clone()
        } else {
            format!("{base}{}", template.path)
        };
        let method = reqwest::Method::from_bytes(template.method.as_bytes()).map_err(|_| {
            VerifyError::Response(format!("unsupported login method '{}'", template.method))
        })?;
        let mut request = client.request(method, &url).timeout(REQUEST_TIMEOUT);
        for (name, value) in &template.headers {
            request = request.header(name, value);
        }
        if let Some(body) = &template.body {
            request = request.json(body);
        }
        let response = request
            .send()
            .await
            .map_err(|err| VerifyError::Response(format!("login request failed: {err}")))?;
        let status = response.status();
        let headers = response.headers().clone();
        let body: Value = response.json().await.unwrap_or(Value::Null);
        if !status.is_success() || status.is_redirection() {
            return Err(VerifyError::Response(format!(
                "login step {} {} for role '{}' returned HTTP {}: {}",
                template.method,
                template.path,
                config.name,
                status.as_u16(),
                snippet(&body)
            )));
        }

        if let (Some(name), Some(pointer)) = (&step.capture_name, &step.capture_pointer) {
            if let Some(value) = body.pointer(pointer) {
                values.insert(name.clone(), scalar(value));
            }
        }
        last_body = body;
        last_headers = Some(headers);
    }

    for capture in &config.capture {
        let value = match &capture.header {
            Some(header) => last_headers
                .as_ref()
                .and_then(|headers| headers.get(header))
                .and_then(|value| value.to_str().ok())
                .map(str::to_string),
            None => last_body.pointer(&capture.pointer).map(scalar),
        };
        if let Some(value) = value {
            values.insert(capture.name.clone(), value);
        }
    }

    let mut headers = initial_headers(config)?;
    for (name, value) in &config.headers {
        headers.insert(name.clone(), substitute(value, &values));
    }

    Ok(Role {
        name: config.name.clone(),
        headers,
        values,
    })
}

fn scalar(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}

pub fn snippet(value: &Value) -> String {
    value.to_string().chars().take(MAX_SNIPPET).collect()
}

/// Credentials imported from a browser session.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImportedSession {
    pub headers: BTreeMap<String, String>,
    pub values: BTreeMap<String, String>,
}

impl ImportedSession {
    pub fn is_empty(&self) -> bool {
        self.headers.is_empty()
    }

    fn merge(&mut self, other: ImportedSession) {
        self.headers.extend(other.headers);
        self.values.extend(other.values);
    }

    /// Header names only, never values: safe to print.
    pub fn header_names(&self) -> Vec<String> {
        self.headers.keys().cloned().collect()
    }
}

fn read_session_file(path: &std::path::Path) -> Result<String, VerifyError> {
    std::fs::read_to_string(path).map_err(|err| {
        VerifyError::Response(format!(
            "cannot read session file {}: {err}",
            path.display()
        ))
    })
}

/// Parse Playwright's `storageState` JSON: cookies plus `localStorage` bearer
/// tokens stored under a common key (or an explicit `token_key`).
pub fn parse_playwright_state(
    json: &str,
    token_key: Option<&str>,
) -> Result<ImportedSession, VerifyError> {
    let document: Value = serde_json::from_str(json).map_err(|err| {
        VerifyError::Response(format!("playwright storageState is not JSON: {err}"))
    })?;
    let mut session = ImportedSession::default();

    if let Some(cookies) = document.get("cookies").and_then(Value::as_array) {
        let pairs: Vec<String> = cookies
            .iter()
            .filter_map(|cookie| {
                let name = cookie.get("name")?.as_str()?;
                let value = cookie.get("value")?.as_str()?;
                (!name.is_empty()).then(|| format!("{name}={value}"))
            })
            .collect();
        if !pairs.is_empty() {
            session
                .headers
                .insert("Cookie".to_string(), pairs.join("; "));
        }
    }

    let keys: Vec<&str> = match token_key {
        Some(key) => vec![key],
        None => TOKEN_KEYS.to_vec(),
    };
    if let Some(origins) = document.get("origins").and_then(Value::as_array) {
        'outer: for origin in origins {
            let Some(entries) = origin.get("localStorage").and_then(Value::as_array) else {
                continue;
            };
            for entry in entries {
                let Some(name) = entry.get("name").and_then(Value::as_str) else {
                    continue;
                };
                let Some(value) = entry.get("value").and_then(Value::as_str) else {
                    continue;
                };
                if keys.contains(&name) && !value.is_empty() {
                    session
                        .headers
                        .insert("Authorization".to_string(), format!("Bearer {value}"));
                    session
                        .values
                        .insert("token_key".to_string(), name.to_string());
                    break 'outer;
                }
            }
        }
    }

    if session.is_empty() {
        return Err(VerifyError::Response(
            "playwright storageState contained no cookies or bearer token".to_string(),
        ));
    }
    Ok(session)
}

/// Parse the Netscape `cookies.txt` format written by browser extensions and
/// `curl -c`.
pub fn parse_netscape_cookies(text: &str) -> Result<ImportedSession, VerifyError> {
    let mut pairs = Vec::new();
    for line in text.lines() {
        let line = line.trim_end_matches('\r');
        if line.trim().is_empty() {
            continue;
        }
        // `#HttpOnly_` prefixes a real cookie; other `#` lines are comments.
        let line = line.strip_prefix("#HttpOnly_").unwrap_or(line);
        if line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split('\t').collect();
        if fields.len() < 7 {
            continue;
        }
        let name = fields[5].trim();
        let value = fields[6].trim();
        if !name.is_empty() {
            pairs.push(format!("{name}={value}"));
        }
    }
    if pairs.is_empty() {
        return Err(VerifyError::Response(
            "cookies.txt contained no cookie rows".to_string(),
        ));
    }
    let mut session = ImportedSession::default();
    session
        .headers
        .insert("Cookie".to_string(), pairs.join("; "));
    Ok(session)
}

/// Parse a raw header block copied from Chrome DevTools or Burp Repeater.
pub fn parse_header_block(text: &str) -> Result<ImportedSession, VerifyError> {
    let mut headers = BTreeMap::new();
    for line in text.lines() {
        let line = line.trim_end_matches('\r').trim();
        if line.is_empty() {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        // A request line (`GET /x HTTP/1.1`) is not a header, and `Host` is
        // derived from the replayed URL rather than copied from the capture.
        if name.eq_ignore_ascii_case("host") {
            continue;
        }
        if name.is_empty()
            || name.contains(' ')
            || !name
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_')
        {
            continue;
        }
        let value = value.trim();
        if value.is_empty() {
            continue;
        }
        headers.insert(name.to_string(), value.to_string());
    }
    if headers.is_empty() {
        return Err(VerifyError::Response(
            "header block contained no headers".to_string(),
        ));
    }
    Ok(ImportedSession {
        headers,
        values: BTreeMap::new(),
    })
}

/// Load whichever browser-captured session files the role configures.
pub fn load_role_session(config: &RoleConfig) -> Result<ImportedSession, VerifyError> {
    let mut session = ImportedSession::default();
    if let Some(path) = &config.playwright_state {
        let text = read_session_file(path)?;
        session.merge(parse_playwright_state(&text, config.token_key.as_deref())?);
    }
    if let Some(path) = &config.cookies_file {
        let text = read_session_file(path)?;
        session.merge(parse_netscape_cookies(&text)?);
    }
    if let Some(path) = &config.headers_file {
        let text = read_session_file(path)?;
        session.merge(parse_header_block(&text)?);
    }
    Ok(session)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_method_path_and_inline_json_body() {
        let template =
            RequestTemplate::from_location(r#"POST /api/Users/7?x=1 {"email":"a@example.test"}"#)
                .expect("template");
        assert_eq!(template.method, "POST");
        assert_eq!(template.path, "/api/Users/7?x=1");
        assert_eq!(template.body.as_ref().unwrap()["email"], "a@example.test");

        let absolute =
            RequestTemplate::from_location("https://h:3000/rest/basket/7?x=1").expect("url");
        assert_eq!(absolute.method, "GET");
        assert_eq!(absolute.path, "/rest/basket/7?x=1");
    }

    #[test]
    fn renders_placeholders_in_path_body_and_headers() {
        let template = RequestTemplate {
            method: "GET".to_string(),
            path: "/orders/{id}".to_string(),
            headers: [("Authorization".to_string(), "Bearer {token}".to_string())]
                .into_iter()
                .collect(),
            body: Some(serde_json::json!({ "owner": "{id}" })),
        };
        let values = [
            ("id".to_string(), "7".to_string()),
            ("token".to_string(), "abc".to_string()),
        ]
        .into_iter()
        .collect();

        let rendered = template.render(&values);
        assert_eq!(rendered.path, "/orders/7");
        assert_eq!(rendered.headers["Authorization"], "Bearer abc");
        assert_eq!(rendered.body.unwrap()["owner"], "7");
    }

    #[test]
    fn curl_masks_credentials() {
        let mut template = RequestTemplate::get("/api/Users");
        template
            .headers
            .insert("Authorization".to_string(), "Bearer abc".to_string());
        template
            .headers
            .insert("X-Trace".to_string(), "visible".to_string());
        let curl = template.to_curl("http://127.0.0.1:3000");
        assert!(curl.contains("X-Trace: visible"));
        assert!(!curl.contains("abc"));
        assert!(curl.contains("$AUTHORIZATION"));
    }

    #[tokio::test]
    async fn fetches_a_fresh_csrf_token_for_every_state_changing_replay() {
        use std::sync::Mutex;

        use axum::extract::State;
        use axum::http::{HeaderMap, StatusCode};
        use axum::routing::{get, post};
        use axum::Router;

        #[derive(Default)]
        struct Tokens {
            issued: Mutex<Vec<String>>,
        }

        async fn token(State(state): State<Arc<Tokens>>) -> axum::Json<Value> {
            let mut issued = state.issued.lock().unwrap();
            let token = format!("csrf-{}", issued.len() + 1);
            issued.push(token.clone());
            axum::Json(serde_json::json!({ "csrfToken": token }))
        }

        // Single-use tokens: a replay that reuses one is rejected, so the test
        // only passes when the token is re-fetched per request.
        async fn transfer(State(state): State<Arc<Tokens>>, headers: HeaderMap) -> StatusCode {
            let Some(token) = headers
                .get("x-csrf-token")
                .and_then(|value| value.to_str().ok())
            else {
                return StatusCode::FORBIDDEN;
            };
            let mut issued = state.issued.lock().unwrap();
            match issued.iter().position(|candidate| candidate == token) {
                Some(index) => {
                    issued.remove(index);
                    StatusCode::OK
                }
                None => StatusCode::FORBIDDEN,
            }
        }

        let state = Arc::new(Tokens::default());
        let router = Router::new()
            .route("/api/csrf-token", get(token))
            .route("/transfer", post(transfer))
            .with_state(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        let base = format!("http://{addr}");

        let role = RoleConfig {
            name: "user_a".to_string(),
            headers: [("Cookie".to_string(), "sid=abc".to_string())]
                .into_iter()
                .collect(),
            csrf: Some(harness_core::config::CsrfConfig {
                fetch_path: Some("/api/csrf-token".to_string()),
                extract: harness_core::config::CsrfExtractConfig {
                    json_pointer: Some("/csrfToken".to_string()),
                    ..Default::default()
                },
                inject: harness_core::config::CsrfInjectConfig {
                    header: Some("X-CSRF-Token".to_string()),
                    ..Default::default()
                },
            }),
            ..RoleConfig::default()
        };
        let auth = AuthContext::from_config(&AuthConfig { roles: vec![role] }).expect("auth");
        let client = http::client();
        let session = auth.live_role("user_a").await.expect("session");
        let template =
            RequestTemplate::from_location(r#"POST /transfer {"to":"b"}"#).expect("template");

        let first = auth
            .send(&client, &base, &template, &session, REQUEST_TIMEOUT)
            .await
            .expect("first replay");
        assert_eq!(first.status, 200, "fresh token must be accepted");

        // The token used above is spent; a second replay needs a new one.
        let second = auth
            .send(&client, &base, &template, &session, REQUEST_TIMEOUT)
            .await
            .expect("second replay");
        assert_eq!(second.status, 200, "a rotated token must be re-fetched");
    }

    #[tokio::test]
    async fn refreshes_an_expired_session_once_and_never_loops() {
        use std::sync::Mutex;

        use axum::extract::State;
        use axum::http::{HeaderMap, StatusCode};
        use axum::routing::{get, post};
        use axum::Router;

        struct Server {
            valid: Mutex<String>,
            logins: Mutex<u32>,
            always_denied: bool,
        }

        async fn login(State(server): State<Arc<Server>>) -> axum::Json<Value> {
            let mut logins = server.logins.lock().unwrap();
            *logins += 1;
            let token = format!("t{logins}");
            *server.valid.lock().unwrap() = token.clone();
            axum::Json(serde_json::json!({ "token": token }))
        }

        async fn me(State(server): State<Arc<Server>>, headers: HeaderMap) -> StatusCode {
            if server.always_denied {
                return StatusCode::UNAUTHORIZED;
            }
            let sent = headers
                .get("authorization")
                .and_then(|value| value.to_str().ok())
                .unwrap_or_default()
                .trim_start_matches("Bearer ")
                .to_string();
            if sent == *server.valid.lock().unwrap() {
                StatusCode::OK
            } else {
                StatusCode::UNAUTHORIZED
            }
        }

        async fn spawn(always_denied: bool) -> (String, Arc<Server>) {
            let server = Arc::new(Server {
                valid: Mutex::new(String::new()),
                logins: Mutex::new(0),
                always_denied,
            });
            let router = Router::new()
                .route("/login", post(login))
                .route("/me", get(me))
                .with_state(Arc::clone(&server));
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                axum::serve(listener, router).await.unwrap();
            });
            (format!("http://{addr}"), server)
        }

        let role = RoleConfig {
            name: "user_a".to_string(),
            headers: [("Authorization".to_string(), "Bearer {token}".to_string())]
                .into_iter()
                .collect(),
            login: vec![harness_core::config::LoginStepConfig {
                method: "POST".to_string(),
                path: "/login".to_string(),
                body: Some(serde_json::json!({})),
                ..Default::default()
            }],
            capture: vec![harness_core::config::CaptureConfig {
                name: "token".to_string(),
                pointer: "/token".to_string(),
                header: None,
            }],
            ..RoleConfig::default()
        };
        let config = AuthConfig { roles: vec![role] };
        let client = http::client();
        let template = RequestTemplate::get("/me");

        // Expiry: a 401 triggers one re-login and the retry succeeds.
        let (base, server) = spawn(false).await;
        let auth = AuthContext::from_config(&config)
            .expect("auth")
            .authenticate(&client, &base)
            .await
            .expect("login");
        *server.valid.lock().unwrap() = "rotated-away".to_string();
        let session = auth.live_role("user_a").await.expect("session");
        let probe = auth
            .send(&client, &base, &template, &session, REQUEST_TIMEOUT)
            .await
            .expect("replay");
        assert_eq!(probe.status, 200, "refresh must retry the request once");
        assert_eq!(
            *server.logins.lock().unwrap(),
            2,
            "initial login + one refresh"
        );

        // Permanently invalid credentials: one refresh attempt, no loop.
        let (base, server) = spawn(true).await;
        let auth = AuthContext::from_config(&config)
            .expect("auth")
            .authenticate(&client, &base)
            .await
            .expect("login");
        let session = auth.live_role("user_a").await.expect("session");
        let probe = auth
            .send(&client, &base, &template, &session, REQUEST_TIMEOUT)
            .await
            .expect("replay");
        assert_eq!(probe.status, 401);
        assert_eq!(
            *server.logins.lock().unwrap(),
            2,
            "a second 401 must not trigger another login"
        );
    }

    #[test]
    fn parses_playwright_state_cookies_and_bearer_token() {
        let state = r#"{
            "cookies": [
                {"name":"sid","value":"s3cr3t","domain":".example.test","path":"/"},
                {"name":"theme","value":"dark","domain":"app.example.test","path":"/"}
            ],
            "origins": [{
                "origin": "https://app.example.test",
                "localStorage": [
                    {"name":"prefs","value":"{}"},
                    {"name":"access_token","value":"eyJhbGciOi.payload.sig"}
                ]
            }]
        }"#;
        let session = parse_playwright_state(state, None).expect("storageState");
        assert_eq!(
            session.headers["Cookie"], "sid=s3cr3t; theme=dark",
            "cookies are joined into one header"
        );
        assert_eq!(
            session.headers["Authorization"],
            "Bearer eyJhbGciOi.payload.sig"
        );
        assert_eq!(session.values["token_key"], "access_token");

        // An explicit token key overrides the conventional names.
        let custom = r#"{"cookies":[],"origins":[{"origin":"https://x","localStorage":
            [{"name":"session_jwt","value":"abc"},{"name":"token","value":"ignored"}]}]}"#;
        let session = parse_playwright_state(custom, Some("session_jwt")).expect("token key");
        assert_eq!(session.headers["Authorization"], "Bearer abc");

        assert!(parse_playwright_state(r#"{"cookies":[],"origins":[]}"#, None).is_err());
        assert!(parse_playwright_state("not json", None).is_err());
    }

    #[test]
    fn parses_netscape_cookie_files() {
        let file = "# Netscape HTTP Cookie File\n\
#HttpOnly_.example.test\tTRUE\t/\tTRUE\t0\tsid\tabc123\n\
.example.test\tTRUE\t/\tFALSE\t0\tlang\ten\n";
        let session = parse_netscape_cookies(file).expect("cookies.txt");
        assert_eq!(session.headers["Cookie"], "sid=abc123; lang=en");
        assert!(parse_netscape_cookies("# only a comment\n").is_err());
    }

    #[test]
    fn parses_raw_devtools_header_blocks() {
        let block = "GET /admin HTTP/1.1\n\
Host: app.example.test\n\
Authorization: Bearer tok_123\n\
Cookie: sid=abc; csrftoken=z\n\
X-Api-Key: key-9\n";
        let session = parse_header_block(block).expect("headers");
        assert_eq!(session.headers["Authorization"], "Bearer tok_123");
        assert_eq!(session.headers["Cookie"], "sid=abc; csrftoken=z");
        assert_eq!(session.headers["X-Api-Key"], "key-9");
        assert!(!session.headers.contains_key("Host"));
        assert!(!session.headers.keys().any(|name| name.contains(' ')));
        assert!(parse_header_block("\n\n").is_err());
    }

    #[test]
    fn identity_values_exclude_credentials() {
        let role = Role {
            name: "user_a".to_string(),
            headers: BTreeMap::new(),
            values: [
                ("token".to_string(), "secret".to_string()),
                ("uid".to_string(), "3".to_string()),
                ("email".to_string(), "a@example.test".to_string()),
            ]
            .into_iter()
            .collect(),
        };
        let values = role.identity_values();
        assert!(values.contains(&"3".to_string()));
        assert!(values.contains(&"a@example.test".to_string()));
        assert!(!values.contains(&"secret".to_string()));
    }
}
