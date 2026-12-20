use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use regex::Regex;
use serde_json::Value;
use tokio::sync::RwLock;
use uuid::Uuid;

use harness_core::config::{AuthConfig, PacingConfig, RoleConfig};
use harness_core::scope::{guard_in, HostRateLimiter, Scope, SideEffectPolicy};

use crate::error::AuthError;
use crate::http::{self, Probe};
pub use crate::session_import::{
    load_role_session, parse_header_block, parse_netscape_cookies, parse_playwright_state,
    ImportedSession,
};

pub const ANON: &str = "anon";
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_SNIPPET: usize = 240;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestTemplate {
    pub method: String,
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

    pub fn from_location(location: &str) -> Result<Self, AuthError> {
        let location = location.trim();
        if location.is_empty() {
            return Err(AuthError::Response(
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

    pub fn render(&self, values: &BTreeMap<String, String>) -> Self {
        let mut rendered = self.clone();
        rendered.path = substitute(&self.path, values);
        for value in rendered.headers.values_mut() {
            *value = substitute(value, values);
        }
        rendered.body = self.body.as_ref().map(|body| render_json(body, values));
        rendered
    }

    pub fn with_role_headers(&self, role: &Role) -> Self {
        let mut merged = self.clone();
        for (name, value) in &role.headers {
            merged.headers.insert(name.clone(), value.clone());
        }
        merged
    }

    pub fn to_curl(&self, base_url: &str) -> String {
        let url = if self.path.starts_with("http://") || self.path.starts_with("https://") {
            self.path.clone()
        } else {
            format!("{}{}", base_url.trim_end_matches('/'), self.path)
        };
        let mut out = format!("curl -i -sS -X {} '{}'", self.method, shell_quote(&url));
        for (name, value) in &self.headers {
            let shown = if is_secret_header(name) || looks_secret(value) {
                format!("${}", sanitize_env(name))
            } else {
                shell_quote(value)
            };
            out.push_str(&format!(" -H '{}: {}'", name, shown));
        }
        if let Some(body) = &self.body {
            if self.is_form_encoded() {
                out.push_str(&format!(" --data '{}'", shell_quote(&form_body(body))));
            } else {
                out.push_str(&format!(
                    " -H 'Content-Type: application/json' --data '{}'",
                    shell_quote(&body.to_string())
                ));
            }
        }
        out
    }

    fn is_form_encoded(&self) -> bool {
        self.headers.iter().any(|(name, value)| {
            name.eq_ignore_ascii_case("content-type")
                && value
                    .to_ascii_lowercase()
                    .contains("application/x-www-form-urlencoded")
        })
    }

    pub fn is_state_changing(&self) -> bool {
        matches!(
            self.method.to_ascii_uppercase().as_str(),
            "POST" | "PUT" | "PATCH" | "DELETE"
        )
    }
}

fn shell_quote(value: &str) -> String {
    value.replace('\'', "'\\''")
}

fn form_body(body: &Value) -> String {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    if let Value::Object(map) = body {
        for (key, value) in map {
            let text = match value {
                Value::String(text) => text.clone(),
                other => other.to_string(),
            };
            serializer.append_pair(key, &text);
        }
    }
    serializer.finish()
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

pub fn path_of(location: &str) -> Result<String, AuthError> {
    if location.starts_with('/') {
        return Ok(location.to_string());
    }

    let url = url::Url::parse(location).map_err(|err| {
        AuthError::Response(format!("candidate location is not a URL or path: {err}"))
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
        let double = after.starts_with('{');
        let body = if double { &after[1..] } else { after };
        let close = if double { "}}" } else { "}" };
        let Some(end) = body.find(close) else {
            out.push_str(&rest[start..]);
            return out;
        };
        let key = &body[..end];
        match values.get(key) {
            Some(value) => out.push_str(value),
            None => {
                out.push('{');
                if double {
                    out.push('{');
                }
                out.push_str(key);
                out.push('}');
                if double {
                    out.push('}');
                }
            }
        }
        rest = &body[end + close.len()..];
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

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Role {
    pub name: String,
    pub headers: BTreeMap<String, String>,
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

    pub fn named(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }

    pub fn with_value(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.values.insert(name.into(), value.into());
        self
    }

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

    pub fn preferred_numeric_value(&self, path: &str) -> Option<String> {
        let lower = path.to_ascii_lowercase();
        let mut fallback: Option<(u128, String)> = None;
        for (name, value) in &self.values {
            if is_secret_name(name) || !value.chars().all(|ch| ch.is_ascii_digit()) {
                continue;
            }
            let name = name.to_ascii_lowercase();
            if name.len() > 2 && lower.contains(&name) {
                return Some(value.clone());
            }
            if let Ok(number) = value.parse::<u128>() {
                let replace = fallback
                    .as_ref()
                    .map(|(best, _)| number > *best)
                    .unwrap_or(true);
                if replace {
                    fallback = Some((number, value.clone()));
                }
            }
        }
        fallback.map(|(_, value)| value)
    }
}

fn expire_jwt(token: &str) -> Option<String> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;

    let mut parts = token.split('.');
    let header = parts.next()?;
    let payload = parts.next()?;
    let signature = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let decoded = URL_SAFE_NO_PAD.decode(payload).ok()?;
    let mut value: Value = serde_json::from_slice(&decoded).ok()?;
    let object = value.as_object_mut()?;
    let past = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_secs()
        .saturating_sub(3600);
    object.insert("exp".to_string(), Value::from(past));
    let encoded = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&value).ok()?);
    Some(format!("{header}.{encoded}.{signature}"))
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

#[derive(Debug, Clone, Default)]
struct RoleRegex {
    expired: Option<Regex>,
    csrf: Option<Regex>,
}

#[derive(Debug, Clone)]
struct SessionEntry {
    role: Role,
    generation: u64,
}

#[derive(Debug, Clone)]
pub struct AuthContext {
    pub roles: BTreeMap<String, Role>,
    pub configured: bool,
    pub config: AuthConfig,
    sessions: Arc<RwLock<BTreeMap<String, SessionEntry>>>,
    rate: Option<Arc<HostRateLimiter>>,
    side_effects: SideEffectPolicy,
    regexes: BTreeMap<String, RoleRegex>,
}

impl Default for AuthContext {
    fn default() -> Self {
        Self {
            roles: BTreeMap::new(),
            configured: false,
            config: AuthConfig::default(),
            sessions: Arc::new(RwLock::new(BTreeMap::new())),
            rate: None,
            side_effects: SideEffectPolicy::default(),
            regexes: BTreeMap::new(),
        }
    }
}

impl AuthContext {
    pub fn from_config(config: &AuthConfig) -> Result<Self, AuthError> {
        let mut roles = BTreeMap::new();
        let mut sessions = BTreeMap::new();
        let mut regexes = BTreeMap::new();
        for role in &config.roles {
            regexes.insert(
                role.name.clone(),
                RoleRegex {
                    expired: role
                        .expired_regex
                        .as_deref()
                        .and_then(|pattern| Regex::new(pattern).ok()),
                    csrf: role
                        .csrf
                        .as_ref()
                        .and_then(|csrf| csrf.extract.regex.as_deref())
                        .and_then(|pattern| Regex::new(pattern).ok()),
                },
            );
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
            side_effects: SideEffectPolicy::default(),
            regexes,
        })
    }

    pub fn with_rate_limit(mut self, per_second: Option<f64>) -> Self {
        self.rate = Some(Arc::new(HostRateLimiter::new(per_second)));
        self
    }

    pub fn with_pacing(mut self, pacing: &PacingConfig, fallback_rps: Option<f64>) -> Self {
        let rate = pacing.rate_per_second(fallback_rps);
        self.rate = Some(Arc::new(HostRateLimiter::new(rate).with_pacing_limits(
            pacing.max_concurrent_per_host,
            pacing.max_consecutive_auth_failures,
            pacing.max_campaign_requests,
        )));
        self
    }

    pub fn with_side_effects(mut self, side_effects: SideEffectPolicy) -> Self {
        self.side_effects = side_effects;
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

    pub fn expired_role(&self) -> Option<Role> {
        if let Some(token) = self.config.expired_jwt.as_deref() {
            let value = token.trim();
            if value.is_empty() {
                return None;
            }
            let header = if value.to_ascii_lowercase().starts_with("bearer ") {
                value.to_string()
            } else {
                format!("Bearer {value}")
            };
            return Some(Self::expired_role_from_header(&header));
        }
        self.roles
            .values()
            .flat_map(|role| role.headers.values())
            .find_map(|value| Self::expire_bearer(value))
            .map(|token| Self::expired_role_from_header(&format!("Bearer {token}")))
    }

    fn expired_role_from_header(header: &str) -> Role {
        Role::anon()
            .with_header("Authorization", header.to_string())
            .named("expired_jwt")
    }

    fn expire_bearer(value: &str) -> Option<String> {
        let token = value.trim().strip_prefix("Bearer ")?;
        expire_jwt(token)
    }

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

    pub async fn authenticate(
        &self,
        client: &reqwest::Client,
        base_url: &str,
    ) -> Result<Self, AuthError> {
        let base = base_url.trim_end_matches('/');
        let mut resolved = Self {
            roles: BTreeMap::new(),
            configured: self.configured,
            config: self.config.clone(),
            sessions: Arc::new(RwLock::new(BTreeMap::new())),
            rate: self.rate.clone(),
            side_effects: self.side_effects.clone(),
            regexes: self.regexes.clone(),
        };

        let mut sessions = BTreeMap::new();
        for role in &self.config.roles {
            let role_key = format!("{base}|{}", role.name);
            let role = match login_role(client, base, role, self.rate.as_deref(), &role_key).await {
                Ok(role) => {
                    if let Some(rate) = &self.rate {
                        rate.record_circuit_success(&role_key);
                    }
                    role
                }
                Err(err) => {
                    if let Some(rate) = &self.rate {
                        rate.record_failure(&role_key);
                    }
                    return Err(err);
                }
            };
            sessions.insert(
                role.name.clone(),
                SessionEntry {
                    role: role.clone(),
                    generation: 0,
                },
            );
            resolved.roles.insert(role.name.clone(), role);
        }
        for (name, role) in &self.roles {
            resolved
                .roles
                .entry(name.clone())
                .or_insert_with(|| role.clone());
        }
        resolved.sessions = Arc::new(RwLock::new(sessions));
        Ok(resolved)
    }

    pub async fn send_named(
        &self,
        client: &reqwest::Client,
        base_url: &str,
        template: &RequestTemplate,
        role_name: &str,
        timeout: Duration,
    ) -> Result<Probe, AuthError> {
        let role = if role_name == ANON {
            Role::anon()
        } else {
            self.live_role(role_name).await.ok_or_else(|| {
                AuthError::Response(format!(
                    "role '{role_name}' is not configured in verify.auth.roles"
                ))
            })?
        };
        self.send(client, base_url, template, &role, timeout).await
    }

    pub async fn send_chain_step(
        &self,
        client: &reqwest::Client,
        base_url: &str,
        template: &RequestTemplate,
        role_name: &str,
        scope: Option<&Scope>,
        timeout: Duration,
    ) -> Result<Probe, AuthError> {
        let url = if template.path.starts_with("http://") || template.path.starts_with("https://") {
            template.path.clone()
        } else {
            format!("{}{}", base_url.trim_end_matches('/'), template.path)
        };
        if let Some(scope) = scope {
            guard_in(&url, scope).map_err(|err| {
                AuthError::Response(format!("chain step blocked by scope: {err}"))
            })?;
        }
        self.send_named(client, base_url, template, role_name, timeout)
            .await
    }

    fn request_url(base_url: &str, template: &RequestTemplate) -> String {
        if template.path.starts_with("http://") || template.path.starts_with("https://") {
            template.path.clone()
        } else {
            format!("{}{}", base_url.trim_end_matches('/'), template.path)
        }
    }

    fn check_side_effects(
        &self,
        base_url: &str,
        template: &RequestTemplate,
    ) -> Result<(), AuthError> {
        let url = Self::request_url(base_url, template);
        self.side_effects
            .check(&template.method, &url, template.body.as_ref())
            .map_err(AuthError::Response)
    }

    pub async fn send(
        &self,
        client: &reqwest::Client,
        base_url: &str,
        template: &RequestTemplate,
        role: &Role,
        timeout: Duration,
    ) -> Result<Probe, AuthError> {
        self.check_side_effects(base_url, template)?;
        let mut session = match self.live_role(&role.name).await {
            Some(live) => live,
            None => role.clone(),
        };
        let mut generation = self.generation(&session.name).await;
        let mut refreshed = false;
        let role_key = format!("{base_url}|{}", session.name);

        loop {
            if let Some(rate) = &self.rate {
                rate.circuit_allows(&role_key)
                    .map_err(AuthError::Response)?;
            }
            let prepared = self
                .prepare_csrf(client, base_url, template, &session)
                .await?;
            let _permit = match &self.rate {
                Some(rate) => Some(
                    rate.acquire_permit(base_url)
                        .await
                        .map_err(AuthError::Response)?,
                ),
                None => None,
            };
            let probe = http::send(client, base_url, &prepared, &session, timeout).await?;
            let expired = self.is_expired(&probe, &session.name);
            if let Some(rate) = &self.rate {
                if probe.is_throttled() {
                    rate.record_throttle(base_url, probe.retry_after());
                    rate.record_failure(&role_key);
                } else if probe.status == 423 {
                    rate.record_failure(&role_key);
                } else if !expired {
                    rate.record_success(base_url);
                    rate.record_circuit_success(&role_key);
                }
            }

            if refreshed || !expired {
                return Ok(probe);
            }
            let Some(config) = self.role_config(&session.name) else {
                return Ok(probe);
            };
            if config.login.is_empty() {
                return Ok(probe);
            }

            if let Err(err) = self.refresh(client, base_url, config, generation).await {
                if let Some(rate) = &self.rate {
                    rate.record_failure(&role_key);
                }
                return Err(err);
            }
            if let Some(rate) = &self.rate {
                rate.record_circuit_success(&role_key);
            }
            refreshed = true;
            generation = self.generation(&session.name).await;
            session = self.live_role(&session.name).await.unwrap_or(session);
        }
    }

    pub async fn send_multipart(
        &self,
        client: &reqwest::Client,
        base_url: &str,
        template: &RequestTemplate,
        role: &Role,
        fields: &BTreeMap<String, String>,
        timeout: Duration,
    ) -> Result<Probe, AuthError> {
        self.check_side_effects(base_url, template)?;
        let mut session = match self.live_role(&role.name).await {
            Some(live) => live,
            None => role.clone(),
        };
        let mut generation = self.generation(&session.name).await;
        let mut refreshed = false;
        let role_key = format!("{base_url}|{}", session.name);

        loop {
            if let Some(rate) = &self.rate {
                rate.circuit_allows(&role_key)
                    .map_err(AuthError::Response)?;
            }
            let prepared = self
                .prepare_csrf(client, base_url, template, &session)
                .await?;
            let mut merged = fields.clone();
            if let Some(Value::Object(body)) = &prepared.body {
                for (name, value) in body {
                    merged.entry(name.clone()).or_insert_with(|| match value {
                        Value::String(text) => text.clone(),
                        other => other.to_string(),
                    });
                }
            }
            let _permit = match &self.rate {
                Some(rate) => Some(
                    rate.acquire_permit(base_url)
                        .await
                        .map_err(AuthError::Response)?,
                ),
                None => None,
            };
            let probe =
                http::send_multipart(client, base_url, &prepared, &session, &merged, timeout)
                    .await?;
            let expired = self.is_expired(&probe, &session.name);
            if let Some(rate) = &self.rate {
                if probe.is_throttled() {
                    rate.record_throttle(base_url, probe.retry_after());
                    rate.record_failure(&role_key);
                } else if probe.status == 423 {
                    rate.record_failure(&role_key);
                } else if !expired {
                    rate.record_success(base_url);
                    rate.record_circuit_success(&role_key);
                }
            }

            if refreshed || !expired {
                return Ok(probe);
            }
            let Some(config) = self.role_config(&session.name) else {
                return Ok(probe);
            };
            if config.login.is_empty() {
                return Ok(probe);
            }

            if let Err(err) = self.refresh(client, base_url, config, generation).await {
                if let Some(rate) = &self.rate {
                    rate.record_failure(&role_key);
                }
                return Err(err);
            }
            if let Some(rate) = &self.rate {
                rate.record_circuit_success(&role_key);
            }
            refreshed = true;
            generation = self.generation(&session.name).await;
            session = self.live_role(&session.name).await.unwrap_or(session);
        }
    }

    fn is_expired(&self, probe: &Probe, role_name: &str) -> bool {
        if probe.status == 401 {
            return true;
        }
        self.regexes
            .get(role_name)
            .and_then(|regex| regex.expired.as_ref())
            .map(|regex| regex.is_match(&probe.text))
            .unwrap_or(false)
    }

    async fn prepare_csrf(
        &self,
        client: &reqwest::Client,
        base_url: &str,
        template: &RequestTemplate,
        session: &Role,
    ) -> Result<RequestTemplate, AuthError> {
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
            return Err(AuthError::Response(format!(
                "CSRF token fetch {} returned HTTP {}",
                fetch.path, probe.status
            )));
        }
        let compiled = self
            .regexes
            .get(&session.name)
            .and_then(|r| r.csrf.as_ref());
        let token = extract_csrf_token(&probe, &csrf.extract, compiled)?;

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

    async fn refresh(
        &self,
        client: &reqwest::Client,
        base_url: &str,
        config: &RoleConfig,
        seen: u64,
    ) -> Result<(), AuthError> {
        let mut sessions = self.sessions.write().await;
        if let Some(entry) = sessions.get(&config.name) {
            if entry.generation != seen {
                return Ok(());
            }
        }
        let base = base_url.trim_end_matches('/');
        let role_key = format!("{base}|{}", config.name);
        let role = login_role(client, base, config, self.rate.as_deref(), &role_key).await?;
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
    compiled: Option<&Regex>,
) -> Result<String, AuthError> {
    if let Some(pointer) = &extract.json_pointer {
        return probe
            .body
            .pointer(pointer)
            .map(scalar)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                AuthError::Response(format!(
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
                AuthError::Response(format!(
                    "CSRF header '{header}' is absent from the fetch response"
                ))
            });
    }
    if let Some(pattern) = &extract.regex {
        let compiled = compiled.ok_or_else(|| {
            AuthError::Response(format!("invalid csrf.extract.regex '{pattern}'"))
        })?;
        let token = compiled
            .captures(&probe.text)
            .and_then(|captures| captures.get(1).or_else(|| captures.get(0)))
            .map(|matched| matched.as_str().to_string());
        return token.filter(|value| !value.is_empty()).ok_or_else(|| {
            AuthError::Response(format!(
                "CSRF regex '{pattern}' did not match the fetch response"
            ))
        });
    }
    Err(AuthError::Response(
        "csrf.extract needs json_pointer, header or regex".to_string(),
    ))
}

fn initial_headers(config: &RoleConfig) -> Result<BTreeMap<String, String>, AuthError> {
    let mut headers = load_role_session(config)?.headers;
    headers.extend(config.headers.clone());
    Ok(headers)
}

async fn login_role(
    client: &reqwest::Client,
    base: &str,
    config: &RoleConfig,
    rate: Option<&HostRateLimiter>,
    role_key: &str,
) -> Result<Role, AuthError> {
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

        let _ = reqwest::Method::from_bytes(template.method.as_bytes()).map_err(|_| {
            AuthError::Response(format!("unsupported login method '{}'", template.method))
        })?;
        if let Some(rate) = rate {
            rate.circuit_allows(role_key).map_err(AuthError::Response)?;
        }
        let _permit = match rate {
            Some(rate) => Some(
                rate.acquire_permit(base)
                    .await
                    .map_err(AuthError::Response)?,
            ),
            None => None,
        };
        let probe = http::send(client, base, &template, &Role::anon(), REQUEST_TIMEOUT)
            .await
            .map_err(|err| match err {
                AuthError::Tarpit(reason) => AuthError::Tarpit(format!(
                    "login step {} {}: {reason}",
                    template.method, template.path
                )),
                AuthError::Response(message) => {
                    AuthError::Response(format!("login request failed: {message}"))
                }
            })?;
        let status = probe.status;
        let headers = probe.headers.clone();
        let body = probe.body.clone();
        if matches!(status, 429 | 503) {
            if let Some(rate) = rate {
                let retry_after = headers
                    .get("retry-after")
                    .and_then(|value| value.trim().parse::<u64>().ok())
                    .map(Duration::from_secs);
                rate.record_throttle(base, retry_after);
            }
        }
        if !(200..300).contains(&status) {
            return Err(AuthError::Response(format!(
                "login step {} {} for role '{}' returned HTTP {}: {}",
                template.method,
                template.path,
                config.name,
                status,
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
                .and_then(|headers| headers.get(&header.to_ascii_lowercase()))
                .cloned(),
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
    fn renders_double_brace_placeholders_in_path_query_headers_and_body() {
        let template = RequestTemplate {
            method: "POST".to_string(),
            path: "/api/notes/{{note_id}}?owner={{uid}}".to_string(),
            headers: [("X-Trace".to_string(), "note-{{note_id}}".to_string())]
                .into_iter()
                .collect(),
            body: Some(serde_json::json!({ "note": "{{note_id}}", "owner": "{uid}" })),
        };
        let values = [
            ("note_id".to_string(), "n-1".to_string()),
            ("uid".to_string(), "22".to_string()),
        ]
        .into_iter()
        .collect();

        let rendered = template.render(&values);
        assert_eq!(rendered.path, "/api/notes/n-1?owner=22");
        assert_eq!(rendered.headers["X-Trace"], "note-n-1");
        assert_eq!(rendered.body.unwrap()["note"], "n-1");
    }

    #[tokio::test]
    async fn form_encoded_bodies_are_serialized_for_login_and_replay() {
        use std::sync::Mutex;

        use axum::extract::State;
        use axum::routing::post;
        use axum::Router;

        #[derive(Default)]
        struct Seen {
            login: Mutex<String>,
            replay: Mutex<String>,
        }

        async fn login(State(seen): State<Arc<Seen>>, body: String) -> axum::Json<Value> {
            *seen.login.lock().unwrap() = body;
            axum::Json(serde_json::json!({ "token": "t1" }))
        }

        async fn replay(State(seen): State<Arc<Seen>>, body: String) -> axum::Json<Value> {
            *seen.replay.lock().unwrap() = body;
            axum::Json(serde_json::json!({ "ok": true }))
        }

        let seen = Arc::new(Seen::default());
        let app = Router::new()
            .route("/login", post(login))
            .route("/replay", post(replay))
            .with_state(Arc::clone(&seen));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let base = format!("http://{addr}");

        let role = RoleConfig {
            name: "user_a".to_string(),
            login: vec![harness_core::config::LoginStepConfig {
                method: "POST".to_string(),
                path: "/login".to_string(),
                headers: [(
                    "Content-Type".to_string(),
                    "application/x-www-form-urlencoded".to_string(),
                )]
                .into_iter()
                .collect(),
                body: Some(serde_json::json!({"username": "u", "password": "p"})),
                ..Default::default()
            }],
            capture: vec![harness_core::config::CaptureConfig {
                name: "token".to_string(),
                pointer: "/token".to_string(),
                header: None,
            }],
            ..RoleConfig::default()
        };
        let client = http::client();
        let auth = AuthContext::from_config(&AuthConfig {
            roles: vec![role],
            ..AuthConfig::default()
        })
        .expect("auth")
        .authenticate(&client, &base)
        .await
        .expect("login");
        let login_body = seen.login.lock().unwrap().clone();
        assert!(login_body.contains("username=u"), "got {login_body}");
        assert!(login_body.contains("password=p"), "got {login_body}");

        let session = auth.live_role("user_a").await.expect("session");
        let mut template =
            RequestTemplate::from_location(r#"POST /replay {"a":"1","b":"2"}"#).expect("template");
        template.headers.insert(
            "Content-Type".to_string(),
            "application/x-www-form-urlencoded".to_string(),
        );
        let probe = auth
            .send(&client, &base, &template, &session, REQUEST_TIMEOUT)
            .await
            .expect("replay");
        assert_eq!(probe.status, 200);
        let replay_body = seen.replay.lock().unwrap().clone();
        assert!(replay_body.contains("a=1"), "got {replay_body}");
        assert!(replay_body.contains("b=2"), "got {replay_body}");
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
        let auth = AuthContext::from_config(&AuthConfig {
            roles: vec![role],
            ..AuthConfig::default()
        })
        .expect("auth");
        let client = http::client();
        let session = auth.live_role("user_a").await.expect("session");
        let template =
            RequestTemplate::from_location(r#"POST /transfer {"to":"b"}"#).expect("template");

        let first = auth
            .send(&client, &base, &template, &session, REQUEST_TIMEOUT)
            .await
            .expect("first replay");
        assert_eq!(first.status, 200, "fresh token must be accepted");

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
        let config = AuthConfig {
            roles: vec![role],
            ..AuthConfig::default()
        };
        let client = http::client();
        let template = RequestTemplate::get("/me");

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
