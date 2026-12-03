//! Generic authentication context and request templates.
//!
//! Nothing here knows about a particular application. Roles come from
//! `engagement.toml`: either static headers, or a replayable login flow whose
//! responses are captured into `{placeholders}`. Verifiers replay full request
//! templates (method, path, query, headers, JSON body) as each named role.

use std::collections::BTreeMap;
use std::time::Duration;

use serde_json::Value;
use uuid::Uuid;

use harness_core::config::{AuthConfig, RoleConfig};

use crate::error::VerifyError;

pub const ANON: &str = "anon";
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_SNIPPET: usize = 240;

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

/// Named roles resolved for one verification run.
#[derive(Debug, Clone, Default)]
pub struct AuthContext {
    pub roles: BTreeMap<String, Role>,
    pub configured: bool,
    /// Login steps and static headers, kept so a verifier can authenticate a
    /// fresh target itself.
    pub config: AuthConfig,
}

impl AuthContext {
    pub fn from_config(config: &AuthConfig) -> Self {
        let mut roles = BTreeMap::new();
        for role in &config.roles {
            let resolved = Role {
                name: role.name.clone(),
                headers: role.headers.clone(),
                values: BTreeMap::new(),
            };
            roles.insert(role.name.clone(), resolved);
        }
        Self {
            configured: !roles.is_empty(),
            roles,
            config: config.clone(),
        }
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
        };

        for role in &self.config.roles {
            let role = login_role(client, base, role).await?;
            resolved.roles.insert(role.name.clone(), role);
        }
        Ok(resolved)
    }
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

    let mut headers = BTreeMap::new();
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
