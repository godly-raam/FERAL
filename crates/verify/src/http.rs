//! Shared HTTP plumbing for verifiers.
//!
//! Every client is built with `redirect::Policy::none()`. A `301/302/307` to
//! `/login` is an authentication boundary, and following it would turn a denied
//! request into a signed-out `200 OK` page — the classic false positive this
//! harness must not produce.

use std::collections::BTreeMap;
use std::time::Duration;

use serde_json::Value;

use crate::auth::{RequestTemplate, Role, REQUEST_TIMEOUT};
use crate::error::VerifyError;

const MAX_BODY_CHARS: usize = 64 * 1024;

pub fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(REQUEST_TIMEOUT)
        .build()
        .unwrap_or_else(|_| reqwest::Client::new())
}

#[derive(Debug, Clone)]
pub struct Probe {
    pub status: u16,
    pub location: Option<String>,
    /// Response headers keyed by lowercase name, for CSRF token carriage.
    pub headers: BTreeMap<String, String>,
    pub body: Value,
    pub text: String,
    /// Number of bytes the target returned, for body-size controls.
    pub bytes: usize,
}

impl Probe {
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }

    pub fn is_denial(&self) -> bool {
        matches!(self.status, 401 | 403 | 407)
    }

    /// A redirect counts as a boundary when it points at a login/SSO page.
    pub fn is_login_redirect(&self) -> bool {
        matches!(self.status, 301 | 302 | 303 | 307 | 308)
            && self
                .location
                .as_deref()
                .map(|location| {
                    let lower = location.to_ascii_lowercase();
                    lower.contains("login")
                        || lower.contains("signin")
                        || lower.contains("sign-in")
                        || lower.contains("sso")
                        || lower.contains("auth")
                })
                .unwrap_or(false)
    }

    /// Denied either explicitly or by an authentication redirect.
    pub fn is_denied(&self) -> bool {
        self.is_denial() || self.is_login_redirect()
    }

    pub fn is_empty(&self) -> bool {
        !self.is_success()
            || self.body.is_null()
            || self.body == Value::Array(Vec::new())
            || self
                .body
                .as_object()
                .map(serde_json::Map::is_empty)
                .unwrap_or(false)
            || self.bytes == 0
    }
}

/// Send one templated request as `role`.
pub async fn send(
    client: &reqwest::Client,
    base_url: &str,
    template: &RequestTemplate,
    role: &Role,
    timeout: Duration,
) -> Result<Probe, VerifyError> {
    let url = if template.path.starts_with("http://") || template.path.starts_with("https://") {
        template.path.clone()
    } else {
        format!("{}{}", base_url.trim_end_matches('/'), template.path)
    };
    let method = reqwest::Method::from_bytes(template.method.as_bytes()).map_err(|_| {
        VerifyError::Response(format!("unsupported HTTP method '{}'", template.method))
    })?;

    let mut request = client.request(method, url).timeout(timeout);
    for (name, value) in &role.headers {
        request = request.header(name, value);
    }
    for (name, value) in &template.headers {
        request = request.header(name, value);
    }
    if let Some(body) = &template.body {
        request = request.json(body);
    }

    let response = request
        .send()
        .await
        .map_err(|err| VerifyError::Response(format!("request failed: {err}")))?;
    let status = response.status().as_u16();
    let location = response
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    let headers: BTreeMap<String, String> = response
        .headers()
        .iter()
        .filter_map(|(name, value)| {
            value
                .to_str()
                .ok()
                .map(|value| (name.as_str().to_ascii_lowercase(), value.to_string()))
        })
        .collect();
    let text: String = response
        .text()
        .await
        .map_err(|err| VerifyError::Response(format!("cannot read response: {err}")))?
        .chars()
        .take(MAX_BODY_CHARS)
        .collect();
    let body = serde_json::from_str(&text).unwrap_or(Value::Null);

    Ok(Probe {
        status,
        location,
        headers,
        body,
        bytes: text.len(),
        text,
    })
}

/// A path that names a concrete object, so controls can swap the identifier.
pub fn with_last_identifier(path: &str, replacement: &str) -> Option<String> {
    let (route, query) = match path.split_once('?') {
        Some((route, query)) => (route, Some(query)),
        None => (path, None),
    };
    let mut segments: Vec<String> = route.split('/').map(str::to_string).collect();
    let index = segments.iter().rposition(|segment| {
        !segment.is_empty() && segment.chars().all(|ch| ch.is_ascii_digit())
    })?;
    segments[index] = replacement.to_string();
    let mut out = segments.join("/");
    if let Some(query) = query {
        out.push('?');
        out.push_str(query);
    }
    Some(out)
}

/// A near-certainly-missing identifier derived from a real one.
pub fn missing_identifier(value: &str) -> Option<String> {
    if !value.chars().all(|ch| ch.is_ascii_digit()) {
        return None;
    }
    value
        .parse::<u64>()
        .ok()
        .map(|number| (number + 100_000).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn login_redirects_and_statuses_are_denials() {
        let redirect = Probe {
            status: 302,
            location: Some("/login?next=/api/Users".to_string()),
            headers: BTreeMap::new(),
            body: Value::Null,
            text: String::new(),
            bytes: 0,
        };
        assert!(redirect.is_denied());
        assert!(!redirect.is_success());

        let forbidden = Probe {
            status: 403,
            location: None,
            headers: BTreeMap::new(),
            body: Value::Null,
            text: String::new(),
            bytes: 0,
        };
        assert!(forbidden.is_denied());
    }

    #[test]
    fn swaps_and_misses_the_last_identifier() {
        assert_eq!(
            with_last_identifier("/rest/basket/7", "9").as_deref(),
            Some("/rest/basket/9")
        );
        assert_eq!(
            with_last_identifier("/api/Users/7?x=1", "9").as_deref(),
            Some("/api/Users/9?x=1")
        );
        assert!(with_last_identifier("/api/Users", "9").is_none());
        assert_eq!(missing_identifier("7").as_deref(), Some("100007"));
        assert!(missing_identifier("abc").is_none());
    }
}
