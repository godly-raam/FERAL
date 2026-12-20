use std::collections::BTreeMap;
use std::time::Duration;

use serde_json::Value;

use crate::auth::{RequestTemplate, Role, REQUEST_TIMEOUT};
use crate::error::AuthError;

const MAX_BODY_CHARS: usize = 64 * 1024;
pub const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;
pub const HEADER_TIMEOUT: Duration = Duration::from_secs(2);
pub const BODY_TIMEOUT: Duration = Duration::from_secs(3);

pub fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(REQUEST_TIMEOUT)
        .build()
        .unwrap_or_else(|_| reqwest::Client::new())
}

#[derive(Debug, Clone)]
pub struct Probe {
    pub status: u16,
    pub location: Option<String>,
    pub headers: BTreeMap<String, String>,
    pub body: Value,
    pub text: String,
    pub bytes: usize,
}

impl Probe {
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }

    pub fn is_denial(&self) -> bool {
        matches!(self.status, 401 | 403 | 407)
    }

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

    pub fn is_denied(&self) -> bool {
        self.is_denial() || self.is_login_redirect()
    }

    pub fn retry_after(&self) -> Option<Duration> {
        let seconds = self
            .headers
            .get("retry-after")?
            .trim()
            .parse::<u64>()
            .ok()?;
        Some(Duration::from_secs(seconds))
    }

    pub fn is_throttled(&self) -> bool {
        matches!(self.status, 429 | 503)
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

pub async fn send(
    client: &reqwest::Client,
    base_url: &str,
    template: &RequestTemplate,
    role: &Role,
    timeout: Duration,
) -> Result<Probe, AuthError> {
    let url = if template.path.starts_with("http://") || template.path.starts_with("https://") {
        template.path.clone()
    } else {
        format!("{}{}", base_url.trim_end_matches('/'), template.path)
    };
    let method = reqwest::Method::from_bytes(template.method.as_bytes()).map_err(|_| {
        AuthError::Response(format!("unsupported HTTP method '{}'", template.method))
    })?;

    let mut request = client.request(method, url).timeout(timeout);
    for (name, value) in &role.headers {
        request = request.header(name, value);
    }
    for (name, value) in &template.headers {
        request = request.header(name, value);
    }
    if let Some(body) = &template.body {
        request = attach_body(request, &[&role.headers, &template.headers], body);
    }

    let header_timeout = timeout.min(HEADER_TIMEOUT);
    let response = tokio::time::timeout(header_timeout, request.send())
        .await
        .map_err(|_| {
            AuthError::Tarpit(format!(
                "no response headers within {}ms",
                header_timeout.as_millis()
            ))
        })?
        .map_err(response_error)?;
    probe_from(response, timeout.min(BODY_TIMEOUT)).await
}

fn response_error(err: reqwest::Error) -> AuthError {
    if err.is_timeout() {
        AuthError::Tarpit(format!("request timed out: {err}"))
    } else {
        AuthError::Response(format!("request failed: {err}"))
    }
}

pub async fn send_multipart(
    client: &reqwest::Client,
    base_url: &str,
    template: &RequestTemplate,
    role: &Role,
    fields: &BTreeMap<String, String>,
    timeout: Duration,
) -> Result<Probe, AuthError> {
    let url = if template.path.starts_with("http://") || template.path.starts_with("https://") {
        template.path.clone()
    } else {
        format!("{}{}", base_url.trim_end_matches('/'), template.path)
    };
    let mut form = reqwest::multipart::Form::new();
    for (name, value) in fields {
        form = form.text(name.clone(), value.clone());
    }
    let mut request = client.post(url).timeout(timeout).multipart(form);
    for (name, value) in &role.headers {
        request = request.header(name, value);
    }
    for (name, value) in &template.headers {
        request = request.header(name, value);
    }

    let header_timeout = timeout.min(HEADER_TIMEOUT);
    let response = tokio::time::timeout(header_timeout, request.send())
        .await
        .map_err(|_| {
            AuthError::Tarpit(format!(
                "no response headers within {}ms",
                header_timeout.as_millis()
            ))
        })?
        .map_err(response_error)?;
    probe_from(response, timeout.min(BODY_TIMEOUT)).await
}

async fn probe_from(
    mut response: reqwest::Response,
    body_timeout: Duration,
) -> Result<Probe, AuthError> {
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
    let deadline = tokio::time::Instant::now() + body_timeout;
    let mut raw = Vec::new();
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(AuthError::Tarpit(format!(
                "response body read exceeded {}ms",
                body_timeout.as_millis()
            )));
        }
        match tokio::time::timeout(remaining, response.chunk()).await {
            Ok(Ok(Some(chunk))) => {
                let room = MAX_BODY_BYTES.saturating_sub(raw.len());
                if room > 0 {
                    raw.extend_from_slice(&chunk[..room.min(chunk.len())]);
                }
                if raw.len() >= MAX_BODY_BYTES {
                    break;
                }
            }
            Ok(Ok(None)) => break,
            Ok(Err(err)) if err.is_timeout() => {
                return Err(AuthError::Tarpit(format!("response body timed out: {err}")))
            }
            Ok(Err(err)) => {
                return Err(AuthError::Response(format!("cannot read response: {err}")))
            }
            Err(_) => {
                return Err(AuthError::Tarpit(format!(
                    "response body read exceeded {}ms",
                    body_timeout.as_millis()
                )))
            }
        }
    }
    let full = String::from_utf8_lossy(&raw).to_string();
    let body = serde_json::from_str(&full).unwrap_or(Value::Null);
    let bytes = full.len();
    let text: String = full.chars().take(MAX_BODY_CHARS).collect();

    Ok(Probe {
        status,
        location,
        headers,
        body,
        bytes,
        text,
    })
}

pub fn attach_body(
    request: reqwest::RequestBuilder,
    headers: &[&BTreeMap<String, String>],
    body: &Value,
) -> reqwest::RequestBuilder {
    let form = headers.iter().any(|headers| {
        headers.iter().any(|(name, value)| {
            name.eq_ignore_ascii_case("content-type")
                && value
                    .to_ascii_lowercase()
                    .contains("application/x-www-form-urlencoded")
        })
    });
    if form {
        request.form(body)
    } else {
        request.json(body)
    }
}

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

    #[test]
    fn parses_retry_after_and_throttle_statuses() {
        let mut headers = BTreeMap::new();
        headers.insert("retry-after".to_string(), "7".to_string());
        let throttled = Probe {
            status: 429,
            location: None,
            headers,
            body: Value::Null,
            text: String::new(),
            bytes: 0,
        };
        assert!(throttled.is_throttled());
        assert_eq!(throttled.retry_after(), Some(Duration::from_secs(7)));

        let unavailable = Probe {
            status: 503,
            ..throttled.clone()
        };
        assert!(unavailable.is_throttled());

        let ok = Probe {
            status: 200,
            headers: BTreeMap::new(),
            ..throttled.clone()
        };
        assert!(!ok.is_throttled());
        assert_eq!(ok.retry_after(), None);
    }
}
