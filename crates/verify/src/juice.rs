//! Shared Juice Shop session helpers used by the verifiers. Every session is
//! created inside the disposable container and dies with it.

use std::time::Duration;

use serde_json::{json, Value};
use uuid::Uuid;

use crate::error::VerifyError;

pub(crate) const PASSWORD: &str = "Harness-Passw0rd!";
pub(crate) const REQUEST_TIMEOUT: Duration = Duration::from_secs(20);

#[derive(Debug, Clone)]
pub(crate) struct Session {
    pub uid: i64,
    pub basket_id: i64,
    pub email: String,
    pub token: String,
}

/// Register a throwaway account and log in. The isolated target is discarded
/// afterwards, so the account never outlives the run.
pub(crate) async fn create_session(
    client: &reqwest::Client,
    base: &str,
    label: &str,
) -> Result<Session, VerifyError> {
    let base = base.trim_end_matches('/');
    let suffix = Uuid::new_v4().simple().to_string();
    let email = format!("harness-{label}-{suffix}@example.test");

    let signup = client
        .post(format!("{base}/api/Users"))
        .timeout(REQUEST_TIMEOUT)
        .json(&json!({
            "email": email,
            "password": PASSWORD,
            "passwordRepeat": PASSWORD,
            "securityQuestion": { "id": 1 },
            "securityAnswer": "harness"
        }))
        .send()
        .await?;
    let status = signup.status();
    let signup_body: Value = signup.json().await.unwrap_or(Value::Null);
    if !status.is_success() {
        return Err(VerifyError::Response(format!(
            "signup failed: HTTP {status} {}",
            snippet(&signup_body)
        )));
    }
    let uid = signup_body
        .pointer("/data/id")
        .and_then(Value::as_i64)
        .ok_or_else(|| {
            VerifyError::Response(format!(
                "signup returned no user id: {}",
                snippet(&signup_body)
            ))
        })?;

    let login = client
        .post(format!("{base}/rest/user/login"))
        .timeout(REQUEST_TIMEOUT)
        .json(&json!({ "email": email, "password": PASSWORD }))
        .send()
        .await?;
    let status = login.status();
    let login_body: Value = login.json().await.unwrap_or(Value::Null);
    if !status.is_success() {
        return Err(VerifyError::Response(format!(
            "login failed: HTTP {status} {}",
            snippet(&login_body)
        )));
    }

    let token = login_body
        .pointer("/authentication/token")
        .and_then(Value::as_str)
        .ok_or_else(|| VerifyError::Response("login returned no token".to_string()))?
        .to_string();
    let basket_id = login_body
        .pointer("/authentication/bid")
        .and_then(Value::as_i64)
        .ok_or_else(|| VerifyError::Response("login returned no basket id".to_string()))?;
    let email = login_body
        .pointer("/authentication/umail")
        .and_then(Value::as_str)
        .unwrap_or(&email)
        .to_string();

    Ok(Session {
        uid,
        basket_id,
        email,
        token,
    })
}

/// Absolute URL -> path (+ query); bare paths pass through.
pub(crate) fn path_of(location: &str) -> Result<String, VerifyError> {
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

pub(crate) fn snippet(value: &Value) -> String {
    value.to_string().chars().take(200).collect()
}
