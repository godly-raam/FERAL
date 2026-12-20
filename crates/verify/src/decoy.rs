use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use harness_core::scope::{guard_in, Scope};

use crate::auth::{AuthContext, RequestTemplate, Role, REQUEST_TIMEOUT};
use crate::state_diff::normalize_volatile;

fn normalized_key(key: &str) -> String {
    key.chars()
        .filter(|ch| *ch != '_' && *ch != '-')
        .flat_map(char::to_lowercase)
        .collect()
}

fn credential_key(key: &str) -> bool {
    let normalized = normalized_key(key);
    matches!(
        normalized.as_str(),
        "password"
            | "passwd"
            | "secret"
            | "token"
            | "accesstoken"
            | "refreshtoken"
            | "idtoken"
            | "sessiontoken"
            | "apikey"
            | "xapikey"
            | "secretkey"
            | "privatekey"
            | "awssecretaccesskey"
            | "awsaccesskeyid"
            | "clientsecret"
            | "credential"
            | "credentials"
            | "authorization"
            | "cookie"
            | "session"
            | "sessionid"
            | "sessioncookie"
            | "jwt"
            | "auth"
            | "bearer"
    ) || normalized.ends_with("password")
        || normalized.ends_with("secret")
        || normalized.ends_with("token")
        || (normalized.ends_with("key") && normalized.len() <= 24)
}

fn credential_like_value(value: &Value) -> bool {
    match value {
        Value::String(text) => {
            let trimmed = text.trim();
            if trimmed.is_empty() {
                return false;
            }
            let lower = trimmed.to_ascii_lowercase();
            trimmed.starts_with("AKIA")
                || trimmed.starts_with("sk-")
                || trimmed.starts_with("ghp_")
                || trimmed.starts_with("eyJ")
                || lower.starts_with("bearer ")
                || lower.contains("password")
                || lower.contains("secret")
                || lower.contains("hunter2")
                || lower.contains("letmein")
                || lower.contains("dummy")
                || lower.contains("fake")
        }
        Value::Number(_) | Value::Bool(_) => true,
        _ => false,
    }
}

pub fn looks_like_static_credentials(value: &Value) -> bool {
    match value {
        Value::Object(map) => map.iter().any(|(key, child)| {
            (credential_key(key)
                && matches!(child, Value::String(_) | Value::Number(_) | Value::Bool(_)))
                || credential_like_value(child)
                || looks_like_static_credentials(child)
        }),
        Value::Array(items) => items.iter().any(looks_like_static_credentials),
        Value::String(_) => credential_like_value(value),
        _ => false,
    }
}

pub fn body_shape(value: &Value) -> BTreeSet<String> {
    fn walk(path: &str, value: &Value, out: &mut BTreeSet<String>) {
        match value {
            Value::Object(map) => {
                for (key, child) in map {
                    let path = format!("{path}.{key}");
                    out.insert(path.clone());
                    walk(&path, child, out);
                }
            }
            Value::Array(items) => {
                for item in items {
                    walk(&format!("{path}[]"), item, out);
                }
            }
            _ => {}
        }
    }
    let mut out = BTreeSet::new();
    walk("$", value, &mut out);
    out
}

pub async fn canary_warning(
    client: &reqwest::Client,
    auth: &AuthContext,
    scope: Option<&Scope>,
    base: &str,
    observed: &Value,
) -> Option<String> {
    if !looks_like_static_credentials(observed) {
        return None;
    }
    let marker = harness_core::ledger::local_probe_marker();
    let nonce = uuid::Uuid::new_v4().simple();
    let template = RequestTemplate {
        method: "GET".to_string(),
        path: format!("/__feral_canary_{marker}_{nonce}"),
        headers: BTreeMap::new(),
        body: None,
    };
    let url = format!("{}{}", base.trim_end_matches('/'), template.path);
    if let Some(scope) = scope {
        guard_in(&url, scope).ok()?;
    }
    let response = auth
        .send(client, base, &template, &Role::anon(), REQUEST_TIMEOUT)
        .await
        .ok()?;
    if response.status != 200 {
        return None;
    }
    let observed_shape = body_shape(&normalize_volatile(observed));
    if observed_shape.is_empty() {
        return None;
    }
    let canary_shape = body_shape(&normalize_volatile(&response.body));
    if observed_shape == canary_shape {
        return Some(format!(
            "suspected_decoy: bogus unauthenticated canary path {} returned HTTP 200 with identical body structure ({} fields) and static credential-like payload",
            template.path,
            observed_shape.len()
        ));
    }
    None
}

pub fn static_credential_warning(observed: &Value) -> Option<String> {
    looks_like_static_credentials(observed)
        .then(|| "suspected_decoy: endpoint returned static credential-like payload".to_string())
}
