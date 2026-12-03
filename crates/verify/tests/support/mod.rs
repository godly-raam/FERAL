//! Test fixtures for the local multi-user demo target.
//!
//! Account seeding lives here, not in `crates/verify`: the library only knows
//! about named roles, login steps and captured values.

#![allow(dead_code)]

use std::collections::BTreeMap;

use harness_core::config::{AuthConfig, CaptureConfig, LoginStepConfig, RoleConfig};
use serde_json::json;

pub const PASSWORD: &str = "Harness-Passw0rd!";

/// Two throwaway customer accounts on the Juice Shop lab target.
pub fn juice_shop_auth() -> AuthConfig {
    AuthConfig {
        roles: vec![role("user_a"), role("user_b")],
    }
}

fn role(name: &str) -> RoleConfig {
    let mut headers = BTreeMap::new();
    headers.insert("Authorization".to_string(), "Bearer {token}".to_string());

    RoleConfig {
        name: name.to_string(),
        headers,
        email_template: Some(format!("feral-{name}-{{nonce}}@example.test")),
        password: Some(PASSWORD.to_string()),
        login: vec![
            LoginStepConfig {
                method: "POST".to_string(),
                path: "/api/Users".to_string(),
                body: Some(json!({
                    "email": "{email}",
                    "password": "{password}",
                    "passwordRepeat": "{password}",
                    "securityQuestion": { "id": 1 },
                    "securityAnswer": "feral"
                })),
                capture_name: Some("uid".to_string()),
                capture_pointer: Some("/data/id".to_string()),
                ..LoginStepConfig::default()
            },
            LoginStepConfig {
                method: "POST".to_string(),
                path: "/rest/user/login".to_string(),
                body: Some(json!({ "email": "{email}", "password": "{password}" })),
                ..LoginStepConfig::default()
            },
        ],
        capture: vec![
            CaptureConfig {
                name: "token".to_string(),
                pointer: "/authentication/token".to_string(),
                header: None,
            },
            CaptureConfig {
                name: "basket".to_string(),
                pointer: "/authentication/bid".to_string(),
                header: None,
            },
            CaptureConfig {
                name: "email".to_string(),
                pointer: "/authentication/umail".to_string(),
                header: None,
            },
        ],
        ..RoleConfig::default()
    }
}
