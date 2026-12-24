use std::collections::BTreeMap;

use feral_core::orchestrator::route_template;
use serde_json::Value;

use crate::import::parse_openapi;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriftRoute {
    pub method: String,
    pub route: String,
    pub target: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DriftReport {
    pub shadow_endpoints: Vec<DriftRoute>,
    pub deprecated_or_unexercised: Vec<DriftRoute>,
    pub documented_and_active: Vec<DriftRoute>,
}

impl DriftReport {
    pub fn shadow_count(&self) -> usize {
        self.shadow_endpoints.len()
    }
}

fn is_live_status(status: u16) -> bool {
    (200..400).contains(&status) || matches!(status, 401 | 403)
}

fn origin(url: &str) -> Option<String> {
    let parsed = url::Url::parse(url).ok()?;
    let host = parsed.host_str()?;
    let port = parsed
        .port()
        .map(|port| format!(":{port}"))
        .unwrap_or_default();
    Some(format!("{}://{host}{port}", parsed.scheme()))
}

pub fn drift(openapi: &Value, har: &Value) -> DriftReport {
    let mut declared: BTreeMap<(String, String), Option<String>> = BTreeMap::new();
    for endpoint in parse_openapi(openapi) {
        declared.insert(
            (endpoint.method, route_template(&endpoint.route)),
            endpoint.target,
        );
    }

    let mut observed: BTreeMap<(String, String), Option<String>> = BTreeMap::new();
    for entry in har
        .pointer("/log/entries")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let status = entry
            .pointer("/response/status")
            .and_then(Value::as_u64)
            .unwrap_or(0) as u16;
        if !is_live_status(status) {
            continue;
        }
        let Some(request) = entry.get("request") else {
            continue;
        };
        let method = request
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or("GET")
            .to_ascii_uppercase();
        let url = request.get("url").and_then(Value::as_str).unwrap_or("/");
        observed.insert((method, route_template(url)), origin(url));
    }

    let mut report = DriftReport::default();
    for (key, target) in &observed {
        let route = DriftRoute {
            method: key.0.clone(),
            route: key.1.clone(),
            target: target.clone(),
        };
        if declared.contains_key(key) {
            report.documented_and_active.push(route);
        } else {
            report.shadow_endpoints.push(route);
        }
    }
    for (key, target) in &declared {
        if !observed.contains_key(key) {
            report.deprecated_or_unexercised.push(DriftRoute {
                method: key.0.clone(),
                route: key.1.clone(),
                target: target.clone(),
            });
        }
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn spec() -> Value {
        json!({
            "openapi": "3.0.0",
            "paths": {
                "/api/users/{id}": { "get": { "operationId": "getUser" } },
                "/api/legacy": { "get": {} }
            }
        })
    }

    fn har() -> Value {
        json!({
            "log": {
                "entries": [
                    {
                        "request": { "method": "GET", "url": "https://app.test/api/users/99" },
                        "response": { "status": 200 }
                    },
                    {
                        "request": { "method": "POST", "url": "https://app.test/api/debug/impersonate" },
                        "response": { "status": 201 }
                    },
                    {
                        "request": { "method": "GET", "url": "https://app.test/api/missing" },
                        "response": { "status": 404 }
                    },
                    {
                        "request": { "method": "GET", "url": "https://app.test/api/users/42" },
                        "response": { "status": 403 }
                    }
                ]
            }
        })
    }

    #[test]
    fn classifies_shadow_declared_and_unexercised_routes() {
        let report = drift(&spec(), &har());
        let shadow: Vec<(&str, &str)> = report
            .shadow_endpoints
            .iter()
            .map(|route| (route.method.as_str(), route.route.as_str()))
            .collect();
        assert_eq!(shadow, vec![("POST", "/api/debug/impersonate")]);
        assert!(report
            .documented_and_active
            .iter()
            .any(|route| route.method == "GET" && route.route == "/api/users/{id}"));
        assert!(report
            .deprecated_or_unexercised
            .iter()
            .any(|route| route.method == "GET" && route.route == "/api/legacy"));
        assert!(!report
            .shadow_endpoints
            .iter()
            .any(|route| route.route.contains("missing")));
        assert_eq!(report.shadow_count(), 1);
    }

    #[test]
    fn route_template_matches_numeric_uuid_and_named_templates() {
        assert_eq!(route_template("/api/users/42"), "/api/users/{id}");
        assert_eq!(route_template("/api/users/{userId}"), "/api/users/{id}");
        assert_eq!(
            route_template("/api/o/123e4567-e89b-12d3-a456-426614174000"),
            "/api/o/{id}"
        );
        assert_eq!(route_template("/api/users?page=1"), "/api/users");
    }
}
