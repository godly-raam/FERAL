use serde_json::{json, Value};

use crate::auth::RequestTemplate;
use crate::diff::diff_json;
use crate::graphql;

pub fn is_mutating(template: &RequestTemplate, graphql_request: bool) -> bool {
    if graphql_request {
        return template
            .body
            .as_ref()
            .and_then(|body| body.get("query"))
            .and_then(Value::as_str)
            .is_some_and(|query| {
                query
                    .trim_start()
                    .to_ascii_lowercase()
                    .starts_with("mutation")
            });
    }
    template.is_state_changing()
}

fn graphql_field(template: &RequestTemplate) -> Option<String> {
    if let Some(field) = template.path.split('#').nth(1) {
        let cleaned = field.trim();
        if !cleaned.is_empty() {
            return Some(cleaned.to_string());
        }
    }
    let query = template
        .body
        .as_ref()
        .and_then(|body| body.get("query"))
        .and_then(Value::as_str)?;
    if let Some(start) = query.find('{') {
        let rest = query[start + 1..].trim_start();
        let name: String = rest
            .chars()
            .take_while(|ch| ch.is_ascii_alphanumeric() || *ch == '_')
            .collect();
        if !name.is_empty() {
            return Some(name);
        }
    }
    query
        .split_whitespace()
        .find(|word| {
            !word.eq_ignore_ascii_case("mutation") && !word.contains('(') && !word.contains('{')
        })
        .map(|word| {
            word.trim_matches(|ch: char| !ch.is_ascii_alphanumeric() && ch != '_')
                .to_string()
        })
        .filter(|word| !word.is_empty())
}

pub fn read_back_template(
    template: &RequestTemplate,
    graphql_request: bool,
) -> Option<RequestTemplate> {
    if !is_mutating(template, graphql_request) {
        return None;
    }
    if graphql_request {
        let field = graphql_field(template)?;
        let mut headers = template.headers.clone();
        headers
            .entry("Content-Type".to_string())
            .or_insert_with(|| "application/json".to_string());
        return Some(RequestTemplate {
            method: "POST".to_string(),
            path: template
                .path
                .split('#')
                .next()
                .unwrap_or("/graphql")
                .to_string(),
            headers,
            body: Some(json!({ "query": format!("{{ {field} }}") })),
        });
    }
    Some(RequestTemplate {
        method: "GET".to_string(),
        path: template.path.clone(),
        headers: template.headers.clone(),
        body: None,
    })
}

pub fn state_changed(pre: &Value, post: &Value) -> bool {
    !diff_json(&normalize_volatile(pre), &normalize_volatile(post)).equal
}

fn volatile_key(key: &str) -> bool {
    let normalized: String = key
        .chars()
        .filter(|ch| *ch != '-' && *ch != '_')
        .flat_map(char::to_lowercase)
        .collect();
    matches!(
        normalized.as_str(),
        "timestamp"
            | "ts"
            | "time"
            | "date"
            | "createdat"
            | "updatedat"
            | "lastupdated"
            | "requestid"
            | "xrequestid"
            | "traceid"
            | "spanid"
            | "nonce"
            | "etag"
            | "csrf"
            | "csrftoken"
            | "servertime"
            | "latency"
            | "latencyms"
            | "durationms"
    )
}

pub fn normalize_volatile(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (key, child) in map {
                if !volatile_key(key) {
                    out.insert(key.clone(), normalize_volatile(child));
                }
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(normalize_volatile).collect()),
        other => other.clone(),
    }
}

pub fn graphql_template(template: &RequestTemplate) -> bool {
    graphql::is_graphql(template)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_read_back_templates_for_rest_and_graphql_mutations() {
        let patch = RequestTemplate {
            method: "PATCH".to_string(),
            path: "/api/orders/2".to_string(),
            headers: Default::default(),
            body: Some(json!({ "total": 1 })),
        };
        assert!(is_mutating(&patch, false));
        let read = read_back_template(&patch, false).expect("read back");
        assert_eq!(read.method, "GET");
        assert_eq!(read.path, "/api/orders/2");
        assert!(read.body.is_none());

        let mutation = RequestTemplate {
            method: "POST".to_string(),
            path: "/graphql#updateOrder".to_string(),
            headers: Default::default(),
            body: Some(json!({ "query": "mutation { updateOrder(id: 2) { id } }" })),
        };
        assert!(is_mutating(&mutation, true));
        let read = read_back_template(&mutation, true).expect("graphql read back");
        assert_eq!(read.path, "/graphql");
        assert_eq!(read.body.unwrap()["query"], "{ updateOrder }");

        let query = RequestTemplate {
            method: "POST".to_string(),
            path: "/graphql".to_string(),
            headers: Default::default(),
            body: Some(json!({ "query": "{ order(id: 2) { id } }" })),
        };
        assert!(!is_mutating(&query, true));
        assert!(read_back_template(&query, true).is_none());
    }

    #[test]
    fn state_diff_distinguishes_identical_and_modified_objects() {
        let pre = json!({ "data": { "id": 2, "total": 42 } });
        assert!(!state_changed(&pre, &pre));
        assert!(state_changed(
            &pre,
            &json!({ "data": { "id": 2, "total": 99 } })
        ));
    }

    #[test]
    fn state_diff_ignores_volatile_metadata_fields() {
        let pre = json!({
            "data": {
                "id": 2,
                "total": 42,
                "created_at": "2026-01-01T00:00:00Z",
                "updated_at": "2026-01-01T00:00:00Z"
            },
            "request_id": "abc-1",
            "nonce": 111,
            "date": "Thu, 01 Jan 2026 00:00:00 GMT",
            "etag": "\"abc\"",
            "timestamp": 1000
        });
        let post = json!({
            "data": {
                "id": 2,
                "total": 42,
                "created_at": "2026-01-01T00:00:05Z",
                "updated_at": "2026-01-01T00:00:05Z"
            },
            "request_id": "xyz-2",
            "nonce": 999,
            "date": "Thu, 01 Jan 2026 00:00:05 GMT",
            "etag": "\"xyz\"",
            "timestamp": 2000
        });
        assert!(!state_changed(&pre, &post));
        let changed = json!({
            "data": {
                "id": 2,
                "total": 43,
                "created_at": "2026-01-01T00:00:05Z",
                "updated_at": "2026-01-01T00:00:05Z"
            },
            "request_id": "xyz-2",
            "nonce": 999,
            "date": "Thu, 01 Jan 2026 00:00:05 GMT",
            "etag": "\"xyz\"",
            "timestamp": 2000
        });
        assert!(state_changed(&pre, &changed));
    }
}
