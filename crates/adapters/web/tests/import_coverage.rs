use harness_adapters_web::{parse_har, parse_openapi, ImportedEndpoint, WebImportTool};
use harness_core::ledger::{Endpoint, Ledger};
use harness_core::scope::{guard_in, Scope};
use serde_json::{json, Value};

fn scope() -> Scope {
    Scope::new(vec!["http://127.0.0.1:3000".to_string()])
}

fn fallback_target() -> String {
    "http://127.0.0.1:3000".to_string()
}

async fn seed(ledger: &Ledger, endpoints: &[ImportedEndpoint], scope: &Scope) -> usize {
    let mut recorded = 0usize;
    for endpoint in endpoints {
        let target = endpoint.target.clone().unwrap_or_else(fallback_target);
        if guard_in(&target, scope).is_err() {
            continue;
        }
        ledger
            .record_endpoint(&Endpoint {
                target,
                method: endpoint.method.clone(),
                route: endpoint.route.clone(),
                parameter: endpoint.parameter.clone(),
                technology: None,
                source: endpoint.source.clone(),
            })
            .await
            .expect("record endpoint");
        recorded += 1;
    }
    recorded
}

#[tokio::test]
async fn openapi_spec_seeds_a_row_per_method_into_endpoint_coverage() {
    let document = json!({
        "openapi": "3.1.0",
        "servers": [{ "url": "http://127.0.0.1:3000/" }],
        "paths": {
            "/api/Users/{id}": {
                "get": {
                    "operationId": "getUser",
                    "parameters": [{ "name": "id", "in": "path" }]
                },
                "delete": {
                    "parameters": [{ "name": "id", "in": "path" }]
                }
            },
            "/api/Products": {
                "post": { "summary": "Create a product" }
            }
        }
    });

    let endpoints = parse_openapi(&document);
    assert_eq!(endpoints.len(), 3);
    assert!(endpoints
        .iter()
        .any(|endpoint| endpoint.method == "GET" && endpoint.route == "/api/Users/{id}"));
    assert!(endpoints.iter().any(|endpoint| endpoint.method == "DELETE"));
    assert_eq!(
        endpoints
            .iter()
            .find(|endpoint| endpoint.method == "GET")
            .and_then(|endpoint| endpoint.summary.as_deref()),
        Some("getUser")
    );
    assert_eq!(
        endpoints
            .iter()
            .find(|endpoint| endpoint.method == "POST")
            .and_then(|endpoint| endpoint.summary.as_deref()),
        Some("Create a product")
    );

    let ledger = Ledger::in_memory().await.expect("ledger");
    assert_eq!(seed(&ledger, &endpoints, &scope()).await, 3);
    let coverage = ledger.endpoint_coverage().await.expect("coverage");
    assert_eq!(coverage.discovered_endpoints, 3);
    assert_eq!(coverage.untested_endpoints, 3);
}

#[test]
fn openapi_relative_server_falls_back_to_the_engagement_target() {
    let document = json!({
        "openapi": "3.0.3",
        "servers": [{ "url": "/v1" }],
        "paths": { "/api/Users": { "get": {} } }
    });
    let endpoints = parse_openapi(&document);
    assert_eq!(endpoints.len(), 1);
    assert_eq!(endpoints[0].target, None);
    assert_eq!(endpoints[0].route, "/v1/api/Users");
}

fn har_entry(method: &str, url: &str, query: Option<&str>) -> Value {
    let query_string = query
        .map(|name| vec![json!({ "name": name, "value": "1" })])
        .unwrap_or_default();
    json!({
        "request": {
            "method": method,
            "url": url,
            "queryString": query_string,
            "headers": [
                { "name": "Authorization", "value": "Bearer SECRET-TOKEN" },
                { "name": "Cookie", "value": "session=SECRET-COOKIE" }
            ],
            "cookies": [{ "name": "session", "value": "SECRET-COOKIE" }]
        },
        "response": {
            "headers": [{ "name": "Set-Cookie", "value": "session=SECRET-COOKIE" }],
            "cookies": [{ "name": "session", "value": "SECRET-COOKIE" }]
        }
    })
}

#[tokio::test]
async fn har_keeps_api_calls_dedupes_routes_and_drops_static_and_third_party_noise() {
    let document = json!({
        "log": {
            "version": "1.2",
            "entries": [
                har_entry("GET", "http://127.0.0.1:3000/rest/basket/7?expand=1", Some("expand")),
                har_entry("GET", "http://127.0.0.1:3000/rest/basket/8?expand=1", Some("expand")),
                har_entry("GET", "http://127.0.0.1:3000/assets/app.js", None),
                har_entry("GET", "http://127.0.0.1:3000/img/logo.png", None),
                har_entry("GET", "http://127.0.0.1:3000/fonts/inter.woff2", None),
                har_entry("GET", "https://analytics.example.com/collect?uid=1", Some("uid"))
            ]
        }
    });

    let endpoints = parse_har(&document);
    assert_eq!(endpoints.len(), 3);
    assert!(endpoints
        .iter()
        .all(|endpoint| endpoint.route != "/assets/app.js"));
    assert!(endpoints
        .iter()
        .all(|endpoint| !endpoint.route.ends_with(".png") && !endpoint.route.ends_with(".woff2")));
    assert!(endpoints.iter().any(|endpoint| endpoint
        .target
        .as_deref()
        .is_some_and(|target| target.contains("analytics.example.com"))));

    let tool = WebImportTool::new("har", endpoints.clone());
    let findings = tool.findings();
    let rendered = format!("{findings:?}");
    assert!(!rendered.contains("SECRET"));
    assert!(!rendered.contains("Bearer"));
    assert_eq!(
        findings
            .iter()
            .map(|finding| finding.location.clone())
            .collect::<std::collections::BTreeSet<_>>()
            .len(),
        2
    );

    let ledger = Ledger::in_memory().await.expect("ledger");
    assert_eq!(seed(&ledger, &endpoints, &scope()).await, 2);
    let coverage = ledger.endpoint_coverage().await.expect("coverage");
    assert_eq!(coverage.discovered_endpoints, 1);
    assert_eq!(ledger.endpoints().await.expect("endpoints").len(), 1);

    let stored = format!("{:?}", ledger.endpoints().await.expect("endpoints"));
    assert!(!stored.contains("SECRET"));
    assert!(!stored.contains("analytics.example.com"));
}

#[test]
fn out_of_scope_and_static_entries_are_skipped_before_recording() {
    let document = json!({
        "log": { "entries": [
            har_entry("GET", "https://cdn.example.net/lib.min.js", None),
            har_entry("GET", "https://tracking.example.org/p.gif", None)
        ] }
    });
    assert!(parse_har(&document).is_empty());
    assert!(guard_in("https://tracking.example.org", &scope()).is_err());
}
