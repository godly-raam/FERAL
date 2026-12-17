use std::collections::{BTreeMap, BTreeSet};

use async_trait::async_trait;
use chrono::Utc;
use serde_json::Value;

use harness_core::ledger::{AttemptResult, Endpoint};
use harness_core::orchestrator::{SurfaceSweeper, SweepFinding};
use harness_core::scope::{guard_in, HostRateLimiter, Scope};
use harness_core::tool::VulnClass;
use harness_core::HarnessError;

use crate::auth::{AuthContext, RequestTemplate, ANON, REQUEST_TIMEOUT};
use crate::diff::{identity_hits, ownership_paths};
use crate::http::{self, Probe};
use crate::proof::ProofKind;

pub const EXPIRED_JWT: &str = "expired_jwt";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SensitivityScore {
    PublicCatalog,
    AuthenticatedMetadata,
    SensitivePiiOrOwnerData,
}

fn sensitive_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    let normalized: String = lower
        .chars()
        .filter(|ch| *ch != '_' && *ch != '-')
        .collect();
    matches!(
        normalized.as_str(),
        "email"
            | "emailaddress"
            | "mail"
            | "token"
            | "accesstoken"
            | "refreshtoken"
            | "password"
            | "passwd"
            | "secret"
            | "ssn"
            | "phone"
            | "phonenumber"
            | "address"
            | "streetaddress"
            | "owner"
            | "ownerid"
            | "user"
            | "userid"
            | "uid"
            | "account"
            | "accountid"
            | "customer"
            | "customerid"
            | "privateid"
            | "session"
            | "cookie"
            | "authorization"
            | "fullname"
            | "creditcard"
    ) || (lower.ends_with("_id")
        && !matches!(
            lower.as_str(),
            "product_id" | "item_id" | "category_id" | "catalog_id" | "sku_id"
        ))
}

fn catalog_key(key: &str) -> bool {
    matches!(
        key.to_ascii_lowercase().as_str(),
        "title"
            | "name"
            | "price"
            | "category"
            | "image"
            | "description"
            | "sku"
            | "stock"
            | "rating"
            | "author"
            | "currency"
    )
}

fn catalog_objects(body: &Value) -> (bool, bool) {
    fn visit(value: &Value, catalog: &mut bool, has_catalog_object: &mut bool) {
        match value {
            Value::Object(map) => {
                let mut catalog_fields = 0usize;
                for (key, child) in map {
                    if catalog_key(key) {
                        catalog_fields += 1;
                        *catalog = true;
                    }
                    visit(child, catalog, has_catalog_object);
                }
                if catalog_fields >= 2 {
                    *has_catalog_object = true;
                }
            }
            Value::Array(items) => {
                for item in items {
                    visit(item, catalog, has_catalog_object);
                }
            }
            _ => {}
        }
    }
    let mut catalog = false;
    let mut has_catalog_object = false;
    visit(body, &mut catalog, &mut has_catalog_object);
    (catalog, has_catalog_object)
}

pub fn score_response(body: &Value) -> SensitivityScore {
    let mut sensitive = false;
    fn walk_keys(value: &Value, sensitive: &mut bool) {
        match value {
            Value::Object(map) => {
                for (key, child) in map {
                    if sensitive_key(key) {
                        *sensitive = true;
                    }
                    walk_keys(child, sensitive);
                }
            }
            Value::Array(items) => {
                for item in items {
                    walk_keys(item, sensitive);
                }
            }
            _ => {}
        }
    }
    walk_keys(body, &mut sensitive);
    if sensitive || !ownership_paths(body).is_empty() {
        return SensitivityScore::SensitivePiiOrOwnerData;
    }
    let (catalog, has_catalog_object) = catalog_objects(body);
    if catalog && has_catalog_object {
        return SensitivityScore::PublicCatalog;
    }
    SensitivityScore::AuthenticatedMetadata
}

pub struct MatrixSweep {
    client: reqwest::Client,
    auth: AuthContext,
}

impl MatrixSweep {
    pub fn new(auth: AuthContext) -> Self {
        Self {
            client: http::client(),
            auth,
        }
    }

    async fn named(
        &self,
        auth: &AuthContext,
        base: &str,
        template: &RequestTemplate,
        role: &str,
        rate: &HostRateLimiter,
    ) -> Option<Probe> {
        if role != ANON && auth.role(role).is_none() {
            return None;
        }
        rate.acquire(base).await;
        auth.send_named(&self.client, base, template, role, REQUEST_TIMEOUT)
            .await
            .ok()
    }

    async fn evaluate(
        &self,
        auth: &AuthContext,
        base: &str,
        template: &RequestTemplate,
        scope: &Scope,
        rate: &HostRateLimiter,
    ) -> Option<SweepFinding> {
        let path = template.path.clone();
        let method = template.method.clone();
        let url = format!("{}{path}", base.trim_end_matches('/'));
        let auth_allowed = scope
            .policy_violation(VulnClass::AuthBypass, Utc::now())
            .is_none();
        let idor_allowed = scope
            .policy_violation(VulnClass::Idor, Utc::now())
            .is_none();
        if !auth_allowed && !idor_allowed {
            return None;
        }

        let a = auth.role("user_a")?.clone();
        let a_probe = self.named(auth, base, template, "user_a", rate).await?;
        let a_shape = shape(&a_probe.body);
        let a_ok = a_probe.is_success() && !a_shape.is_empty();

        let anon = self.named(auth, base, template, ANON, rate).await;
        let expired = match auth.expired_role() {
            Some(role) => {
                rate.acquire(base).await;
                auth.send(&self.client, base, template, &role, REQUEST_TIMEOUT)
                    .await
                    .ok()
            }
            None => None,
        };
        let b = self.named(auth, base, template, "user_b", rate).await;
        let admin = self.named(auth, base, template, "admin", rate).await;

        let mut steps = Vec::new();
        let a_identities: BTreeSet<String> = a.identity_values().into_iter().collect();
        for (label, probe) in [
            ("user_a", Some(&a_probe)),
            ("anon", anon.as_ref()),
            (EXPIRED_JWT, expired.as_ref()),
            ("user_b", b.as_ref()),
            ("admin", admin.as_ref()),
        ] {
            if let Some(probe) = probe {
                steps.push(format!(
                    "{method} {path} as {label} -> HTTP {}",
                    probe.status
                ));
            }
        }
        let curl = Some(template.to_curl(base));

        if auth_allowed && a_ok {
            for (label, probe) in [("anon", anon.as_ref()), (EXPIRED_JWT, expired.as_ref())] {
                let Some(probe) = probe else {
                    continue;
                };
                if probe.is_success() && shape(&probe.body) == a_shape {
                    if label == "anon"
                        && score_response(&probe.body) == SensitivityScore::PublicCatalog
                        && ownership_paths(&probe.body).is_empty()
                    {
                        return Some(SweepFinding {
                            endpoint: url.clone(),
                            class: VulnClass::AuthBypass,
                            verdict: AttemptResult::Rejected,
                            kind: None,
                            evidence: format!(
                                "public_unauthenticated_surface: anon received HTTP {} on {path} with a public catalog response and no owner-scoped data",
                                probe.status
                            ),
                            steps,
                            curl: curl.clone(),
                            tokens: 0,
                        });
                    }
                    return Some(SweepFinding {
                        endpoint: url.clone(),
                        class: VulnClass::AuthBypass,
                        verdict: AttemptResult::Confirmed,
                        kind: Some(ProofKind::AuthBypass.as_str().to_string()),
                        evidence: format!(
                            "API2:2023 broken authentication: {label} received HTTP {} on {path} with the same JSON structure as user_a",
                            probe.status
                        ),
                        steps,
                        curl: curl.clone(),
                        tokens: 0,
                    });
                }
            }
        }

        if idor_allowed {
            if let Some(probe) = b.as_ref() {
                let b_identities: BTreeSet<String> = auth
                    .role("user_b")
                    .map(|role| role.identity_values().into_iter().collect())
                    .unwrap_or_default();
                let hits: Vec<String> = if probe.is_success() {
                    identity_hits(&probe.body, &a.identity_values())
                } else {
                    Vec::new()
                };
                if !hits.is_empty() && !a_identities.is_empty() && a_identities != b_identities {
                    return Some(SweepFinding {
                        endpoint: url.clone(),
                        class: VulnClass::Idor,
                        verdict: AttemptResult::Confirmed,
                        kind: Some(ProofKind::DataLeak.as_str().to_string()),
                        evidence: format!(
                            "API1:2023 cross-user BOLA: user_b received HTTP {} on {path} with user_a-owned fields {}",
                            probe.status,
                            hits.join(", ")
                        ),
                        steps,
                        curl: curl.clone(),
                        tokens: 0,
                    });
                }
            }
        }

        if auth_allowed && path.to_ascii_lowercase().contains("admin") && a_ok {
            let admin_controls = match admin.as_ref() {
                Some(probe) => probe.is_success() && shape(&probe.body) == a_shape,
                None => false,
            };
            if admin_controls {
                return Some(SweepFinding {
                    endpoint: url.clone(),
                    class: VulnClass::AuthBypass,
                    verdict: AttemptResult::Confirmed,
                    kind: Some(ProofKind::AuthBypass.as_str().to_string()),
                    evidence: format!(
                        "API5:2023 broken function-level authorization: user_a received HTTP {} on admin path {path} with the admin JSON structure",
                        a_probe.status
                    ),
                    steps,
                    curl: curl.clone(),
                    tokens: 0,
                });
            }
            return Some(SweepFinding {
                endpoint: url.clone(),
                class: VulnClass::AuthBypass,
                verdict: AttemptResult::Likely,
                kind: None,
                evidence: format!(
                    "admin-named path {path} returned HTTP {} to user_a without a distinct admin control",
                    a_probe.status
                ),
                steps,
                curl: curl.clone(),
                tokens: 0,
            });
        }

        let statuses: Vec<String> = [
            ("user_a", Some(&a_probe)),
            ("anon", anon.as_ref()),
            (EXPIRED_JWT, expired.as_ref()),
            ("user_b", b.as_ref()),
            ("admin", admin.as_ref()),
        ]
        .into_iter()
        .filter_map(|(label, probe)| probe.map(|probe| format!("{label}={}", probe.status)))
        .collect();
        Some(SweepFinding {
            endpoint: url,
            class: VulnClass::AuthBypass,
            verdict: AttemptResult::Rejected,
            kind: None,
            evidence: format!(
                "no role or ownership differential on {path} ({})",
                statuses.join(", ")
            ),
            steps,
            curl,
            tokens: 0,
        })
    }
}

#[async_trait]
impl SurfaceSweeper for MatrixSweep {
    async fn sweep(
        &self,
        endpoints: &[Endpoint],
        scope: &Scope,
    ) -> Result<Vec<SweepFinding>, HarnessError> {
        if self.auth.role("user_a").is_none() {
            return Ok(Vec::new());
        }
        let rate = HostRateLimiter::new(scope.max_requests_per_sec.map(f64::from));
        let mut bases: Vec<&str> = endpoints
            .iter()
            .map(|endpoint| endpoint.target.as_str())
            .collect();
        bases.sort_unstable();
        bases.dedup();
        let mut findings = Vec::new();
        for base in bases {
            let Ok(auth) = self.auth.authenticate(&self.client, base).await else {
                continue;
            };
            for endpoint in endpoints.iter().filter(|endpoint| endpoint.target == base) {
                let method = endpoint.method.to_ascii_uppercase();
                if !matches!(method.as_str(), "GET" | "HEAD") {
                    continue;
                }
                let route = if endpoint.route.starts_with('/') {
                    endpoint.route.clone()
                } else {
                    format!("/{}", endpoint.route)
                };
                let url = format!("{}{route}", base.trim_end_matches('/'));
                if guard_in(&url, scope).is_err() {
                    continue;
                }
                let template = RequestTemplate {
                    method,
                    path: route,
                    headers: BTreeMap::new(),
                    body: None,
                };
                if let Some(finding) = self.evaluate(&auth, base, &template, scope, &rate).await {
                    findings.push(finding);
                }
            }
        }
        Ok(findings)
    }
}

fn shape(value: &Value) -> BTreeSet<String> {
    fn walk(path: &str, value: &Value, out: &mut BTreeSet<String>) {
        match value {
            Value::Object(map) => {
                for (key, value) in map {
                    let path = format!("{path}.{key}");
                    out.insert(path.clone());
                    walk(&path, value, out);
                }
            }
            Value::Array(items) => {
                for value in items {
                    walk(&format!("{path}[]"), value, out);
                }
            }
            _ => {}
        }
    }
    let mut out = BTreeSet::new();
    walk("$", value, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::Role;
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::get;
    use axum::Router;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use harness_core::config::{AuthConfig, RoleConfig};
    use serde_json::json;

    fn jwt() -> String {
        let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","typ":"JWT"}"#);
        let payload = URL_SAFE_NO_PAD.encode(br#"{"sub":"1","exp":2000000000}"#);
        format!("{header}.{payload}.signature")
    }

    async fn spawn() -> String {
        async fn orders(headers: HeaderMap) -> (StatusCode, axum::Json<Value>) {
            if headers.contains_key("authorization") {
                (
                    StatusCode::OK,
                    axum::Json(json!({ "orders": [{ "id": 1, "owner_id": "1" }] })),
                )
            } else {
                (StatusCode::UNAUTHORIZED, axum::Json(json!({})))
            }
        }

        async fn private() -> StatusCode {
            StatusCode::UNAUTHORIZED
        }

        async fn catalog() -> (StatusCode, axum::Json<Value>) {
            (
                StatusCode::OK,
                axum::Json(json!({
                    "items": [
                        { "id": 1, "title": "Widget", "price": 9.99, "category": "tools" },
                        { "id": 2, "title": "Gadget", "price": 19.99, "category": "tools" }
                    ]
                })),
            )
        }

        let app = Router::new()
            .route("/api/orders", get(orders))
            .route("/api/catalog", get(catalog))
            .route("/api/private", get(private));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        format!("http://{addr}")
    }

    fn endpoint(base: &str, route: &str) -> Endpoint {
        Endpoint {
            target: base.to_string(),
            method: "GET".to_string(),
            route: route.to_string(),
            parameter: None,
            technology: None,
            source: "test".to_string(),
        }
    }

    #[tokio::test]
    async fn expired_and_anon_differential_confirms_and_401_is_rejected() {
        let base = spawn().await;
        let token = jwt();
        let config = AuthConfig {
            roles: vec![
                RoleConfig {
                    name: "user_a".to_string(),
                    headers: [("Authorization".to_string(), format!("Bearer {token}"))]
                        .into_iter()
                        .collect(),
                    ..RoleConfig::default()
                },
                RoleConfig {
                    name: "user_b".to_string(),
                    headers: [("Authorization".to_string(), "Bearer other".to_string())]
                        .into_iter()
                        .collect(),
                    ..RoleConfig::default()
                },
            ],
            expired_jwt: None,
        };
        let auth = AuthContext::from_config(&config).expect("auth");
        let expired = auth.expired_role().expect("expired role");
        assert!(expired
            .headers
            .get("Authorization")
            .expect("header")
            .starts_with("Bearer "));
        let sweeper = MatrixSweep::new(auth);
        let scope = Scope::new(vec![base.clone()]);
        let endpoints = vec![
            endpoint(&base, "/api/orders"),
            endpoint(&base, "/api/private"),
        ];
        let findings = sweeper.sweep(&endpoints, &scope).await.expect("sweep");

        let orders = findings
            .iter()
            .find(|finding| finding.endpoint.ends_with("/api/orders"))
            .expect("orders finding");
        assert_eq!(orders.verdict, AttemptResult::Confirmed);
        assert_eq!(orders.class, VulnClass::AuthBypass);
        assert_eq!(orders.tokens, 0);

        let private = findings
            .iter()
            .find(|finding| finding.endpoint.ends_with("/api/private"))
            .expect("private finding");
        assert_eq!(private.verdict, AttemptResult::Rejected);
    }

    #[test]
    fn sensitivity_scorer_classifies_catalog_metadata_and_pii() {
        let catalog = json!({
            "items": [{ "id": 1, "title": "Widget", "price": 9.99, "category": "tools" }]
        });
        assert_eq!(score_response(&catalog), SensitivityScore::PublicCatalog);
        let metadata = json!({ "status": "ok", "version": "1.2" });
        assert_eq!(
            score_response(&metadata),
            SensitivityScore::AuthenticatedMetadata
        );
        let pii = json!({ "data": { "email": "u2@example.test", "owner_id": "2" } });
        assert_eq!(
            score_response(&pii),
            SensitivityScore::SensitivePiiOrOwnerData
        );
    }

    #[tokio::test]
    async fn public_catalog_anonymous_surface_is_rejected() {
        let base = spawn().await;
        let token = jwt();
        let config = AuthConfig {
            roles: vec![
                RoleConfig {
                    name: "user_a".to_string(),
                    headers: [("Authorization".to_string(), format!("Bearer {token}"))]
                        .into_iter()
                        .collect(),
                    ..RoleConfig::default()
                },
                RoleConfig {
                    name: "user_b".to_string(),
                    headers: [("Authorization".to_string(), "Bearer b".to_string())]
                        .into_iter()
                        .collect(),
                    ..RoleConfig::default()
                },
            ],
            expired_jwt: None,
        };
        let auth = AuthContext::from_config(&config).expect("auth");
        let sweeper = MatrixSweep::new(auth);
        let scope = Scope::new(vec![base.clone()]);
        let findings = sweeper
            .sweep(&[endpoint(&base, "/api/catalog")], &scope)
            .await
            .expect("sweep");
        let catalog = findings.first().expect("catalog finding");
        assert_eq!(catalog.verdict, AttemptResult::Rejected);
        assert!(catalog.evidence.contains("public_unauthenticated_surface"));
        assert!(catalog.evidence.contains("public catalog"));
    }

    #[tokio::test]
    async fn user_b_cross_user_read_confirms_bola_with_zero_tokens() {
        async fn record(headers: HeaderMap) -> (StatusCode, axum::Json<Value>) {
            match headers
                .get("authorization")
                .and_then(|value| value.to_str().ok())
            {
                Some("Bearer a") | Some("Bearer b") => (
                    StatusCode::OK,
                    axum::Json(json!({ "id": 1, "owner_id": "1" })),
                ),
                _ => (StatusCode::UNAUTHORIZED, axum::Json(json!({}))),
            }
        }

        let app = Router::new().route("/api/users/1", get(record));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let base = format!("http://{addr}");

        let auth = AuthContext::default()
            .with_role(
                Role::anon()
                    .named("user_a")
                    .with_header("Authorization", "Bearer a")
                    .with_value("uid", "1"),
            )
            .with_role(
                Role::anon()
                    .named("user_b")
                    .with_header("Authorization", "Bearer b")
                    .with_value("uid", "2"),
            );
        let sweeper = MatrixSweep::new(auth);
        let scope = Scope::new(vec![base.clone()]);
        let findings = sweeper
            .sweep(&[endpoint(&base, "/api/users/1")], &scope)
            .await
            .expect("sweep");
        let finding = findings.first().expect("finding");
        assert_eq!(finding.class, VulnClass::Idor);
        assert_eq!(finding.verdict, AttemptResult::Confirmed);
        assert_eq!(finding.tokens, 0);
    }
}
