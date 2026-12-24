use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use async_trait::async_trait;
use serde_json::{json, Value};
use time::OffsetDateTime;

use feral_core::ledger::{AttemptResult, Endpoint};
use feral_core::orchestrator::{SurfaceSweeper, SweepFinding};
use feral_core::planner::{LlmProvider, LlmRequest};
use feral_core::scope::{guard_in, HostRateLimiter, Scope};
use feral_core::task_graph::{summarize_response, ResponseSummaryInput};
use feral_core::tool::VulnClass;
use feral_core::FeralError;

use crate::auth::{AuthContext, RequestTemplate, ANON, REQUEST_TIMEOUT};
use crate::decoy::body_shape;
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SensitivityAssessment {
    pub score: SensitivityScore,
    pub ambiguous: bool,
}

pub fn assess_response(body: &Value) -> SensitivityAssessment {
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
        return SensitivityAssessment {
            score: SensitivityScore::SensitivePiiOrOwnerData,
            ambiguous: false,
        };
    }
    let (catalog, has_catalog_object) = catalog_objects(body);
    if catalog && has_catalog_object {
        return SensitivityAssessment {
            score: SensitivityScore::PublicCatalog,
            ambiguous: false,
        };
    }
    let has_content = match body {
        Value::Object(map) => !map.is_empty(),
        Value::Array(items) => !items.is_empty(),
        _ => false,
    };
    SensitivityAssessment {
        score: SensitivityScore::AuthenticatedMetadata,
        ambiguous: has_content,
    }
}

pub fn score_response(body: &Value) -> SensitivityScore {
    assess_response(body).score
}

#[async_trait]
pub trait SensitivityTriage: Send + Sync {
    async fn classify(&self, summary: &str) -> Result<Option<SensitivityScore>, FeralError>;
}

pub struct LlmSensitivityTriage {
    provider: Arc<dyn LlmProvider>,
}

impl LlmSensitivityTriage {
    pub fn new(provider: Arc<dyn LlmProvider>) -> Self {
        Self { provider }
    }
}

#[async_trait]
impl SensitivityTriage for LlmSensitivityTriage {
    async fn classify(&self, summary: &str) -> Result<Option<SensitivityScore>, FeralError> {
        let request = LlmRequest {
            system: "You classify ambiguous authorized-lab HTTP JSON responses. Choose authenticated_metadata when the response contains only non-personal operational metadata, and sensitive_pii_or_owner_data when any field identifies or exposes a person, account, owner or credential. Never confirm a vulnerability; deterministic Rust verification owns confirmation.".to_string(),
            user: format!("Response digest:\n{summary}"),
            tool_name: "classify_sensitivity".to_string(),
            tool_description: "Classify the ambiguous response sensitivity. Call exactly once."
                .to_string(),
            tool_schema: json!({
                "type": "object",
                "properties": {
                    "classification": {
                        "type": "string",
                        "enum": ["authenticated_metadata", "sensitive_pii_or_owner_data"]
                    }
                },
                "required": ["classification"]
            }),
            max_tokens: 128,
            temperature: Some(0.0),
        };
        let completion = self.provider.complete(request).await?;
        let Some(input) = completion.tool_input else {
            return Ok(None);
        };
        let label = input
            .get("classification")
            .and_then(Value::as_str)
            .unwrap_or_default();
        Ok(match label {
            "authenticated_metadata" => Some(SensitivityScore::AuthenticatedMetadata),
            "sensitive_pii_or_owner_data" => Some(SensitivityScore::SensitivePiiOrOwnerData),
            _ => None,
        })
    }
}

pub struct MatrixSweep {
    client: reqwest::Client,
    auth: AuthContext,
    triage: Option<Arc<dyn SensitivityTriage>>,
}

impl MatrixSweep {
    pub fn new(auth: AuthContext) -> Self {
        Self {
            client: http::client(),
            auth,
            triage: None,
        }
    }

    pub fn with_triage(mut self, triage: Arc<dyn SensitivityTriage>) -> Self {
        self.triage = Some(triage);
        self
    }

    async fn resolve_sensitivity(&self, probe: &Probe, marker: Option<&str>) -> SensitivityScore {
        let assessment = assess_response(&probe.body);
        if !assessment.ambiguous {
            return assessment.score;
        }
        let Some(triage) = &self.triage else {
            return assessment.score;
        };
        let input = ResponseSummaryInput::new(probe.status, &probe.headers, &probe.text);
        let input = match marker {
            Some(marker) => input.with_marker(marker),
            None => input,
        };
        let summary = summarize_response(&input);
        match triage.classify(&summary).await {
            Ok(Some(score))
                if matches!(
                    score,
                    SensitivityScore::AuthenticatedMetadata
                        | SensitivityScore::SensitivePiiOrOwnerData
                ) =>
            {
                score
            }
            _ => assessment.score,
        }
    }

    fn probe_summary(probe: &Probe) -> String {
        summarize_response(&ResponseSummaryInput::new(
            probe.status,
            &probe.headers,
            &probe.text,
        ))
    }

    async fn named(
        &self,
        auth: &AuthContext,
        base: &str,
        template: &RequestTemplate,
        role: &str,
        rate: &HostRateLimiter,
    ) -> Result<Option<Probe>, String> {
        if role != ANON && auth.role(role).is_none() {
            return Ok(None);
        }
        rate.acquire(base).await;
        match auth
            .send_named(&self.client, base, template, role, REQUEST_TIMEOUT)
            .await
        {
            Ok(probe) => Ok(Some(probe)),
            Err(feral_auth::AuthError::Tarpit(reason)) => Err(reason),
            Err(_) => Ok(None),
        }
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
            .policy_violation(VulnClass::AuthBypass, OffsetDateTime::now_utc())
            .is_none();
        let idor_allowed = scope
            .policy_violation(VulnClass::Idor, OffsetDateTime::now_utc())
            .is_none();
        if !auth_allowed && !idor_allowed {
            return None;
        }

        let a = auth.role("user_a")?.clone();
        let a_probe = match self.named(auth, base, template, "user_a", rate).await {
            Ok(Some(probe)) => probe,
            Ok(None) => return None,
            Err(reason) => {
                return Some(tarpit_finding(
                    &url,
                    VulnClass::AuthBypass,
                    template,
                    base,
                    &path,
                    &method,
                    &reason,
                ))
            }
        };
        let a_shape = body_shape(&a_probe.body);
        let a_ok = a_probe.is_success() && !a_shape.is_empty();

        let anon = match self.named(auth, base, template, ANON, rate).await {
            Ok(probe) => probe,
            Err(reason) => {
                return Some(tarpit_finding(
                    &url,
                    VulnClass::AuthBypass,
                    template,
                    base,
                    &path,
                    &method,
                    &reason,
                ))
            }
        };
        let expired = match auth.expired_role() {
            Some(role) => {
                rate.acquire(base).await;
                match auth
                    .send(&self.client, base, template, &role, REQUEST_TIMEOUT)
                    .await
                {
                    Ok(probe) => Some(probe),
                    Err(feral_auth::AuthError::Tarpit(reason)) => {
                        return Some(tarpit_finding(
                            &url,
                            VulnClass::AuthBypass,
                            template,
                            base,
                            &path,
                            &method,
                            &reason,
                        ))
                    }
                    Err(_) => None,
                }
            }
            None => None,
        };
        let b = match self.named(auth, base, template, "user_b", rate).await {
            Ok(probe) => probe,
            Err(reason) => {
                return Some(tarpit_finding(
                    &url,
                    VulnClass::Idor,
                    template,
                    base,
                    &path,
                    &method,
                    &reason,
                ))
            }
        };
        let admin = match self.named(auth, base, template, "admin", rate).await {
            Ok(probe) => probe,
            Err(reason) => {
                return Some(tarpit_finding(
                    &url,
                    VulnClass::AuthBypass,
                    template,
                    base,
                    &path,
                    &method,
                    &reason,
                ))
            }
        };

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
                if probe.is_success() && body_shape(&probe.body) == a_shape {
                    if let Some(warning) = crate::decoy::canary_warning(
                        &self.client,
                        auth,
                        Some(scope),
                        base,
                        &probe.body,
                    )
                    .await
                    {
                        return Some(SweepFinding {
                            endpoint: url.clone(),
                            class: VulnClass::AuthBypass,
                            verdict: AttemptResult::Likely,
                            kind: None,
                            evidence: warning,
                            steps,
                            curl: curl.clone(),
                            tokens: 0,
                            response_summary: Some(Self::probe_summary(probe)),
                        });
                    }
                    let ambiguous = assess_response(&probe.body).ambiguous;
                    let sensitivity = if label == "anon" {
                        self.resolve_sensitivity(probe, None).await
                    } else {
                        score_response(&probe.body)
                    };
                    if label == "anon"
                        && sensitivity == SensitivityScore::PublicCatalog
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
                            response_summary: Some(Self::probe_summary(probe)),
                        });
                    }
                    let triage_note = if ambiguous && self.triage.is_some() {
                        format!("; triage_sensitivity={}", sensitivity_label(sensitivity))
                    } else {
                        String::new()
                    };
                    return Some(SweepFinding {
                        endpoint: url.clone(),
                        class: VulnClass::AuthBypass,
                        verdict: AttemptResult::Confirmed,
                        kind: Some(ProofKind::AuthBypass.as_str().to_string()),
                        evidence: format!(
                            "API2:2023 broken authentication: {label} received HTTP {} on {path} with the same JSON structure as user_a{triage_note}",
                            probe.status
                        ),
                        steps,
                        curl: curl.clone(),
                        tokens: 0,
                        response_summary: Some(Self::probe_summary(probe)),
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
                    if let Some(warning) = crate::decoy::canary_warning(
                        &self.client,
                        auth,
                        Some(scope),
                        base,
                        &probe.body,
                    )
                    .await
                    {
                        return Some(SweepFinding {
                            endpoint: url.clone(),
                            class: VulnClass::Idor,
                            verdict: AttemptResult::Likely,
                            kind: None,
                            evidence: warning,
                            steps,
                            curl: curl.clone(),
                            tokens: 0,
                            response_summary: Some(Self::probe_summary(probe)),
                        });
                    }
                    return Some(SweepFinding {
                        endpoint: url.clone(),
                        class: VulnClass::Idor,
                        verdict: AttemptResult::Likely,
                        kind: None,
                        evidence: format!(
                            "API1:2023 unconfirmed BOLA: user_b received HTTP {} on {path} with user_a-owned fields {}; own-object control absent",
                            probe.status,
                            hits.join(", ")
                        ),
                        steps,
                        curl: curl.clone(),
                        tokens: 0,
                        response_summary: Some(Self::probe_summary(probe)),
                    });
                }
            }
        }

        if auth_allowed && path.to_ascii_lowercase().contains("admin") && a_ok {
            let admin_controls = match admin.as_ref() {
                Some(probe) => probe.is_success() && body_shape(&probe.body) == a_shape,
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
                    response_summary: Some(Self::probe_summary(&a_probe)),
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
                response_summary: Some(Self::probe_summary(&a_probe)),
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
            response_summary: Some(Self::probe_summary(&a_probe)),
        })
    }
}

fn tarpit_finding(
    url: &str,
    class: VulnClass,
    template: &RequestTemplate,
    base: &str,
    path: &str,
    method: &str,
    reason: &str,
) -> SweepFinding {
    SweepFinding {
        endpoint: url.to_string(),
        class,
        verdict: AttemptResult::Rejected,
        kind: None,
        evidence: format!("tarpit_or_timeout: {reason}"),
        steps: vec![format!("{method} {path} -> tarpit_or_timeout")],
        curl: Some(template.to_curl(base)),
        tokens: 0,
        response_summary: None,
    }
}

fn sensitivity_label(score: SensitivityScore) -> &'static str {
    match score {
        SensitivityScore::PublicCatalog => "public_catalog",
        SensitivityScore::AuthenticatedMetadata => "authenticated_metadata",
        SensitivityScore::SensitivePiiOrOwnerData => "sensitive_pii_or_owner_data",
    }
}

#[async_trait]
impl SurfaceSweeper for MatrixSweep {
    async fn sweep(
        &self,
        endpoints: &[Endpoint],
        scope: &Scope,
    ) -> Result<Vec<SweepFinding>, FeralError> {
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
            let auth = match self.auth.authenticate(&self.client, base).await {
                Ok(auth) => auth,
                Err(err) => {
                    if let Some(reason) = err.tarpit_reason() {
                        findings.push(SweepFinding {
                            endpoint: base.to_string(),
                            class: VulnClass::AuthBypass,
                            verdict: AttemptResult::Rejected,
                            kind: None,
                            evidence: format!("tarpit_or_timeout: authentication {reason}"),
                            steps: vec![format!(
                                "Authenticate roles against {base} -> tarpit_or_timeout"
                            )],
                            curl: None,
                            tokens: 0,
                            response_summary: None,
                        });
                    }
                    continue;
                }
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
                if route.contains('{') {
                    continue;
                }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::Role;
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::get;
    use axum::Router;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use feral_core::config::{AuthConfig, RoleConfig};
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
        assert!(!assess_response(&catalog).ambiguous);
        let metadata = json!({ "status": "ok", "version": "1.2" });
        assert_eq!(
            score_response(&metadata),
            SensitivityScore::AuthenticatedMetadata
        );
        assert!(assess_response(&metadata).ambiguous);
        let pii = json!({ "data": { "email": "u2@example.test", "owner_id": "2" } });
        assert_eq!(
            score_response(&pii),
            SensitivityScore::SensitivePiiOrOwnerData
        );
        assert!(!assess_response(&pii).ambiguous);
    }

    struct SpyTriage {
        calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        seen: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
        result: SensitivityScore,
    }

    #[async_trait]
    impl SensitivityTriage for SpyTriage {
        async fn classify(&self, summary: &str) -> Result<Option<SensitivityScore>, FeralError> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.seen.lock().expect("lock").push(summary.to_string());
            Ok(Some(self.result))
        }
    }

    #[tokio::test]
    async fn llm_triage_parses_classification_tool_call() {
        use feral_core::planner::ReplayProvider;

        let provider = std::sync::Arc::new(ReplayProvider::from_responses(vec![json!({
            "classification": "sensitive_pii_or_owner_data"
        })]));
        let triage = LlmSensitivityTriage::new(provider);
        let score = triage
            .classify("status=200; content_type=application/json; json_keys=preferences,status")
            .await
            .expect("classify");
        assert_eq!(score, Some(SensitivityScore::SensitivePiiOrOwnerData));
    }

    #[tokio::test]
    async fn triage_model_resolves_ambiguous_metadata_without_confirming_alone() {
        async fn meta() -> (StatusCode, axum::Json<Value>) {
            (
                StatusCode::OK,
                axum::Json(json!({ "status": "ok", "preferences": { "theme": "dark" } })),
            )
        }
        async fn private(headers: HeaderMap) -> (StatusCode, axum::Json<Value>) {
            if headers.contains_key("authorization") {
                (
                    StatusCode::OK,
                    axum::Json(json!({ "status": "ok", "version": "v2" })),
                )
            } else {
                (StatusCode::UNAUTHORIZED, axum::Json(json!({})))
            }
        }
        let app = Router::new()
            .route("/api/meta", get(meta))
            .route("/api/private", get(private));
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
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let sweeper = MatrixSweep::new(auth).with_triage(std::sync::Arc::new(SpyTriage {
            calls: std::sync::Arc::clone(&calls),
            seen: std::sync::Arc::clone(&seen),
            result: SensitivityScore::SensitivePiiOrOwnerData,
        }));
        let scope = Scope::new(vec![base.clone()]);
        let findings = sweeper
            .sweep(
                &[
                    endpoint(&base, "/api/meta"),
                    endpoint(&base, "/api/private"),
                ],
                &scope,
            )
            .await
            .expect("sweep");
        let meta_finding = findings
            .iter()
            .find(|finding| finding.endpoint.ends_with("/api/meta"))
            .expect("meta finding");
        assert_eq!(meta_finding.verdict, AttemptResult::Confirmed);
        assert!(
            meta_finding
                .evidence
                .contains("triage_sensitivity=sensitive_pii_or_owner_data"),
            "{}",
            meta_finding.evidence
        );
        let summary = meta_finding
            .response_summary
            .as_deref()
            .expect("response summary");
        assert!(summary.contains("status=200"), "{summary}");
        assert!(
            summary.contains("json_keys=preferences,status"),
            "{summary}"
        );
        let private_finding = findings
            .iter()
            .find(|finding| finding.endpoint.ends_with("/api/private"))
            .expect("private finding");
        assert_eq!(private_finding.verdict, AttemptResult::Rejected);
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        let seen = seen.lock().expect("lock");
        assert!(seen[0].contains("status=200"), "{:?}", seen[0]);
        assert!(
            seen[0].contains("json_keys=preferences,status"),
            "{:?}",
            seen[0]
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
    async fn user_b_cross_user_read_is_only_likely_bola_without_control() {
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
        assert_eq!(finding.verdict, AttemptResult::Likely);
        assert_eq!(finding.tokens, 0);
    }

    #[tokio::test]
    async fn parameterized_route_is_skipped_before_probing() {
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
            .sweep(&[endpoint(&base, "/api/users/{id}")], &scope)
            .await
            .expect("sweep");
        assert!(
            findings.is_empty(),
            "parameterized routes must not create sweep findings: {findings:?}"
        );
    }

    #[tokio::test]
    async fn shared_authenticated_feed_is_not_confirmed_bola() {
        async fn feed(headers: HeaderMap) -> (StatusCode, axum::Json<Value>) {
            match headers
                .get("authorization")
                .and_then(|value| value.to_str().ok())
            {
                Some("Bearer a") | Some("Bearer b") => (
                    StatusCode::OK,
                    axum::Json(json!({
                        "feed": [{ "id": 1, "owner_id": "1", "title": "team update" }]
                    })),
                ),
                _ => (StatusCode::UNAUTHORIZED, axum::Json(json!({}))),
            }
        }

        let app = Router::new().route("/api/team/feed", get(feed));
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
            .sweep(&[endpoint(&base, "/api/team/feed")], &scope)
            .await
            .expect("sweep");
        let finding = findings.first().expect("finding");
        assert_eq!(finding.class, VulnClass::Idor);
        assert_ne!(finding.verdict, AttemptResult::Confirmed);
    }
}
