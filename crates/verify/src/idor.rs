use async_trait::async_trait;

use harness_core::scope::Scope;
use harness_core::tool::VulnClass;

use crate::auth::{AuthContext, Role};
use crate::diff::{diff_json, identity_hits};
use crate::engine::{Candidate, TargetContext, Verifier};
use crate::error::VerifyError;
use crate::http::{self, missing_identifier, with_last_identifier, Probe};
use crate::proof::{redact_emails, reject_tarpit, ProofArtifact, ProofKind, Verdict};

#[derive(Debug, Default)]
pub struct IdorVerifier {
    client: reqwest::Client,
    scope: Option<Scope>,
}

impl IdorVerifier {
    pub fn new() -> Self {
        Self {
            client: http::client(),
            scope: None,
        }
    }

    pub fn with_scope(mut self, scope: Scope) -> Self {
        self.scope = Some(scope);
        self
    }

    async fn probe(
        &self,
        auth: &AuthContext,
        base: &str,
        template: &crate::auth::RequestTemplate,
        role: &Role,
    ) -> Result<Probe, VerifyError> {
        auth.send(
            &self.client,
            base,
            template,
            role,
            crate::auth::REQUEST_TIMEOUT,
        )
        .await
        .map_err(VerifyError::from)
    }
}

fn accounts(auth: &AuthContext) -> Option<(Role, Role)> {
    let roles = auth.session_roles();
    if roles.len() < 2 {
        return None;
    }
    Some((roles[0].clone(), roles[1].clone()))
}

fn attributable(role: &Role, path: &str) -> Vec<String> {
    let object_id = path
        .split('?')
        .next()
        .unwrap_or(path)
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or_default()
        .to_string();
    role.identity_values()
        .into_iter()
        .filter(|value| value != &object_id)
        .collect()
}

async fn send_as(
    verifier: &IdorVerifier,
    auth: &AuthContext,
    base: &str,
    template: &crate::auth::RequestTemplate,
    role: &Role,
    label: &str,
) -> Result<Probe, VerifyError> {
    verifier
        .probe(auth, base, template, role)
        .await
        .map_err(|err| match err {
            VerifyError::Tarpit(reason) => VerifyError::Tarpit(format!("{label}: {reason}")),
            other => VerifyError::Response(format!("{label} request failed: {other}")),
        })
}

#[async_trait]
impl Verifier for IdorVerifier {
    fn supports(&self, class: VulnClass) -> bool {
        class == VulnClass::Idor
    }

    fn applies(&self, candidate: &Candidate) -> bool {
        candidate.setup.is_none() && self.supports(candidate.class)
    }

    async fn verify(
        &self,
        target: &TargetContext,
        candidate: &Candidate,
    ) -> Result<Option<Verdict>, VerifyError> {
        let Some((a, b)) = accounts(target.auth()) else {
            return Ok(None);
        };
        let base = target.base_url();
        let auth = target.auth();
        let template = candidate.template()?;
        let graphql = crate::graphql::is_graphql(&template);

        let attack_template = template.render(&b.values);
        let attack_path = attack_template.path.clone();
        let b_identifiers = attributable(&b, &attack_path);
        if b_identifiers.is_empty() {
            return Ok(Some(Verdict::rejected(
                "the second role has no captured identifiers, so cross-account data cannot be attributed"
                    .to_string(),
            )));
        }

        let mutating = crate::state_diff::is_mutating(&attack_template, graphql);
        let read_back = if mutating {
            crate::state_diff::read_back_template(&attack_template, graphql)
        } else {
            None
        };
        let attack_url = if attack_template.path.starts_with("http://")
            || attack_template.path.starts_with("https://")
        {
            attack_template.path.clone()
        } else {
            format!("{}{}", base.trim_end_matches('/'), attack_template.path)
        };
        let _mutation_lease = if mutating {
            harness_core::scope::acquire_mutation_lease(&attack_template.method, &attack_url).await
        } else {
            None
        };

        let anon = match send_as(
            self,
            auth,
            base,
            &attack_template,
            &Role::anon(),
            "anonymous control",
        )
        .await
        {
            Ok(probe) => probe,
            Err(err) => return reject_tarpit(err).map(Some),
        };
        if crate::graphql::success(&anon, graphql) {
            if let Some(warning) = crate::decoy::canary_warning(
                &self.client,
                auth,
                self.scope.as_ref(),
                base,
                crate::graphql::payload(&anon, graphql),
            )
            .await
            {
                return Ok(Some(Verdict::likely(warning)));
            }
            return Ok(Some(Verdict::rejected(format!(
                "no authentication boundary: {} {} answered HTTP {} without a session",
                attack_template.method, attack_path, anon.status
            ))));
        }
        if !crate::graphql::denied(&anon, graphql) {
            return Ok(Some(Verdict::rejected(format!(
                "anonymous control returned HTTP {} instead of 401/403 or a login redirect",
                anon.status
            ))));
        }
        let owner_template = read_back.as_ref().unwrap_or(&attack_template);
        let owner_path = owner_template.path.clone();
        let b_view = match send_as(self, auth, base, owner_template, &b, "owner control").await {
            Ok(probe) => probe,
            Err(err) => return reject_tarpit(err).map(Some),
        };
        if !crate::graphql::success(&b_view, graphql)
            || identity_hits(crate::graphql::payload(&b_view, graphql), &b_identifiers).is_empty()
        {
            return Ok(Some(Verdict::rejected(format!(
                "owner control failed: {} {} as {} returned HTTP {} without the owner's identifiers",
                owner_template.method, owner_path, b.name, b_view.status
            ))));
        }
        let pre_state = crate::graphql::payload(&b_view, graphql).clone();

        let attack = match send_as(self, auth, base, &attack_template, &a, "cross-account").await {
            Ok(probe) => probe,
            Err(err) => return reject_tarpit(err).map(Some),
        };
        if !crate::graphql::success(&attack, graphql) {
            return Ok(Some(Verdict::rejected(format!(
                "cross-account denied: {} {} as {} returned HTTP {}",
                attack_template.method, attack_path, a.name, attack.status
            ))));
        }
        let mut state_step = None;
        if let Some(read) = &read_back {
            let post_view =
                match send_as(self, auth, base, read, &b, "post-mutation state control").await {
                    Ok(probe) => probe,
                    Err(err) => return reject_tarpit(err).map(Some),
                };
            let post_state = if graphql {
                crate::graphql::payload(&post_view, graphql)
            } else {
                &post_view.body
            };
            match crate::state_diff::mutation_check(
                &attack_template,
                graphql,
                &pre_state,
                post_state,
            ) {
                crate::state_diff::MutationCheck::Unchanged => {
                    return Ok(Some(Verdict::rejected(format!(
                        "no_state_mutation: {} {} returned HTTP {} to {} but owner state re-read stayed identical (pre HTTP {}, post HTTP {})",
                        attack_template.method,
                        attack_path,
                        attack.status,
                        a.name,
                        b_view.status,
                        post_view.status
                    ))));
                }
                crate::state_diff::MutationCheck::Unattributed => {
                    let diff = diff_json(
                        &crate::state_diff::normalize_volatile(&pre_state),
                        &crate::state_diff::normalize_volatile(post_state),
                    );
                    return Ok(Some(Verdict::likely(format!(
                        "unattributed_state_change: {} {} changed owner state ({}) but the diff does not reflect the probe payload",
                        attack_template.method,
                        attack_path,
                        diff.summary(4)
                    ))));
                }
                crate::state_diff::MutationCheck::Attributed => {}
            }
            state_step = Some(format!(
                "State differential: owner re-read {} {} before HTTP {} and after HTTP {} changed",
                read.method, read.path, b_view.status, post_view.status
            ));
        }
        let attack_payload = crate::graphql::payload(&attack, graphql);
        let leaked = identity_hits(attack_payload, &b_identifiers);
        if leaked.is_empty() {
            return Ok(Some(Verdict::rejected(format!(
                "{} {} returned HTTP {} to {} but exposed none of {}'s identifiers",
                attack_template.method, attack_path, attack.status, a.name, b.name
            ))));
        }
        let own_identifiers = attributable(&a, &attack_path);
        let leaked_own = identity_hits(attack_payload, &own_identifiers);
        if !own_identifiers.is_empty() && !leaked_own.is_empty() && leaked == leaked_own {
            return Ok(Some(Verdict::rejected(
                "the response only carries the requesting account's identifiers".to_string(),
            )));
        }

        let own_template = template.render(&a.values);
        let own_path = if own_template.body != attack_template.body {
            Some(own_template.path.clone())
        } else {
            select_own_path(&own_template, &a, &b, &attack_path)
        };
        let Some(own_path) = own_path else {
            return Ok(Some(Verdict::rejected(
                "no own-object control: the route has no identifier to swap and role A has no numeric identity"
                    .to_string(),
            )));
        };
        let own_template = crate::auth::RequestTemplate {
            path: own_path.clone(),
            ..own_template
        };
        let own = match send_as(self, auth, base, &own_template, &a, "own-object control").await {
            Ok(probe) => probe,
            Err(err) => return reject_tarpit(err).map(Some),
        };
        if !crate::graphql::success(&own, graphql) {
            return Ok(Some(Verdict::rejected(format!(
                "own-object control failed: {} returned HTTP {} to its owner",
                own_path, own.status
            ))));
        }
        if diff_json(attack_payload, crate::graphql::payload(&own, graphql)).equal {
            return Ok(Some(Verdict::rejected(format!(
                "shared resource: {own_path} as {} and {attack_path} as {} return the same document, so there is no per-account ownership boundary",
                a.name, a.name
            ))));
        }
        if !own_identifiers.is_empty()
            && identity_hits(crate::graphql::payload(&own, graphql), &own_identifiers).is_empty()
        {
            return Ok(Some(Verdict::rejected(format!(
                "own-object control at {own_path} did not return {}'s identifiers",
                a.name
            ))));
        }

        let missing_path = attack_path
            .split('?')
            .next()
            .unwrap_or(&attack_path)
            .rsplit('/')
            .next()
            .and_then(missing_identifier)
            .and_then(|missing| with_last_identifier(&attack_path, &missing));
        let missing_status = match missing_path {
            Some(path) => {
                let template = crate::auth::RequestTemplate {
                    path: path.clone(),
                    ..attack_template.clone()
                };
                let missing = match send_as(
                    self,
                    auth,
                    base,
                    &template,
                    &a,
                    "missing-object control",
                )
                .await
                {
                    Ok(probe) => probe,
                    Err(err) => return reject_tarpit(err).map(Some),
                };
                let missing_payload = crate::graphql::payload(&missing, graphql);
                let repeated = crate::graphql::success(&missing, graphql)
                    && identity_hits(missing_payload, &b_identifiers)
                        .into_iter()
                        .any(|value| leaked.contains(&value));
                if crate::graphql::success(&missing, graphql)
                    && !missing.is_empty()
                    && (repeated || diff_json(missing_payload, attack_payload).equal)
                {
                    return Ok(Some(Verdict::rejected(format!(
                        "missing-object control at {path} returned HTTP {} with the attacked object's data",
                        missing.status
                    ))));
                }
                format!("{path} -> HTTP {}", missing.status)
            }
            None => "not applicable (identifier is not numeric)".to_string(),
        };

        let eval = format!(
            "cross-account read: {} {} as {} returned HTTP {} and exposed {}'s identifiers ({}); \
anonymous request -> HTTP {}; owner {} sees the same object (HTTP {}); own-object control {} -> HTTP {}; \
missing-object control: {}; cross-account parity: response matches {}'s own-object view (and differs from {}'s own object)",
            attack_template.method,
            attack_path,
            a.name,
            attack.status,
            b.name,
            leaked.join(", "),
            anon.status,
            b.name,
            b_view.status,
            own_path,
            own.status,
            missing_status,
            b.name,
            a.name
        );

        let curl = attack_template
            .render(&b.values)
            .with_role_headers(&a)
            .to_curl(base);
        let mut steps = vec![
            "Start a fresh isolated target container".to_string(),
            format!(
                "Authenticate roles {} and {} via the configured login flows",
                a.name, b.name
            ),
            format!(
                "{} {} with {} -> HTTP {} (anonymous control HTTP {})",
                attack_template.method, attack_path, a.name, attack.status, anon.status
            ),
            format!(
                "{} {} with {} (owner control) -> HTTP {}",
                owner_template.method, owner_path, b.name, b_view.status
            ),
            format!(
                "{} {} with {} (own-object control) -> HTTP {}",
                own_template.method, own_path, a.name, own.status
            ),
            format!("Missing-object control {missing_status}"),
        ];
        if let Some(step) = state_step {
            steps.push(step);
        }
        steps.extend([
            format!("Replay: {curl}"),
            format!(
                "Candidate technique from the ledger: {}",
                candidate.technique
            ),
        ]);
        if let Some(warning) = crate::decoy::canary_warning(
            &self.client,
            auth,
            self.scope.as_ref(),
            base,
            attack_payload,
        )
        .await
        {
            return Ok(Some(Verdict::likely(warning)));
        }
        let mut proof =
            ProofArtifact::new(ProofKind::DataLeak, redact_emails(&eval), steps)?.with_curl(curl);
        if let Some(warning) = crate::decoy::static_credential_warning(attack_payload) {
            proof = proof.with_warning(warning);
        }
        Ok(Some(Verdict::Confirmed(proof)))
    }
}

fn trailing_numeric(path: &str) -> Option<&str> {
    let last = path
        .split('?')
        .next()?
        .trim_end_matches('/')
        .rsplit('/')
        .next()?;
    (!last.is_empty() && last.chars().all(|ch| ch.is_ascii_digit())).then_some(last)
}

fn select_own_path(
    own_template: &crate::auth::RequestTemplate,
    a: &Role,
    b: &Role,
    attack_path: &str,
) -> Option<String> {
    if own_template.path != attack_path {
        return Some(own_template.path.clone());
    }
    if let Some(path) = key_matched_own_path(a, b, attack_path) {
        return Some(path);
    }
    let value = a.preferred_numeric_value(attack_path)?;
    with_last_identifier(attack_path, &value)
}

fn key_matched_own_path(a: &Role, b: &Role, attack_path: &str) -> Option<String> {
    let segment = trailing_numeric(attack_path)?;
    let key = b
        .values
        .iter()
        .find(|(_, value)| value.as_str() == segment)
        .map(|(key, _)| key)?;
    let own = a.values.get(key)?;
    with_last_identifier(attack_path, own)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::net::SocketAddr;
    use std::sync::Arc;

    use axum::extract::{Path, State};
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use serde_json::{json, Value};

    use super::*;
    use crate::auth::RequestTemplate;

    #[derive(Clone, Copy)]
    enum Mode {
        Vulnerable,
        Protected,
    }

    #[derive(Clone)]
    struct MockState {
        mode: Mode,
        orders: Arc<Vec<(u64, u64)>>,
    }

    fn user(headers: &HeaderMap) -> Option<u64> {
        headers.get("x-user")?.to_str().ok()?.parse().ok()
    }

    async fn order(
        State(state): State<MockState>,
        Path(id): Path<u64>,
        headers: HeaderMap,
    ) -> (StatusCode, Json<Value>) {
        let Some(uid) = user(&headers) else {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "login required" })),
            );
        };
        let Some((owner, _total)) = state.orders.iter().find(|(order, _)| *order == id) else {
            return (StatusCode::NOT_FOUND, Json(json!({ "error": "not found" })));
        };
        if matches!(state.mode, Mode::Protected) && *owner != uid {
            return (StatusCode::FORBIDDEN, Json(json!({ "error": "forbidden" })));
        }
        (
            StatusCode::OK,
            Json(
                json!({ "data": { "id": id, "owner": owner, "email": format!("u{owner}@example.test") } }),
            ),
        )
    }

    async fn catalog(Path(_id): Path<u64>, headers: HeaderMap) -> (StatusCode, Json<Value>) {
        if user(&headers).is_none() {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "login required" })),
            );
        }
        (
            StatusCode::OK,
            Json(json!({
                "data": { "id": 2, "owner": 2, "email": "u2@example.test", "title": "catalog item" }
            })),
        )
    }

    async fn graphql(headers: HeaderMap, body: String) -> Json<Value> {
        if user(&headers).is_none() {
            return Json(json!({ "errors": [{ "message": "forbidden" }] }));
        }
        let request: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
        let Some(id) = request
            .pointer("/variables/id")
            .and_then(Value::as_str)
            .and_then(|value| value.parse::<u64>().ok())
        else {
            return Json(json!({ "errors": [{ "message": "bad request" }] }));
        };
        Json(json!({ "data": { "secretOrder": {
            "id": id, "owner": id, "email": format!("u{id}@example.test")
        } } }))
    }

    async fn spawn(state: MockState) -> String {
        let router = Router::new()
            .route("/orders/{id}", get(order))
            .route("/catalog/{id}", get(catalog))
            .route("/graphql", post(graphql))
            .with_state(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        format!("http://{addr}")
    }

    fn auth() -> AuthContext {
        AuthContext::default()
            .with_role(Role {
                name: "user_a".to_string(),
                headers: [("x-user".to_string(), "1".to_string())]
                    .into_iter()
                    .collect(),
                values: [
                    ("uid".to_string(), "1".to_string()),
                    ("email".to_string(), "u1@example.test".to_string()),
                ]
                .into_iter()
                .collect(),
            })
            .with_role(Role {
                name: "user_b".to_string(),
                headers: [("x-user".to_string(), "2".to_string())]
                    .into_iter()
                    .collect(),
                values: [
                    ("uid".to_string(), "2".to_string()),
                    ("email".to_string(), "u2@example.test".to_string()),
                ]
                .into_iter()
                .collect(),
            })
    }

    fn candidate() -> Candidate {
        Candidate {
            target: "http://127.0.0.1".to_string(),
            location: "/orders/2".to_string(),
            class: VulnClass::Idor,
            technique: "read another account's order".to_string(),
            request: None,
            setup: None,
        }
    }

    #[tokio::test]
    async fn confirms_cross_account_read_with_controls() {
        let base = spawn(MockState {
            mode: Mode::Vulnerable,
            orders: Arc::new(vec![(1, 10), (2, 42)]),
        })
        .await;
        let context = TargetContext::new(&base, None).with_auth(auth());

        let verdict = IdorVerifier::new()
            .verify(&context, &candidate())
            .await
            .expect("verify")
            .expect("idor recipe");

        match verdict {
            Verdict::Confirmed(proof) => {
                assert_eq!(proof.kind, ProofKind::DataLeak);
                assert!(proof.evidence.contains("cross-account read"));
                assert!(proof.evidence.contains("own-object control"));
                assert!(proof.evidence.contains("anonymous request -> HTTP 401"));
                assert!(proof.curl.is_some());
                assert!(!proof.evidence.contains("u2@example.test"));
            }
            Verdict::Rejected { reason } => panic!("expected confirmation: {reason}"),
            other => panic!("unexpected verdict: {other:?}"),
        }
    }

    #[tokio::test]
    async fn discards_a_correctly_scoped_endpoint() {
        let base = spawn(MockState {
            mode: Mode::Protected,
            orders: Arc::new(vec![(1, 10), (2, 42)]),
        })
        .await;
        let context = TargetContext::new(&base, None).with_auth(auth());

        let verdict = IdorVerifier::new()
            .verify(&context, &candidate())
            .await
            .expect("verify")
            .expect("idor recipe");
        assert!(
            matches!(verdict, Verdict::Rejected { .. }),
            "protected endpoint must be discarded, got {verdict:?}"
        );
    }

    #[tokio::test]
    async fn discards_authenticated_shared_resource_with_identical_bodies() {
        let base = spawn(MockState {
            mode: Mode::Vulnerable,
            orders: Arc::new(vec![(1, 10), (2, 42)]),
        })
        .await;
        let verifier = IdorVerifier::new();
        let template = RequestTemplate::get("/catalog/2");
        let user_a = auth().role("user_a").cloned().expect("user_a");
        let user_b = auth().role("user_b").cloned().expect("user_b");

        let a_view = verifier
            .probe(&auth(), &base, &template, &user_a)
            .await
            .expect("a");
        let b_view = verifier
            .probe(&auth(), &base, &template, &user_b)
            .await
            .expect("b");
        assert!(a_view.is_success() && b_view.is_success());
        assert!(
            diff_json(&a_view.body, &b_view.body).equal,
            "the fixture must return identical JSON to both accounts"
        );

        let context = TargetContext::new(&base, None).with_auth(auth());
        let mut candidate = candidate();
        candidate.location = "/catalog/2".to_string();

        match verifier.verify(&context, &candidate).await.expect("verify") {
            Some(Verdict::Rejected { reason }) => assert!(
                reason.contains("shared resource"),
                "expected the shared-resource reason, got: {reason}"
            ),
            other => panic!("a shared authenticated resource must be discarded, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn without_two_roles_the_row_stays_pending() {
        let base = spawn(MockState {
            mode: Mode::Vulnerable,
            orders: Arc::new(vec![(1, 10), (2, 42)]),
        })
        .await;
        let context = TargetContext::new(&base, None).with_auth(
            AuthContext::default().with_role(Role {
                name: "user_a".to_string(),
                headers: [("x-user".to_string(), "1".to_string())]
                    .into_iter()
                    .collect(),
                values: [
                    ("uid".to_string(), "1".to_string()),
                    ("email".to_string(), "u1@example.test".to_string()),
                ]
                .into_iter()
                .collect(),
            }),
        );
        assert!(IdorVerifier::new()
            .verify(&context, &candidate())
            .await
            .expect("verify")
            .is_none());
    }

    #[test]
    fn key_matching_picks_the_capture_named_by_the_attack_segment() {
        let a = Role {
            name: "user_a".to_string(),
            headers: BTreeMap::new(),
            values: [
                ("basket".to_string(), "7".to_string()),
                ("uid".to_string(), "22".to_string()),
            ]
            .into_iter()
            .collect(),
        };
        let b = Role {
            name: "user_b".to_string(),
            headers: BTreeMap::new(),
            values: [
                ("basket".to_string(), "6".to_string()),
                ("uid".to_string(), "23".to_string()),
            ]
            .into_iter()
            .collect(),
        };
        assert_eq!(
            key_matched_own_path(&a, &b, "/rest/basket/6").as_deref(),
            Some("/rest/basket/7")
        );
    }

    #[test]
    fn explicit_placeholder_templates_take_precedence_over_key_matching() {
        let a = Role {
            name: "user_a".to_string(),
            headers: BTreeMap::new(),
            values: [
                ("uid".to_string(), "99".to_string()),
                ("basket".to_string(), "7".to_string()),
            ]
            .into_iter()
            .collect(),
        };
        let b = Role {
            name: "user_b".to_string(),
            headers: BTreeMap::new(),
            values: [
                ("uid".to_string(), "6".to_string()),
                ("basket".to_string(), "6".to_string()),
            ]
            .into_iter()
            .collect(),
        };
        let template = RequestTemplate::get("/users/{uid}");
        let attack_path = template.render(&b.values).path;
        let own_template = template.render(&a.values);
        assert_eq!(
            select_own_path(&own_template, &a, &b, &attack_path).as_deref(),
            Some("/users/99")
        );
    }

    #[derive(Clone)]
    struct MutateState {
        orders: Arc<std::sync::Mutex<BTreeMap<u64, u64>>>,
        noop: bool,
    }

    async fn mutate_order(
        State(state): State<MutateState>,
        Path(id): Path<u64>,
        headers: HeaderMap,
        Json(body): Json<Value>,
    ) -> (StatusCode, Json<Value>) {
        let Some(_uid) = user(&headers) else {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "login required" })),
            );
        };
        let new_total = body.get("total").and_then(Value::as_u64).unwrap_or(0);
        if !state.noop {
            state.orders.lock().unwrap().insert(id, new_total);
        }
        let total = *state.orders.lock().unwrap().get(&id).unwrap_or(&0);
        (
            StatusCode::OK,
            Json(json!({
                "data": {
                    "id": id,
                    "owner": id,
                    "email": format!("u{id}@example.test"),
                    "total": total
                }
            })),
        )
    }

    async fn read_order_state(
        State(state): State<MutateState>,
        Path(id): Path<u64>,
        headers: HeaderMap,
    ) -> (StatusCode, Json<Value>) {
        let Some(_uid) = user(&headers) else {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "login required" })),
            );
        };
        let total = *state.orders.lock().unwrap().get(&id).unwrap_or(&0);
        (
            StatusCode::OK,
            Json(json!({
                "data": {
                    "id": id,
                    "owner": id,
                    "email": format!("u{id}@example.test"),
                    "total": total
                }
            })),
        )
    }

    async fn spawn_mutating(noop: bool) -> String {
        let state = MutateState {
            orders: Arc::new(std::sync::Mutex::new(
                [(1u64, 10u64), (2, 42)].into_iter().collect(),
            )),
            noop,
        };
        let router = Router::new()
            .route("/orders/{id}", get(read_order_state).patch(mutate_order))
            .with_state(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        format!("http://{addr}")
    }

    fn mutating_candidate() -> Candidate {
        Candidate {
            target: "http://127.0.0.1".to_string(),
            location: "/orders/2".to_string(),
            class: VulnClass::Idor,
            technique: "mutate another account's order".to_string(),
            request: Some(RequestTemplate {
                method: "PATCH".to_string(),
                path: "/orders/2".to_string(),
                headers: BTreeMap::new(),
                body: Some(json!({ "total": 99 })),
            }),
            setup: None,
        }
    }

    #[tokio::test]
    async fn mutating_bola_with_unchanged_state_is_rejected() {
        let base = spawn_mutating(true).await;
        let context = TargetContext::new(&base, None).with_auth(auth());
        let verdict = IdorVerifier::new()
            .verify(&context, &mutating_candidate())
            .await
            .expect("verify")
            .expect("idor recipe");
        match verdict {
            Verdict::Rejected { reason } => {
                assert!(reason.contains("no_state_mutation"), "got {reason}");
            }
            other => panic!("200 OK without state change must be rejected, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn mutating_bola_with_changed_state_is_confirmed() {
        let base = spawn_mutating(false).await;
        let context = TargetContext::new(&base, None).with_auth(auth());
        let verdict = IdorVerifier::new()
            .verify(&context, &mutating_candidate())
            .await
            .expect("verify")
            .expect("idor recipe");
        match verdict {
            Verdict::Confirmed(proof) => {
                assert!(proof.evidence.contains("cross-account"));
                assert!(proof
                    .reproducible_steps
                    .iter()
                    .any(|step| step.contains("State differential")));
            }
            other => panic!("state-changing BOLA must confirm, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn confirms_a_graphql_bola_that_returns_http_200_with_data() {
        let base = spawn(MockState {
            mode: Mode::Protected,
            orders: Arc::new(vec![(1, 10), (2, 42)]),
        })
        .await;
        let context = TargetContext::new(&base, None).with_auth(auth());
        let template = RequestTemplate {
            method: "POST".to_string(),
            path: "/graphql".to_string(),
            headers: [("Content-Type".to_string(), "application/json".to_string())]
                .into_iter()
                .collect(),
            body: Some(json!({
                "query": "query($id: ID!){ secretOrder(id: $id){ id owner email } }",
                "variables": { "id": "{{uid}}" }
            })),
        };
        let mut candidate = candidate();
        candidate.location = "/graphql".to_string();
        candidate.request = Some(template);

        match IdorVerifier::new()
            .verify(&context, &candidate)
            .await
            .expect("verify")
            .expect("idor recipe")
        {
            Verdict::Confirmed(proof) => {
                assert!(proof.evidence.contains("cross-account read"));
                assert!(proof.evidence.contains("anonymous request -> HTTP 200"));
                assert!(proof.curl.is_some());
            }
            Verdict::Rejected { reason } => panic!("expected confirmation: {reason}"),
            other => panic!("unexpected verdict: {other:?}"),
        }
    }
}
