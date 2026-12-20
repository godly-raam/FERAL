use async_trait::async_trait;

use harness_core::scope::Scope;
use harness_core::tool::VulnClass;

use crate::auth::{AuthContext, RequestTemplate, Role};
use crate::diff::{diff_json, identity_hits};
use crate::engine::{Candidate, TargetContext, Verifier};
use crate::error::VerifyError;
use crate::http::{self, Probe};
use crate::proof::{redact_emails, reject_tarpit, ProofArtifact, ProofKind, Verdict};

const MAX_SUMMARY: usize = 6;

#[derive(Debug, Default)]
pub struct AuthBypassVerifier {
    client: reqwest::Client,
    scope: Option<Scope>,
}

impl AuthBypassVerifier {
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
        template: &RequestTemplate,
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

struct Accounts {
    low: Role,
    other: Option<Role>,
    admin: Option<Role>,
}

fn accounts(auth: &AuthContext) -> Option<Accounts> {
    let roles = auth.session_roles();
    let low = (*roles.first()?).clone();
    let other = roles
        .iter()
        .find(|role| role.name != low.name && role.name != "admin")
        .map(|role| (*role).clone());
    let admin = auth.role("admin").cloned();
    Some(Accounts {
        low: low.clone(),
        other,
        admin,
    })
}

#[async_trait]
impl Verifier for AuthBypassVerifier {
    fn supports(&self, class: VulnClass) -> bool {
        class == VulnClass::AuthBypass
    }

    async fn verify(
        &self,
        target: &TargetContext,
        candidate: &Candidate,
    ) -> Result<Option<Verdict>, VerifyError> {
        let Some(accounts) = accounts(target.auth()) else {
            return Ok(None);
        };
        let base = target.base_url();
        let template = candidate.template()?;
        let graphql = crate::graphql::is_graphql(&template);

        let auth = target.auth();
        let anon = match self.probe(auth, base, &template, &Role::anon()).await {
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
                template.method, template.path, anon.status
            ))));
        }
        if !crate::graphql::denied(&anon, graphql) {
            return Ok(Some(Verdict::rejected(format!(
                "unauthenticated control returned HTTP {} instead of 401/403 or a login redirect",
                anon.status
            ))));
        }

        if let Some(other) = &accounts.other {
            let other_identifiers = other.identity_values();
            if !other_identifiers.is_empty() {
                let attack_template = template.render(&other.values);
                let own_template = template.render(&accounts.low.values);
                if attack_template.path != own_template.path
                    || attack_template.path != template.path
                    || attack_template.body != own_template.body
                {
                    let attack = match self
                        .probe(auth, base, &attack_template, &accounts.low)
                        .await
                    {
                        Ok(probe) => probe,
                        Err(err) => return reject_tarpit(err).map(Some),
                    };
                    let owner = match self.probe(auth, base, &attack_template, other).await {
                        Ok(probe) => probe,
                        Err(err) => return reject_tarpit(err).map(Some),
                    };
                    if crate::graphql::success(&attack, graphql)
                        && crate::graphql::success(&owner, graphql)
                        && !identity_hits(
                            crate::graphql::payload(&attack, graphql),
                            &other_identifiers,
                        )
                        .is_empty()
                    {
                        let diff = diff_json(
                            crate::graphql::payload(&attack, graphql),
                            crate::graphql::payload(&owner, graphql),
                        );
                        let eval = format!(
                            "horizontal privilege bypass: {} {} as {} returned HTTP {} with {}'s identifiers; \
the owner {} receives HTTP {}; anonymous request -> HTTP {}; structural diff: {}",
                            attack_template.method,
                            attack_template.path,
                            accounts.low.name,
                            attack.status,
                            other.name,
                            other.name,
                            owner.status,
                            anon.status,
                            diff.summary(MAX_SUMMARY)
                        );
                        let curl = attack_template
                            .with_role_headers(&accounts.low)
                            .to_curl(base);
                        if let Some(warning) = crate::decoy::canary_warning(
                            &self.client,
                            auth,
                            self.scope.as_ref(),
                            base,
                            crate::graphql::payload(&attack, graphql),
                        )
                        .await
                        {
                            return Ok(Some(Verdict::likely(warning)));
                        }
                        let mut proof = ProofArtifact::new(
                            ProofKind::AuthBypass,
                            redact_emails(&eval),
                            vec![
                                "Start a fresh isolated target container".to_string(),
                                format!(
                                    "Authenticate {} and {} via the configured login flows",
                                    accounts.low.name, other.name
                                ),
                                format!(
                                    "{} {} with no session -> HTTP {}",
                                    template.method, template.path, anon.status
                                ),
                                format!(
                                    "{} {} with {} -> HTTP {} exposing {}'s identifiers",
                                    attack_template.method,
                                    attack_template.path,
                                    accounts.low.name,
                                    attack.status,
                                    other.name
                                ),
                                format!("Replay: {curl}"),
                                format!(
                                    "Candidate technique from the ledger: {}",
                                    candidate.technique
                                ),
                            ],
                        )?
                        .with_curl(curl);
                        if let Some(warning) = crate::decoy::static_credential_warning(
                            crate::graphql::payload(&attack, graphql),
                        ) {
                            proof = proof.with_warning(warning);
                        }
                        return Ok(Some(Verdict::Confirmed(proof)));
                    }
                }
            }
        }

        let user = match self.probe(auth, base, &template, &accounts.low).await {
            Ok(probe) => probe,
            Err(err) => return reject_tarpit(err).map(Some),
        };
        if !crate::graphql::success(&user, graphql) {
            return Ok(Some(Verdict::rejected(format!(
                "correctly protected: {} {} returned HTTP {} to {} after HTTP {} anonymously",
                template.method, template.path, user.status, accounts.low.name, anon.status
            ))));
        }

        let mut privileged: Vec<(String, Vec<String>)> = Vec::new();
        let user_payload = crate::graphql::payload(&user, graphql);
        if let Some(other) = &accounts.other {
            let hits = identity_hits(user_payload, &other.identity_values());
            if !hits.is_empty() {
                privileged.push((other.name.clone(), hits));
            }
        }
        if let Some(admin) = &accounts.admin {
            let hits = identity_hits(user_payload, &admin.identity_values());
            if !hits.is_empty() {
                privileged.push((admin.name.clone(), hits));
            }
        }
        if privileged.is_empty() {
            return Ok(Some(Verdict::rejected(format!(
                "{} {} returned HTTP {} to {} but exposed no other account's identifiers ({} byte body)",
                template.method,
                template.path,
                user.status,
                accounts.low.name,
                user.bytes
            ))));
        }

        let described = privileged
            .iter()
            .map(|(role, hits)| format!("{role} ({})", hits.join(", ")))
            .collect::<Vec<_>>()
            .join("; ");
        let eval = format!(
            "vertical privilege bypass: {} {} returned HTTP {} to {} and exposed identifiers belonging to {described}; \
the same request without a session returned HTTP {}",
            template.method, template.path, user.status, accounts.low.name, anon.status
        );
        if let Some(warning) = crate::decoy::canary_warning(
            &self.client,
            auth,
            self.scope.as_ref(),
            base,
            user_payload,
        )
        .await
        {
            return Ok(Some(Verdict::likely(warning)));
        }
        let curl = template.with_role_headers(&accounts.low).to_curl(base);
        let mut proof = ProofArtifact::new(
            ProofKind::AuthBypass,
            redact_emails(&eval),
            vec![
                "Start a fresh isolated target container".to_string(),
                format!(
                    "Authenticate {} via the configured login flow",
                    accounts.low.name
                ),
                format!(
                    "{} {} with no session -> HTTP {}",
                    template.method, template.path, anon.status
                ),
                format!(
                    "{} {} with {} -> HTTP {} exposing {described}",
                    template.method, template.path, accounts.low.name, user.status
                ),
                format!("Replay: {curl}"),
                format!(
                    "Candidate technique from the ledger: {}",
                    candidate.technique
                ),
            ],
        )?
        .with_curl(curl);
        if let Some(warning) = crate::decoy::static_credential_warning(user_payload) {
            proof = proof.with_warning(warning);
        }
        Ok(Some(Verdict::Confirmed(proof)))
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use axum::extract::{Path, State};
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use serde_json::{json, Value};

    use super::*;
    use crate::auth::Role;

    #[derive(Clone, Copy)]
    enum Mode {
        DirectoryLeak,
        Protected,
    }

    async fn directory(State(mode): State<Mode>, headers: HeaderMap) -> (StatusCode, Json<Value>) {
        if !headers.contains_key("x-user") {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "login required" })),
            );
        }
        match mode {
            Mode::Protected => (
                StatusCode::FORBIDDEN,
                Json(json!({ "error": "admin only" })),
            ),
            Mode::DirectoryLeak => (
                StatusCode::OK,
                Json(json!({ "data": [
                    { "id": 1, "email": "a@example.test", "role": "customer" },
                    { "id": 2, "email": "b@example.test", "role": "admin" }
                ] })),
            ),
        }
    }

    async fn order(Path(id): Path<u64>, headers: HeaderMap) -> (StatusCode, Json<Value>) {
        let Some(uid) = headers
            .get("x-user")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<u64>().ok())
        else {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "login required" })),
            );
        };
        if uid == 1 && id == 2 {
            return (
                StatusCode::OK,
                Json(json!({ "data": { "id": 2, "email": "b@example.test" } })),
            );
        }
        if uid == id {
            return (
                StatusCode::OK,
                Json(json!({ "data": { "id": id, "email": format!("u{uid}@example.test") } })),
            );
        }
        (StatusCode::FORBIDDEN, Json(json!({ "error": "forbidden" })))
    }

    async fn guarded() -> Json<Value> {
        Json(json!({ "errors": [{ "message": "forbidden" }] }))
    }

    async fn spawn(mode: Mode) -> String {
        let router = Router::new()
            .route("/directory", get(directory))
            .route("/orders/{id}", get(order))
            .route("/graphql", post(guarded))
            .with_state(mode);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        format!("http://{addr}")
    }

    fn auth() -> AuthContext {
        AuthContext::default()
            .with_role(Role::anon())
            .with_role(Role {
                name: "user_a".to_string(),
                headers: [("x-user".to_string(), "1".to_string())]
                    .into_iter()
                    .collect(),
                values: [("email".to_string(), "a@example.test".to_string())]
                    .into_iter()
                    .collect(),
            })
            .with_role(Role {
                name: "user_b".to_string(),
                headers: [("x-user".to_string(), "2".to_string())]
                    .into_iter()
                    .collect(),
                values: [("email".to_string(), "b@example.test".to_string())]
                    .into_iter()
                    .collect(),
            })
    }

    fn candidate(location: &str) -> Candidate {
        Candidate {
            target: "http://127.0.0.1".to_string(),
            location: location.to_string(),
            class: VulnClass::AuthBypass,
            technique: "call an admin-only endpoint with a low-privilege session".to_string(),
            request: None,
            setup: None,
        }
    }

    #[tokio::test]
    async fn confirms_the_account_directory_read() {
        let base = spawn(Mode::DirectoryLeak).await;
        let context = TargetContext::new(&base, None).with_auth(auth());

        let verdict = AuthBypassVerifier::new()
            .verify(&context, &candidate("/directory"))
            .await
            .expect("verify")
            .expect("auth_bypass recipe");

        match verdict {
            Verdict::Confirmed(proof) => {
                assert_eq!(proof.kind, ProofKind::AuthBypass);
                assert!(proof.evidence.contains("vertical privilege bypass"));
                assert!(proof.evidence.contains("HTTP 401"));
                assert!(proof.curl.is_some());
                assert!(!proof.evidence.contains("b@example.test"));
            }
            Verdict::Rejected { reason } => panic!("expected confirmation: {reason}"),
            other => panic!("unexpected verdict: {other:?}"),
        }
    }

    #[tokio::test]
    async fn discards_an_endpoint_that_denies_both_states() {
        let base = spawn(Mode::Protected).await;
        let context = TargetContext::new(&base, None).with_auth(auth());
        let verdict = AuthBypassVerifier::new()
            .verify(&context, &candidate("/directory"))
            .await
            .expect("verify")
            .expect("auth_bypass recipe");
        assert!(matches!(verdict, Verdict::Rejected { .. }));
    }

    #[tokio::test]
    async fn discards_a_graphql_resolver_that_answers_http_200_with_errors() {
        let base = spawn(Mode::Protected).await;
        let context = TargetContext::new(&base, None).with_auth(auth());
        let mut candidate = candidate("/graphql");
        candidate.request = Some(RequestTemplate {
            method: "POST".to_string(),
            path: "/graphql".to_string(),
            headers: [("Content-Type".to_string(), "application/json".to_string())]
                .into_iter()
                .collect(),
            body: Some(json!({ "query": "{ adminUsers { email } }" })),
        });

        match AuthBypassVerifier::new()
            .verify(&context, &candidate)
            .await
            .expect("verify")
            .expect("auth_bypass recipe")
        {
            Verdict::Rejected { reason } => assert!(
                reason.contains("correctly protected"),
                "expected the protected reason, got: {reason}"
            ),
            other => panic!("a GraphQL errors payload must be discarded, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn confirms_a_horizontal_read_through_the_other_role_template() {
        let base = spawn(Mode::Protected).await;
        let context = TargetContext::new(&base, None).with_auth(auth());
        let verdict = AuthBypassVerifier::new()
            .verify(&context, &candidate("/orders/2"))
            .await
            .expect("verify")
            .expect("auth_bypass recipe");
        assert!(
            matches!(verdict, Verdict::Confirmed(_)),
            "cross-account order read must confirm, got {verdict:?}"
        );
    }
}
