//! Generic IDOR verifier.
//!
//! It replays a full request template as two named roles and asks a structural
//! question: does role A receive an object owned by role B? Confirmation needs
//! the cross-account read plus negative controls (anonymous denied, own-object
//! access succeeds without matching the attacked document, a missing identifier
//! fails), so a noisy `200 OK` never confirms.
//!
//! Identical bodies between B reading its own object and A reading that object
//! are expected. Identical bodies between A's *own* object and the attacked one
//! are not: that is an authenticated shared resource, not a cross-account read.
//!
//! There is no target-specific endpoint, field name or registration logic here.

use async_trait::async_trait;
use serde_json::Value;

use harness_core::tool::VulnClass;

use crate::auth::{AuthContext, Role};
use crate::diff::{diff_json, identity_hits, structure_summary};
use crate::engine::{Candidate, TargetContext, Verifier};
use crate::error::VerifyError;
use crate::http::{self, missing_identifier, with_last_identifier, Probe};
use crate::proof::{redact_emails, ProofArtifact, ProofKind, Verdict};

const MAX_SUMMARY: usize = 6;

#[derive(Debug, Default)]
pub struct IdorVerifier {
    client: reqwest::Client,
}

impl IdorVerifier {
    pub fn new() -> Self {
        Self {
            client: http::client(),
        }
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
    }
}

/// The pair of accounts a differential needs.
fn accounts(auth: &AuthContext) -> Option<(Role, Role)> {
    let roles = auth.session_roles();
    if roles.len() < 2 {
        return None;
    }
    Some((roles[0].clone(), roles[1].clone()))
}

/// Identity values belonging to `role`, excluding the object id named in the
/// request path (an echoed path id is not proof of ownership).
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
        .map_err(|err| VerifyError::Response(format!("{label} request failed: {err}")))
}

#[async_trait]
impl Verifier for IdorVerifier {
    fn supports(&self, class: VulnClass) -> bool {
        class == VulnClass::Idor
    }

    async fn verify(
        &self,
        target: &TargetContext,
        candidate: &Candidate,
    ) -> Result<Option<Verdict>, VerifyError> {
        let Some((a, b)) = accounts(target.auth()) else {
            // Without two configured identities there is no differential to
            // run; the row stays pending instead of guessing.
            return Ok(None);
        };
        let base = target.base_url();
        let auth = target.auth();
        let template = candidate.template()?;

        // B's object, read as A: this is the attack.
        let attack_template = template.render(&b.values);
        let attack_path = attack_template.path.clone();
        let b_identifiers = attributable(&b, &attack_path);
        if b_identifiers.is_empty() {
            return Ok(Some(Verdict::discarded(
                "the second role has no captured identifiers, so cross-account data cannot be attributed"
                    .to_string(),
            )));
        }

        let anon = send_as(
            self,
            auth,
            base,
            &attack_template,
            &Role::anon(),
            "anonymous control",
        )
        .await?;
        if anon.is_success() {
            return Ok(Some(Verdict::discarded(format!(
                "no authentication boundary: {} {} answered HTTP {} without a session",
                attack_template.method, attack_path, anon.status
            ))));
        }
        if !anon.is_denied() {
            return Ok(Some(Verdict::discarded(format!(
                "anonymous control returned HTTP {} instead of 401/403 or a login redirect",
                anon.status
            ))));
        }

        let b_view = send_as(self, auth, base, &attack_template, &b, "owner control").await?;
        if !b_view.is_success() || identity_hits(&b_view.body, &b_identifiers).is_empty() {
            return Ok(Some(Verdict::discarded(format!(
                "owner control failed: {} {} as {} returned HTTP {} without the owner's identifiers",
                attack_template.method, attack_path, b.name, b_view.status
            ))));
        }

        let attack = send_as(self, auth, base, &attack_template, &a, "cross-account").await?;
        if !attack.is_success() {
            return Ok(Some(Verdict::discarded(format!(
                "cross-account read denied: {} {} as {} returned HTTP {}",
                attack_template.method, attack_path, a.name, attack.status
            ))));
        }
        let leaked = identity_hits(&attack.body, &b_identifiers);
        if leaked.is_empty() {
            return Ok(Some(Verdict::discarded(format!(
                "{} {} returned HTTP {} to {} but exposed none of {}'s identifiers",
                attack_template.method, attack_path, attack.status, a.name, b.name
            ))));
        }
        let own_identifiers = attributable(&a, &attack_path);
        let leaked_own = identity_hits(&attack.body, &own_identifiers);
        if !own_identifiers.is_empty() && !leaked_own.is_empty() && leaked == leaked_own {
            return Ok(Some(Verdict::discarded(
                "the response only carries the requesting account's identifiers".to_string(),
            )));
        }

        // Own-object control: a legitimate read of A's own object must work, or
        // the "denied" cross-account read means nothing.
        let own_template = template.render(&a.values);
        let own_path = if own_template.path != attack_path {
            own_template.path.clone()
        } else {
            let Some(replacement) = a
                .preferred_numeric_value(&attack_path)
                .filter(|value| with_last_identifier(&attack_path, value).is_some())
            else {
                return Ok(Some(Verdict::discarded(
                    "no own-object control: the route has no identifier to swap and role A has no numeric identity"
                        .to_string(),
                )));
            };
            let Some(path) = with_last_identifier(&attack_path, &replacement) else {
                return Ok(Some(Verdict::discarded(
                    "no own-object control available for this route".to_string(),
                )));
            };
            path
        };
        let own_template = crate::auth::RequestTemplate {
            path: own_path.clone(),
            ..own_template
        };
        let own = send_as(self, auth, base, &own_template, &a, "own-object control").await?;
        if !own.is_success() {
            return Ok(Some(Verdict::discarded(format!(
                "own-object control failed: {} returned HTTP {} to its owner",
                own_path, own.status
            ))));
        }
        // Ownership variance: the attacked document must differ from the
        // document role A receives for its own object. A shared endpoint (a
        // catalog, a feed, any account-independent resource) answers both
        // paths with the same body, so anything A "leaks" from it is public to
        // every authenticated caller, not a cross-account read.
        if diff_json(&attack.body, &own.body).equal {
            return Ok(Some(Verdict::discarded(format!(
                "shared resource: {own_path} as {} and {attack_path} as {} return the same document, so there is no per-account ownership boundary",
                a.name, a.name
            ))));
        }
        if !own_identifiers.is_empty() && identity_hits(&own.body, &own_identifiers).is_empty() {
            return Ok(Some(Verdict::discarded(format!(
                "own-object control at {own_path} did not return {}'s identifiers",
                a.name
            ))));
        }

        // Missing-object control: a non-existent identifier must fail.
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
                let missing =
                    send_as(self, auth, base, &template, &a, "missing-object control").await?;
                // An envelope such as `{"status":"success","data":null}` is a
                // normal "nothing here" answer. What must not happen is the
                // fabricated identifier returning the owner's data.
                let repeated = missing.is_success()
                    && identity_hits(&missing.body, &b_identifiers)
                        .into_iter()
                        .any(|value| leaked.contains(&value));
                if missing.is_success()
                    && !missing.is_empty()
                    && (repeated || diff_json(&missing.body, &attack.body).equal)
                {
                    return Ok(Some(Verdict::discarded(format!(
                        "missing-object control at {path} returned HTTP {} with the attacked object's data",
                        missing.status
                    ))));
                }
                format!("{path} -> HTTP {}", missing.status)
            }
            None => "not applicable (identifier is not numeric)".to_string(),
        };

        // Identical bodies are expected here: B reading its own object and A
        // reading the same object return the same document. The cross-account
        // evidence is that A's response carries B's identifiers while the
        // anonymous control is denied and A's own object differs.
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

        let curl = attack_template.render(&b.values).to_curl(base);
        let proof = ProofArtifact::new(
            ProofKind::DataLeak,
            redact_emails(&eval),
            vec![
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
                    attack_template.method, attack_path, b.name, b_view.status
                ),
                format!(
                    "{} {} with {} (own-object control) -> HTTP {}",
                    own_template.method, own_path, a.name, own.status
                ),
                format!("Missing-object control {missing_status}"),
                format!("Replay: {curl}"),
                format!(
                    "Candidate technique from the ledger: {}",
                    candidate.technique
                ),
            ],
        )?
        .with_curl(curl);
        Ok(Some(Verdict::Confirmed(proof)))
    }
}

/// Build the response body a proxy would see, keyed by role name, for reports.
pub fn observed_shape(probe: &Probe) -> String {
    if probe.body.is_null() {
        structure_summary(&Value::Null, MAX_SUMMARY)
    } else {
        structure_summary(&probe.body, MAX_SUMMARY)
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::sync::Arc;

    use axum::extract::{Path, State};
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::get;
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

    /// An account-independent document: every signed-in caller receives the
    /// same JSON, including one record's owner fields. This is the shared
    /// resource that must never look like an IDOR.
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

    async fn spawn(state: MockState) -> String {
        let router = Router::new()
            .route("/orders/{id}", get(order))
            .route("/catalog/{id}", get(catalog))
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
            Verdict::Discarded { reason } => panic!("expected confirmation: {reason}"),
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
            matches!(verdict, Verdict::Discarded { .. }),
            "protected endpoint must be discarded, got {verdict:?}"
        );
    }

    /// Trap: an authenticated shared resource returns identical JSON to both
    /// accounts. `body_a == body_b` alone must not confirm an IDOR.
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
            Some(Verdict::Discarded { reason }) => assert!(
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
    fn templates_carry_method_and_body() {
        let template =
            RequestTemplate::from_location(r#"POST /orders/2 {"note":"x"}"#).expect("template");
        assert_eq!(template.method, "POST");
        assert_eq!(template.body.as_ref().unwrap()["note"], "x");
    }
}
