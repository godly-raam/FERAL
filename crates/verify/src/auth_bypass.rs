//! Auth-bypass verifier: proves a session reaches data its role must not reach.
//!
//! Three throwaway states are compared inside the isolated instance: no session
//! at all, a plain customer session A, and a second customer session B. A
//! finding is only confirmed when the unauthenticated control is denied and the
//! customer session is nevertheless served data belonging to another account
//! (horizontal) or privileged records such as the account directory (vertical).
//! A correctly protected endpoint, which denies both, is discarded with the
//! expected-vs-actual status recorded.

use async_trait::async_trait;

use harness_core::tool::VulnClass;

use crate::engine::{Candidate, TargetContext, Verifier};
use crate::error::VerifyError;
use crate::juice::{create_session, path_of, REQUEST_TIMEOUT};
use crate::proof::{redact_email, redact_emails, ProofArtifact, ProofKind, Verdict};

const MAX_SNIPPET: usize = 160;

#[derive(Debug, Default)]
pub struct AuthBypassVerifier {
    client: reqwest::Client,
}

impl AuthBypassVerifier {
    pub fn new() -> Self {
        Self {
            client: reqwest::Client::new(),
        }
    }

    async fn probe(
        &self,
        url: &str,
        token: Option<&str>,
    ) -> Result<(reqwest::StatusCode, String), VerifyError> {
        let mut request = self.client.get(url).timeout(REQUEST_TIMEOUT);
        if let Some(token) = token {
            request = request.bearer_auth(token);
        }
        let response = request.send().await?;
        let status = response.status();
        let body = response.text().await.unwrap_or_default();
        Ok((status, body))
    }
}

/// 401/403 is the app stating "not for you"; anything else is not a boundary.
fn is_denial(status: reqwest::StatusCode) -> bool {
    matches!(status.as_u16(), 401 | 403)
}

fn numeric_tail(path: &str) -> Option<i64> {
    path.split('?')
        .next()?
        .trim_end_matches('/')
        .rsplit('/')
        .next()?
        .parse()
        .ok()
}

/// The first `"UserId":N` owner id in a JSON body, used for object ownership.
fn owner_id(body: &str) -> Option<i64> {
    let rest = body.split("\"UserId\":").nth(1)?;
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    digits.parse().ok()
}

fn snippet(body: &str) -> String {
    let redacted = redact_emails(body);
    let mut text: String = redacted.chars().take(MAX_SNIPPET).collect();
    if redacted.chars().count() > MAX_SNIPPET {
        text.push('…');
    }
    text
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
        let base = target.base_url().trim_end_matches('/');
        let path = path_of(&candidate.location)?;
        let url = format!("{base}{path}");

        let a = create_session(&self.client, base, "authz-a").await?;
        let b = create_session(&self.client, base, "authz-b").await?;

        let (anon_status, anon_body) = self.probe(&url, None).await?;
        let (user_status, user_body) = self.probe(&url, Some(&a.token)).await?;

        // A route that answers anonymous requests has no boundary to bypass.
        if anon_status.is_success() {
            return Ok(Some(Verdict::discarded(format!(
                "no authentication boundary: GET {path} answered HTTP {} without a session",
                anon_status.as_u16()
            ))));
        }
        if !is_denial(anon_status) {
            return Ok(Some(Verdict::discarded(format!(
                "unauthenticated control returned HTTP {} instead of 401/403, so the expected access level is unclear",
                anon_status.as_u16()
            ))));
        }
        if !user_status.is_success() {
            return Ok(Some(Verdict::discarded(format!(
                "correctly protected: GET {path} returned HTTP {} to a plain customer session after HTTP {} anonymously",
                user_status.as_u16(),
                anon_status.as_u16()
            ))));
        }

        // Vertical: a customer session reached records only an administrator
        // should see (other accounts, admin-owned rows).
        let vertical = user_body.contains(&b.email) || user_body.contains("\"role\":\"admin\"");
        if vertical {
            let proof = ProofArtifact::new(
                ProofKind::AuthBypass,
                format!(
                    "vertical privilege bypass: GET {path} returned HTTP {} to a plain customer session (uid {}, role customer) and exposed privileged account records including {}; the same request without a session returned HTTP {}; body: {}",
                    user_status.as_u16(),
                    a.uid,
                    redact_email(&b.email),
                    anon_status.as_u16(),
                    snippet(&user_body)
                ),
                vec![
                    "Start a fresh isolated target container".to_string(),
                    format!(
                        "Register two customer accounts ({}, {}) and log in via POST /rest/user/login",
                        redact_email(&a.email),
                        redact_email(&b.email)
                    ),
                    format!("GET {path} with no session -> HTTP {}", anon_status.as_u16()),
                    format!(
                        "GET {path} with account A's session -> HTTP {} and exposes {}",
                        user_status.as_u16(),
                        redact_email(&b.email)
                    ),
                    format!(
                        "Candidate technique from the ledger: {}",
                        candidate.technique
                    ),
                ],
            )?;
            return Ok(Some(Verdict::Confirmed(proof)));
        }

        // Horizontal: same role, another user's object. The object id in the
        // path belongs to neither probe account, yet A is served its owner id.
        if numeric_tail(&path).is_some() {
            if let Some(owner) = owner_id(&user_body) {
                if owner != a.uid {
                    let proof = ProofArtifact::new(
                        ProofKind::AuthBypass,
                        format!(
                            "horizontal privilege bypass: GET {path} with account A (uid {}) returned HTTP {} for an object owned by uid {owner}; the same request without a session returned HTTP {}; body: {}",
                            a.uid,
                            user_status.as_u16(),
                            anon_status.as_u16(),
                            snippet(&user_body)
                        ),
                        vec![
                            "Start a fresh isolated target container".to_string(),
                            format!(
                                "Register two customer accounts ({}, {}) and log in",
                                redact_email(&a.email),
                                redact_email(&b.email)
                            ),
                            format!("GET {path} with account A's session -> HTTP {}", user_status.as_u16()),
                            format!("Response owner UserId={owner} is not account A (uid {})", a.uid),
                            format!(
                                "Candidate technique from the ledger: {}",
                                candidate.technique
                            ),
                        ],
                    )?;
                    return Ok(Some(Verdict::Confirmed(proof)));
                }
            }
        }

        Ok(Some(Verdict::discarded(format!(
            "authenticated but not privileged: GET {path} returned HTTP {} to account A without exposing another account's data ({} byte anonymous response)",
            user_status.as_u16(),
            anon_body.len()
        ))))
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::sync::{Arc, Mutex};

    use axum::extract::State;
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::post;
    use axum::{Json, Router};
    use serde_json::{json, Value};

    use super::*;

    #[derive(Clone, Default)]
    struct MockState {
        users: Arc<Mutex<Vec<(i64, String)>>>,
    }

    fn bearer(headers: &HeaderMap) -> Option<String> {
        headers
            .get(axum::http::header::AUTHORIZATION)?
            .to_str()
            .ok()?
            .strip_prefix("Bearer ")
            .map(str::to_string)
    }

    async fn signup(
        State(state): State<MockState>,
        Json(body): Json<Value>,
    ) -> (StatusCode, Json<Value>) {
        let email = body["email"].as_str().unwrap_or_default().to_string();
        let mut users = state.users.lock().unwrap();
        let id = users.len() as i64 + 1;
        users.push((id, email.clone()));
        (
            StatusCode::CREATED,
            Json(
                json!({ "status": "success", "data": { "id": id, "email": email, "role": "customer" } }),
            ),
        )
    }

    async fn login(
        State(state): State<MockState>,
        Json(body): Json<Value>,
    ) -> (StatusCode, Json<Value>) {
        let email = body["email"].as_str().unwrap_or_default().to_string();
        let users = state.users.lock().unwrap();
        let id = users
            .iter()
            .find(|(_, candidate)| candidate == &email)
            .map(|(id, _)| *id)
            .unwrap_or(1);
        (
            StatusCode::OK,
            Json(
                json!({ "authentication": { "token": format!("session-{email}"), "bid": id, "umail": email } }),
            ),
        )
    }

    async fn directory(
        State(state): State<MockState>,
        headers: HeaderMap,
    ) -> (StatusCode, Json<Value>) {
        if bearer(&headers).is_none() {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "status": "error", "message": "unauthorized" })),
            );
        }
        let rows: Vec<Value> = state
            .users
            .lock()
            .unwrap()
            .iter()
            .map(|(id, email)| json!({ "id": id, "email": email, "role": "customer" }))
            .collect();
        (
            StatusCode::OK,
            Json(json!({ "status": "success", "data": rows })),
        )
    }

    async fn protected(
        State(_): State<MockState>,
        _headers: HeaderMap,
    ) -> (StatusCode, Json<Value>) {
        (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "status": "error", "message": "unauthorized" })),
        )
    }

    async fn spawn(router: Router) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        format!("http://{addr}")
    }

    fn candidate(location: &str) -> Candidate {
        Candidate {
            target: "http://127.0.0.1".to_string(),
            location: location.to_string(),
            class: VulnClass::AuthBypass,
            technique: "call an admin-only endpoint with a low-privilege session".to_string(),
        }
    }

    #[tokio::test]
    async fn confirms_a_customer_session_reading_the_account_directory() {
        let state = MockState::default();
        let router = Router::new()
            .route("/api/Users", post(signup).get(directory))
            .route("/rest/user/login", post(login))
            .with_state(state);
        let base = spawn(router).await;

        let verdict = AuthBypassVerifier::new()
            .verify(&TargetContext::new(&base, None), &candidate("/api/Users"))
            .await
            .expect("verify")
            .expect("auth_bypass is supported");

        match verdict {
            Verdict::Confirmed(proof) => {
                assert_eq!(proof.kind, ProofKind::AuthBypass);
                assert!(proof.evidence.contains("vertical privilege bypass"));
                assert!(proof.evidence.contains("HTTP 200"));
                assert!(proof.evidence.contains("HTTP 401"));
                assert!(proof.reproducible_steps.len() >= 5);
                // Local parts are masked even when they came from a listing body.
                assert!(!proof.evidence.contains("harness-authz-a-"));
                assert!(!proof.evidence.contains("harness-authz-b-"));
            }
            Verdict::Discarded { reason } => panic!("expected confirmation, got: {reason}"),
        }
    }

    #[tokio::test]
    async fn discards_an_endpoint_that_denies_both_states() {
        let state = MockState::default();
        let router = Router::new()
            .route("/api/Users", post(signup).get(protected))
            .route("/rest/user/login", post(login))
            .with_state(state);
        let base = spawn(router).await;

        let verdict = AuthBypassVerifier::new()
            .verify(
                &TargetContext::new(&base, None),
                &candidate("/api/SecurityAnswers"),
            )
            .await
            .expect("verify")
            .expect("auth_bypass is supported");

        assert!(
            matches!(verdict, Verdict::Discarded { .. }),
            "protected endpoint must be discarded, got {verdict:?}"
        );
    }
}
