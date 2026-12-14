use std::collections::BTreeMap;

use async_trait::async_trait;

use harness_core::chain::ChainSetup;
use harness_core::scope::{guard_in, Scope};
use harness_core::tool::VulnClass;

use harness_auth::Extractor;

use crate::auth::{AuthContext, RequestTemplate, Role, ANON, REQUEST_TIMEOUT};
use crate::diff::{diff_json, identity_hits};
use crate::engine::{Candidate, TargetContext, Verifier};
use crate::error::VerifyError;
use crate::http::{self, Probe};
use crate::proof::{redact_emails, ProofArtifact, ProofKind, Verdict};

#[derive(Debug, Default)]
pub struct ChainVerifier {
    client: reqwest::Client,
    scope: Option<Scope>,
}

impl ChainVerifier {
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

    async fn send(
        &self,
        auth: &AuthContext,
        base: &str,
        template: &RequestTemplate,
        role: &str,
        label: &str,
    ) -> Result<Probe, VerifyError> {
        auth.send_chain_step(
            &self.client,
            base,
            template,
            role,
            self.scope.as_ref(),
            REQUEST_TIMEOUT,
        )
        .await
        .map_err(|err| VerifyError::Response(format!("{label} request failed: {err}")))
    }
}

fn absolute(base: &str, path: &str) -> String {
    if path.starts_with("http://") || path.starts_with("https://") {
        path.to_string()
    } else {
        format!("{}{}", base.trim_end_matches('/'), path)
    }
}

fn setup_template(setup: &ChainSetup) -> Result<RequestTemplate, VerifyError> {
    let body = match &setup.body {
        Some(raw) => Some(serde_json::from_str(raw).map_err(|err| {
            VerifyError::Response(format!("chain setup body is not JSON: {err}"))
        })?),
        None => None,
    };
    Ok(RequestTemplate {
        method: if setup.method.trim().is_empty() {
            "GET".to_string()
        } else {
            setup.method.to_ascii_uppercase()
        },
        path: setup.location.clone(),
        headers: BTreeMap::new(),
        body,
    })
}

fn extract_values(
    probe: &Probe,
    setup: &ChainSetup,
) -> Result<BTreeMap<String, String>, VerifyError> {
    let mut values = BTreeMap::new();
    for (name, spec) in &setup.extract {
        let extractor = Extractor::parse(spec).ok_or_else(|| {
            VerifyError::Response(format!("unsupported extractor spec '{spec}' for '{name}'"))
        })?;
        let value = extractor.extract(probe).ok_or_else(|| {
            VerifyError::Response(format!(
                "extractor '{spec}' found no value for '{name}' in the step 1 response"
            ))
        })?;
        values.insert(name.clone(), value);
    }
    Ok(values)
}

fn own_path(attack: &str, attacker: &Role) -> Option<String> {
    let value = attacker.preferred_numeric_value(attack)?;
    http::with_last_identifier(attack, &value)
}

fn pair(auth: &AuthContext, owner: &str) -> Option<(Role, Role)> {
    let owner_role = auth.role(owner).cloned()?;
    let attacker = auth
        .session_roles()
        .into_iter()
        .find(|role| role.name != owner_role.name)
        .cloned()?;
    Some((owner_role, attacker))
}

#[async_trait]
impl Verifier for ChainVerifier {
    fn supports(&self, class: VulnClass) -> bool {
        matches!(class, VulnClass::Idor | VulnClass::AuthBypass)
    }

    fn applies(&self, candidate: &Candidate) -> bool {
        candidate.setup.is_some() && self.supports(candidate.class)
    }

    async fn verify(
        &self,
        target: &TargetContext,
        candidate: &Candidate,
    ) -> Result<Option<Verdict>, VerifyError> {
        let Some(setup) = &candidate.setup else {
            return Ok(None);
        };
        let auth = target.auth();
        let base = target.base_url();
        if let Some(scope) = &self.scope {
            guard_in(base, scope)
                .map_err(|err| VerifyError::Response(format!("target blocked by scope: {err}")))?;
        }
        let Some((owner, attacker)) = pair(auth, &setup.role) else {
            return Ok(Some(Verdict::inconclusive(format!(
                "the chain needs the setup role '{}' plus a second configured role",
                setup.role
            ))));
        };

        let setup_template = setup_template(setup)?;
        let setup_probe = self
            .send(auth, base, &setup_template, &owner.name, "step 1 (setup)")
            .await?;
        if !setup_probe.is_success() {
            return Ok(Some(Verdict::inconclusive(format!(
                "step 1 {} {} as {} returned HTTP {}",
                setup_template.method, setup_template.path, owner.name, setup_probe.status
            ))));
        }
        let values = match extract_values(&setup_probe, setup) {
            Ok(values) => values,
            Err(err) => return Ok(Some(Verdict::inconclusive(err.to_string()))),
        };

        let mut rendered = attacker.values.clone();
        rendered.extend(values.clone());
        let attack_template = candidate.template()?.render(&rendered);
        let attack_url = absolute(base, &attack_template.path);
        if let Some(scope) = &self.scope {
            if let Err(err) = guard_in(&attack_url, scope) {
                return Ok(Some(Verdict::inconclusive(format!(
                    "step 2 blocked by scope before it fired: {err}"
                ))));
            }
        }

        let anon = self
            .send(auth, base, &attack_template, ANON, "anonymous control")
            .await?;
        if anon.is_success() {
            return Ok(Some(Verdict::rejected(format!(
                "no authentication boundary: {} {} answered HTTP {} without a session",
                attack_template.method, attack_template.path, anon.status
            ))));
        }
        if !anon.is_denied() {
            return Ok(Some(Verdict::rejected(format!(
                "anonymous control returned HTTP {} instead of 401/403 or a login redirect",
                anon.status
            ))));
        }

        let owner_view = self
            .send(auth, base, &attack_template, &owner.name, "owner control")
            .await?;
        if !owner_view.is_success() || owner_view.is_empty() {
            return Ok(Some(Verdict::inconclusive(format!(
                "owner control failed: {} {} as {} returned HTTP {}",
                attack_template.method, attack_template.path, owner.name, owner_view.status
            ))));
        }

        let attack = self
            .send(
                auth,
                base,
                &attack_template,
                &attacker.name,
                "step 2 (attack)",
            )
            .await?;
        if !attack.is_success() {
            return Ok(Some(Verdict::rejected(format!(
                "step 2 denied: {} {} as {} returned HTTP {}",
                attack_template.method, attack_template.path, attacker.name, attack.status
            ))));
        }
        if attack.is_empty() {
            return Ok(Some(Verdict::inconclusive(format!(
                "step 2 {} {} as {} returned an empty body",
                attack_template.method, attack_template.path, attacker.name
            ))));
        }

        let owner_identifiers = owner.identity_values();
        let exposed = !identity_hits(&attack.body, &owner_identifiers).is_empty();
        let matched = diff_json(&attack.body, &owner_view.body).equal;
        if !exposed && !matched {
            return Ok(Some(Verdict::rejected(format!(
                "{} {} returned HTTP {} to {} but exposed none of {}'s resource",
                attack_template.method,
                attack_template.path,
                attack.status,
                attacker.name,
                owner.name
            ))));
        }

        let mut own_step = None;
        if !exposed {
            let Some(own_path) = own_path(&attack_template.path, &attacker) else {
                return Ok(Some(Verdict::rejected(format!(
                    "{} {} returned HTTP {} to {} but exposed none of {}'s identifiers and no own-object control is possible",
                    attack_template.method,
                    attack_template.path,
                    attack.status,
                    attacker.name,
                    owner.name
                ))));
            };
            let own_template = RequestTemplate {
                path: own_path.clone(),
                ..attack_template.clone()
            };
            let own = self
                .send(
                    auth,
                    base,
                    &own_template,
                    &attacker.name,
                    "own-object control",
                )
                .await?;
            if !own.is_success() {
                return Ok(Some(Verdict::inconclusive(format!(
                    "own-object control failed: {} {} as {} returned HTTP {}",
                    attack_template.method, own_path, attacker.name, own.status
                ))));
            }
            if diff_json(&own.body, &attack.body).equal {
                return Ok(Some(Verdict::rejected(format!(
                    "shared resource: {} and {own_path} return the same document to {}, so there is no per-account ownership boundary",
                    attack_template.path, attacker.name
                ))));
            }
            own_step = Some(format!(
                "Own-object control: {} {} with {} -> HTTP {}",
                attack_template.method, own_path, attacker.name, own.status
            ));
        }

        let extracted = values
            .iter()
            .map(|(name, value)| format!("{name}={value}"))
            .collect::<Vec<_>>()
            .join(", ");
        let eval = format!(
            "stateful cross-account read: step 1 {} {} as {} returned HTTP {} and yielded {extracted}; \
step 2 {} {} as {} returned HTTP {} and matched {}'s view of the same resource; \
anonymous request -> HTTP {}; owner control -> HTTP {}",
            setup_template.method,
            setup_template.path,
            owner.name,
            setup_probe.status,
            attack_template.method,
            attack_template.path,
            attacker.name,
            attack.status,
            owner.name,
            anon.status,
            owner_view.status
        );
        let setup_curl = setup_template
            .render(&owner.values)
            .with_role_headers(&owner)
            .to_curl(base);
        let attack_curl = attack_template
            .render(&attacker.values)
            .with_role_headers(&attacker)
            .to_curl(base);
        let mut steps = vec![
            "Start a fresh isolated target container".to_string(),
            format!(
                "Authenticate roles {} and {} via the configured login flows",
                owner.name, attacker.name
            ),
            format!(
                "Step 1: {} {} with {} -> HTTP {}",
                setup_template.method, setup_template.path, owner.name, setup_probe.status
            ),
            format!("Extracted {extracted}"),
            format!(
                "Step 2: {} {} with {} -> HTTP {} (anonymous control HTTP {})",
                attack_template.method,
                attack_template.path,
                attacker.name,
                attack.status,
                anon.status
            ),
            format!(
                "Owner control: {} {} with {} -> HTTP {}",
                attack_template.method, attack_template.path, owner.name, owner_view.status
            ),
        ];
        if let Some(step) = own_step {
            steps.push(step);
        }
        steps.push(format!("Step 1 replay: {setup_curl}"));
        steps.push(format!("Step 2 replay: {attack_curl}"));
        steps.push(format!(
            "Candidate technique from the ledger: {}",
            candidate.technique
        ));
        let proof = ProofArtifact::new(ProofKind::DataLeak, redact_emails(&eval), steps)?
            .with_curl(format!("{setup_curl}\n{attack_curl}"));
        Ok(Some(Verdict::Confirmed(proof)))
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use axum::extract::{Path, State};
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use serde_json::{json, Value};

    use super::*;
    use crate::auth::Role;

    #[derive(Clone)]
    struct MockState {
        notes: Arc<Mutex<Vec<(String, String, String)>>>,
        requests: Arc<AtomicUsize>,
    }

    fn user(headers: &HeaderMap) -> Option<String> {
        headers
            .get("x-user")
            .and_then(|value| value.to_str().ok())
            .map(str::to_string)
    }

    async fn create_note(
        State(state): State<MockState>,
        headers: HeaderMap,
        Json(body): Json<Value>,
    ) -> (StatusCode, Json<Value>) {
        state.requests.fetch_add(1, Ordering::SeqCst);
        let Some(owner) = user(&headers) else {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "login required" })),
            );
        };
        let id = uuid::Uuid::new_v4().to_string();
        let text = body
            .get("body")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        state
            .notes
            .lock()
            .unwrap()
            .push((id.clone(), text.clone(), owner));
        (
            StatusCode::CREATED,
            Json(json!({ "data": { "id": id, "body": text } })),
        )
    }

    async fn read_note(
        State(state): State<MockState>,
        Path(id): Path<String>,
        headers: HeaderMap,
    ) -> (StatusCode, Json<Value>) {
        state.requests.fetch_add(1, Ordering::SeqCst);
        if user(&headers).is_none() {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "login required" })),
            );
        }
        let notes = state.notes.lock().unwrap();
        match notes.iter().find(|(note, _, _)| note == &id) {
            Some((note, body, owner)) => (
                StatusCode::OK,
                Json(json!({ "data": { "id": note, "body": body, "owner": owner } })),
            ),
            None => (StatusCode::NOT_FOUND, Json(json!({ "error": "not found" }))),
        }
    }

    async fn shared(
        State(state): State<MockState>,
        Path(_id): Path<u64>,
        headers: HeaderMap,
    ) -> (StatusCode, Json<Value>) {
        state.requests.fetch_add(1, Ordering::SeqCst);
        if user(&headers).is_none() {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "login required" })),
            );
        }
        (
            StatusCode::OK,
            Json(json!({ "data": { "title": "catalog item" } })),
        )
    }

    async fn link(State(state): State<MockState>) -> (StatusCode, Json<Value>) {
        state.requests.fetch_add(1, Ordering::SeqCst);
        (
            StatusCode::CREATED,
            Json(json!({ "data": { "url": "https://evil.test/notes/1" } })),
        )
    }

    async fn spawn() -> (String, Arc<AtomicUsize>) {
        let state = MockState {
            notes: Arc::new(Mutex::new(Vec::new())),
            requests: Arc::new(AtomicUsize::new(0)),
        };
        let requests = Arc::clone(&state.requests);
        let router = Router::new()
            .route("/api/notes", post(create_note))
            .route("/api/notes/{id}", get(read_note))
            .route("/api/shared/{id}", get(shared))
            .route("/api/links", post(link))
            .with_state(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        (format!("http://{addr}"), requests)
    }

    fn auth() -> AuthContext {
        AuthContext::default()
            .with_role(Role {
                name: "user_a".to_string(),
                headers: [("x-user".to_string(), "1".to_string())]
                    .into_iter()
                    .collect(),
                values: [("uid".to_string(), "1".to_string())].into_iter().collect(),
            })
            .with_role(Role {
                name: "user_b".to_string(),
                headers: [("x-user".to_string(), "2".to_string())]
                    .into_iter()
                    .collect(),
                values: [("uid".to_string(), "2".to_string())].into_iter().collect(),
            })
    }

    fn setup(location: &str, extract: &[(&str, &str)]) -> ChainSetup {
        ChainSetup {
            role: "user_a".to_string(),
            method: "POST".to_string(),
            location: location.to_string(),
            body: Some(json!({ "body": "secret-note" }).to_string()),
            extract: extract
                .iter()
                .map(|(name, spec)| (name.to_string(), spec.to_string()))
                .collect(),
        }
    }

    fn candidate(location: &str, request: Option<RequestTemplate>, setup: ChainSetup) -> Candidate {
        Candidate {
            target: "http://127.0.0.1".to_string(),
            location: location.to_string(),
            class: VulnClass::Idor,
            technique: "chain: create then read".to_string(),
            request,
            setup: Some(setup),
        }
    }

    #[tokio::test]
    async fn confirms_a_dynamic_id_read_across_accounts() {
        let (base, requests) = spawn().await;
        let scope = Scope::new(vec![base.clone()]);
        let context = TargetContext::new(&base, None).with_auth(auth());
        let candidate = candidate(
            "GET /api/notes/{{note_id}}",
            None,
            setup("/api/notes", &[("note_id", "json:data.id")]),
        );

        let verdict = ChainVerifier::new()
            .with_scope(scope)
            .verify(&context, &candidate)
            .await
            .expect("verify")
            .expect("chain recipe");

        match verdict {
            Verdict::Confirmed(proof) => {
                assert_eq!(proof.kind, ProofKind::DataLeak);
                assert!(proof.evidence.contains("stateful cross-account read"));
                assert!(proof.evidence.contains("step 1"));
                assert!(proof.evidence.contains("step 2"));
                assert!(proof
                    .reproducible_steps
                    .iter()
                    .any(|step| step.starts_with("Step 1")));
                assert!(proof
                    .reproducible_steps
                    .iter()
                    .any(|step| step.starts_with("Step 2")));
                let curl = proof.curl.expect("both replay commands");
                assert!(curl.contains("-X POST"), "got {curl}");
                assert!(curl.contains("-X GET"), "got {curl}");
                assert!(curl.contains("/api/notes/"), "got {curl}");
                assert!(!curl.contains("{{note_id}}"), "got {curl}");
            }
            other => panic!("expected a confirmation, got {other:?}"),
        }
        assert_eq!(
            requests.load(Ordering::SeqCst),
            4,
            "setup, anonymous control, owner control and attack must be the only requests"
        );
    }

    #[tokio::test]
    async fn discards_a_shared_endpoint_without_owner_specific_data() {
        let (base, requests) = spawn().await;
        let scope = Scope::new(vec![base.clone()]);
        let context = TargetContext::new(&base, None).with_auth(auth());
        let candidate = candidate(
            "GET /api/shared/2",
            None,
            setup("/api/notes", &[("note_id", "json:data.id")]),
        );

        let verdict = ChainVerifier::new()
            .with_scope(scope)
            .verify(&context, &candidate)
            .await
            .expect("verify")
            .expect("chain recipe");

        match verdict {
            Verdict::Rejected { reason } => {
                assert!(reason.contains("shared resource"), "got {reason}");
            }
            other => panic!("a shared endpoint must be discarded, got {other:?}"),
        }
        assert_eq!(
            requests.load(Ordering::SeqCst),
            5,
            "setup, anonymous control, owner control, attack and own-object control"
        );
    }

    #[tokio::test]
    async fn blocks_an_out_of_scope_url_extracted_in_step_one() {
        let (base, requests) = spawn().await;
        let scope = Scope::new(vec![base.clone()]);
        let context = TargetContext::new(&base, None).with_auth(auth());
        let request = RequestTemplate {
            method: "GET".to_string(),
            path: "{{url}}".to_string(),
            headers: BTreeMap::new(),
            body: None,
        };
        let candidate = candidate(
            "GET {{url}}",
            Some(request),
            setup("/api/links", &[("url", "json:data.url")]),
        );

        let verdict = ChainVerifier::new()
            .with_scope(scope)
            .verify(&context, &candidate)
            .await
            .expect("verify")
            .expect("chain recipe");

        match verdict {
            Verdict::Inconclusive { reason } => {
                assert!(reason.contains("blocked by scope"), "got {reason}");
            }
            other => panic!("an out-of-scope step 2 must not run, got {other:?}"),
        }
        assert_eq!(
            requests.load(Ordering::SeqCst),
            1,
            "only the setup request may leave the process"
        );
    }
}
