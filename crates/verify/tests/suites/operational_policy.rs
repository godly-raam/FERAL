use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use feral_auth::{AuthContext, RequestTemplate, Role};
use feral_core::chain::ChainSetup;
use feral_core::config::{AuthConfig, LoginStepConfig, PacingConfig, RoleConfig};
use feral_core::ledger::Ledger;
use feral_core::scope::{Scope, SideEffectPolicy};
use feral_core::tool::VulnClass;
use feral_verify::decoy::{
    canary_warning, looks_like_static_credentials, static_credential_warning,
};
use feral_verify::{
    AuthBypassVerifier, CallbackVerifier, Candidate, ChainVerifier, TargetContext, Verdict,
    Verifier,
};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn role(name: &str, user: &str) -> Role {
    Role {
        name: name.to_string(),
        headers: [("x-user".to_string(), user.to_string())]
            .into_iter()
            .collect(),
        values: [
            ("uid".to_string(), user.to_string()),
            ("email".to_string(), format!("u{user}@example.test")),
        ]
        .into_iter()
        .collect(),
    }
}

fn auth() -> AuthContext {
    AuthContext::default()
        .with_role(role("user_a", "1"))
        .with_role(role("user_b", "2"))
}

fn probe_header(headers: &HeaderMap) -> Option<String> {
    headers
        .get("x-probe")
        .and_then(|value| value.to_str().ok())
        .map(str::to_string)
}

fn user_of(headers: &HeaderMap) -> Option<String> {
    headers
        .get("x-user")
        .and_then(|value| value.to_str().ok())
        .map(str::to_string)
}

#[derive(Clone, Default)]
struct BroadcastState {
    hits: Arc<AtomicUsize>,
}

async fn broadcast(State(state): State<BroadcastState>) -> (StatusCode, Json<Value>) {
    state.hits.fetch_add(1, Ordering::SeqCst);
    (StatusCode::CREATED, Json(json!({"data": {"id": 1}})))
}

async fn safe_get() -> Json<Value> {
    Json(json!({ "ok": true }))
}

#[tokio::test]
async fn callback_verifier_tracks_deterministic_probe_markers_in_ledger() {
    let ledger = Ledger::in_memory().await.expect("ledger");
    let router = Router::new().route("/safe", get(safe_get));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    let base = format!("http://{address}");
    let verifier = CallbackVerifier::new()
        .with_ledger(ledger.clone())
        .with_timeout(Duration::from_millis(50));
    let candidate = Candidate {
        target: base.clone(),
        location: "/safe?url={callback}".to_string(),
        class: VulnClass::Ssrf,
        technique: "callback must never fire".to_string(),
        request: None,
        setup: None,
    };
    let verdict = verifier
        .verify(&TargetContext::new(&base, None), &candidate)
        .await
        .expect("verify")
        .expect("verdict");
    assert!(matches!(verdict, Verdict::Rejected { .. }));
    let markers = ledger.probe_markers().await.expect("markers");
    assert_eq!(markers.len(), 2);
    assert_eq!(markers[0].kind, "callback_nonce");
    assert_eq!(markers[1].kind, "callback_control");
    assert_eq!(markers[1].seq, markers[0].seq + 1);
    for marker in &markers {
        let parts: Vec<&str> = marker.marker.split('-').collect();
        assert_eq!(parts.len(), 3, "{}", marker.marker);
        assert_eq!(parts[0], "feral");
        assert!(ledger
            .probe_marker_tracked(&marker.marker)
            .await
            .expect("tracked"));
    }
}

async fn spawn_broadcast() -> (String, BroadcastState) {
    let state = BroadcastState::default();
    let router = Router::new()
        .route("/api/notifications/broadcast", post(broadcast))
        .with_state(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    (format!("http://{addr}"), state)
}

#[tokio::test]
async fn broadcast_post_is_rejected_with_side_effect_policy_blocked() {
    let (base, state) = spawn_broadcast().await;
    let scope = Scope::new(vec![base.clone()]);
    let context = TargetContext::new(&base, None).with_auth(auth());
    let setup = ChainSetup {
        role: "user_a".to_string(),
        method: "POST".to_string(),
        location: "/api/notifications/broadcast".to_string(),
        body: Some(json!({"message": "hi"}).to_string()),
        extract: BTreeMap::new(),
    };
    let candidate = Candidate {
        target: base.clone(),
        location: "GET /api/notes/{{object_id}}".to_string(),
        class: VulnClass::Idor,
        technique: "chain: broadcast then read".to_string(),
        request: None,
        setup: Some(setup.clone()),
    };
    let verdict = ChainVerifier::new()
        .with_scope(scope.clone())
        .verify(&context, &candidate)
        .await
        .expect("verify")
        .expect("verdict");
    match verdict {
        Verdict::Rejected { reason } => {
            assert!(
                reason.contains("side_effect_policy_blocked"),
                "got {reason}"
            );
        }
        other => panic!("broadcast must be rejected, got {other:?}"),
    }
    assert_eq!(state.hits.load(Ordering::SeqCst), 0);

    let allowed = scope.with_side_effects(SideEffectPolicy {
        allow_patterns: vec!["/api/notifications/broadcast".to_string()],
        ..SideEffectPolicy::default()
    });
    assert!(allowed
        .guard_request(
            &format!("{base}/api/notifications/broadcast"),
            "POST",
            Some(&json!({"message": "hi"}))
        )
        .is_ok());
}

#[derive(Clone)]
struct LeaseState {
    events: Arc<Mutex<Vec<(String, String, String)>>>,
    notes: Arc<Mutex<BTreeMap<String, String>>>,
}

async fn lease_create(State(_state): State<LeaseState>) -> (StatusCode, Json<Value>) {
    (StatusCode::CREATED, Json(json!({"data": {"id": "shared"}})))
}

async fn lease_get(
    State(state): State<LeaseState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> (StatusCode, Json<Value>) {
    let Some(user) = user_of(&headers) else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "login required"})),
        );
    };
    if let Some(probe) = probe_header(&headers) {
        state
            .events
            .lock()
            .unwrap()
            .push((probe, "GET".to_string(), user.clone()));
    }
    let body = state
        .notes
        .lock()
        .unwrap()
        .get(&id)
        .cloned()
        .unwrap_or_else(|| "initial".to_string());
    (
        StatusCode::OK,
        Json(json!({
            "data": {
                "id": id,
                "owner": user,
                "email": format!("u{user}@example.test"),
                "body": body
            }
        })),
    )
}

async fn lease_patch(
    State(state): State<LeaseState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    let Some(user) = user_of(&headers) else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "login required"})),
        );
    };
    if let Some(probe) = probe_header(&headers) {
        state
            .events
            .lock()
            .unwrap()
            .push((probe, "PATCH".to_string(), user.clone()));
    }
    tokio::time::sleep(Duration::from_millis(80)).await;
    let text = body
        .get("body")
        .and_then(Value::as_str)
        .unwrap_or("changed")
        .to_string();
    state.notes.lock().unwrap().insert(id.clone(), text);
    (
        StatusCode::OK,
        Json(json!({
            "data": {
                "id": id,
                "owner": "1",
                "email": "u1@example.test",
                "body": "changed"
            }
        })),
    )
}

async fn spawn_leases() -> (String, LeaseState) {
    let state = LeaseState {
        events: Arc::new(Mutex::new(Vec::new())),
        notes: Arc::new(Mutex::new(BTreeMap::new())),
    };
    let router = Router::new()
        .route("/api/notes", post(lease_create))
        .route("/api/notes/{id}", get(lease_get).patch(lease_patch))
        .with_state(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    (format!("http://{addr}"), state)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_mutations_on_same_object_serialize_pre_probe_post() {
    let (base, state) = spawn_leases().await;
    let scope = Scope::new(vec![base.clone()]);
    let context = TargetContext::new(&base, None).with_auth(auth());
    let setup = ChainSetup {
        role: "user_a".to_string(),
        method: "POST".to_string(),
        location: "/api/notes".to_string(),
        body: Some(json!({"body": "seed"}).to_string()),
        extract: [("note_id".to_string(), "json:data.id".to_string())]
            .into_iter()
            .collect(),
    };
    let candidate = |label: &str| {
        let mut headers = BTreeMap::new();
        headers.insert("X-Probe".to_string(), label.to_string());
        Candidate {
            target: base.clone(),
            location: "PATCH /api/notes/{{note_id}}".to_string(),
            class: VulnClass::Idor,
            technique: format!("concurrent mutation {label}"),
            request: Some(RequestTemplate {
                method: "PATCH".to_string(),
                path: "/api/notes/{{note_id}}".to_string(),
                headers,
                body: Some(json!({"body": "changed"})),
            }),
            setup: Some(setup.clone()),
        }
    };
    let verifier = Arc::new(ChainVerifier::new().with_scope(scope));
    let a = candidate("a");
    let b = candidate("b");
    let (left, right) = tokio::join!(verifier.verify(&context, &a), verifier.verify(&context, &b));
    assert!(left.expect("left").is_some());
    assert!(right.expect("right").is_some());

    let events = state.events.lock().unwrap().clone();
    let mut runs: Vec<(String, Vec<(String, String)>)> = Vec::new();
    for (label, method, user) in &events {
        let entry = (method.clone(), user.clone());
        match runs.last_mut() {
            Some((run_label, items)) if run_label == label => items.push(entry),
            _ => runs.push((label.clone(), vec![entry])),
        }
    }
    assert_eq!(runs.len(), 2, "each chain must run as one contiguous block");
    for (label, items) in &runs {
        let methods: Vec<&str> = items.iter().map(|(method, _)| method.as_str()).collect();
        assert_eq!(
            methods,
            vec!["GET", "PATCH", "GET"],
            "chain {label} interleaved: {events:?}"
        );
    }
    assert_ne!(runs[0].0, runs[1].0);
}

#[derive(Clone, Default)]
struct ChurnState {
    notes: Arc<Mutex<BTreeMap<String, String>>>,
}

async fn churn_create() -> (StatusCode, Json<Value>) {
    (StatusCode::CREATED, Json(json!({"data": {"id": "shared"}})))
}

async fn churn_get(
    State(state): State<ChurnState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> (StatusCode, Json<Value>) {
    let Some(user) = user_of(&headers) else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "login required"})),
        );
    };
    if user != "1" {
        return (StatusCode::FORBIDDEN, Json(json!({"error": "not owner"})));
    }
    let body = state
        .notes
        .lock()
        .unwrap()
        .get(&id)
        .cloned()
        .unwrap_or_else(|| "initial".to_string());
    (
        StatusCode::OK,
        Json(json!({"data": {"id": id, "owner": "1", "body": body}})),
    )
}

async fn churn_patch(
    State(state): State<ChurnState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(_body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    if user_of(&headers).is_none() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "login required"})),
        );
    }
    state
        .notes
        .lock()
        .unwrap()
        .insert(id.clone(), "unrelated-server-churn".to_string());
    (
        StatusCode::OK,
        Json(json!({"data": {"id": id, "body": "unrelated-server-churn"}})),
    )
}

#[tokio::test]
async fn random_state_churn_is_not_confirmed() {
    let state = ChurnState::default();
    let router = Router::new()
        .route("/api/notes", post(churn_create))
        .route("/api/notes/{id}", get(churn_get).patch(churn_patch))
        .with_state(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    let base = format!("http://{addr}");
    let context = TargetContext::new(&base, None).with_auth(auth());
    let setup = ChainSetup {
        role: "user_a".to_string(),
        method: "POST".to_string(),
        location: "/api/notes".to_string(),
        body: Some(json!({"body": "seed"}).to_string()),
        extract: [("note_id".to_string(), "json:data.id".to_string())]
            .into_iter()
            .collect(),
    };
    let candidate = Candidate {
        target: base.clone(),
        location: "PATCH /api/notes/{{note_id}}".to_string(),
        class: VulnClass::Idor,
        technique: "mutation ignored by server".to_string(),
        request: Some(RequestTemplate {
            method: "PATCH".to_string(),
            path: "/api/notes/{{note_id}}".to_string(),
            headers: BTreeMap::new(),
            body: Some(json!({"body": "changed"})),
        }),
        setup: Some(setup),
    };
    let verdict = ChainVerifier::new()
        .verify(&context, &candidate)
        .await
        .expect("verify")
        .expect("verdict");
    match verdict {
        Verdict::Likely { reason } => {
            assert!(reason.contains("unattributed_state_change"), "got {reason}");
        }
        other => panic!("random churn must not be confirmed, got {other:?}"),
    }
}

async fn fake_catch_all() -> Json<Value> {
    Json(json!({
        "password": "hunter2",
        "token": "sk-fake-static-token",
        "id": 1
    }))
}

#[tokio::test]
async fn wildcard_fake_200_canary_is_downgraded_to_likely() {
    let router = Router::new().fallback(fake_catch_all);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    let base = format!("http://{addr}");
    let context = TargetContext::new(&base, None).with_auth(auth());
    let candidate = Candidate {
        target: base.clone(),
        location: "/api/Users".to_string(),
        class: VulnClass::AuthBypass,
        technique: "wildcard fake credentials".to_string(),
        request: None,
        setup: None,
    };
    let verdict = AuthBypassVerifier::new()
        .verify(&context, &candidate)
        .await
        .expect("verify")
        .expect("verdict");
    match verdict {
        Verdict::Likely { reason } => {
            assert!(reason.contains("suspected_decoy"), "got {reason}");
        }
        other => panic!("wildcard fake 200 must be flagged, got {other:?}"),
    }
}

#[derive(Clone, Default)]
struct DecoyState {
    hits: Arc<AtomicUsize>,
}

async fn decoy_fallback(State(state): State<DecoyState>) -> Json<Value> {
    state.hits.fetch_add(1, Ordering::SeqCst);
    Json(json!({
        "password": "hunter2",
        "token": "sk-fake-static-token"
    }))
}

#[tokio::test]
async fn benign_json_numbers_and_booleans_do_not_trigger_decoy_detection() {
    let state = DecoyState::default();
    let router = Router::new()
        .fallback(decoy_fallback)
        .with_state(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    let base = format!("http://{addr}");
    let scope = Scope::new(vec![base.clone()]);
    let client = feral_verify::http::client();
    let benign = json!({ "id": 42, "ok": true });
    assert!(!looks_like_static_credentials(&benign));
    assert!(static_credential_warning(&benign).is_none());
    assert!(
        canary_warning(&client, &auth(), Some(&scope), &base, &benign)
            .await
            .is_none()
    );
    assert_eq!(state.hits.load(Ordering::SeqCst), 0);

    let credentials = json!({
        "password": "hunter2",
        "token": "sk-fake-static-token"
    });
    assert!(looks_like_static_credentials(&credentials));
    assert!(static_credential_warning(&credentials)
        .is_some_and(|warning| warning.contains("suspected_decoy")));
    let warning = canary_warning(&client, &auth(), Some(&scope), &base, &credentials)
        .await
        .expect("static credentials must trigger the canary warning");
    assert!(warning.contains("suspected_decoy"));
    assert_eq!(state.hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn slow_drip_tarpit_times_out_as_rejected() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buffer = [0u8; 2048];
                let _ = socket.read(&mut buffer).await;
                if socket
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 1000\r\n\r\n",
                    )
                    .await
                    .is_err()
                {
                    return;
                }
                for _ in 0..1000 {
                    if socket.write_all(b"a").await.is_err() {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            });
        }
    });
    let base = format!("http://{addr}");
    let context = TargetContext::new(&base, None).with_auth(auth());
    let candidate = Candidate {
        target: base.clone(),
        location: "/drip".to_string(),
        class: VulnClass::AuthBypass,
        technique: "slow drip tarpit".to_string(),
        request: None,
        setup: None,
    };
    let started = std::time::Instant::now();
    let verdict = AuthBypassVerifier::new()
        .verify(&context, &candidate)
        .await
        .expect("verify")
        .expect("verdict");
    assert!(
        started.elapsed() < Duration::from_secs(8),
        "tarpit stalled for {:?}",
        started.elapsed()
    );
    match verdict {
        Verdict::Rejected { reason } => {
            assert!(reason.contains("tarpit_or_timeout"), "got {reason}");
        }
        other => panic!("slow drip must be rejected, got {other:?}"),
    }
}

#[derive(Clone, Default)]
struct LoginState {
    hits: Arc<AtomicUsize>,
}

async fn failing_login(State(state): State<LoginState>) -> (StatusCode, Json<Value>) {
    state.hits.fetch_add(1, Ordering::SeqCst);
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({"error": "bad credentials"})),
    )
}

#[tokio::test]
async fn max_consecutive_auth_failures_trips_breaker_before_more_logins() {
    let state = LoginState::default();
    let router = Router::new()
        .route("/login", post(failing_login))
        .with_state(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    let base = format!("http://{addr}");
    let config = AuthConfig {
        roles: vec![RoleConfig {
            name: "user_a".to_string(),
            login: vec![LoginStepConfig {
                method: "POST".to_string(),
                path: "/login".to_string(),
                body: Some(json!({"user": "a", "password": "wrong"})),
                ..LoginStepConfig::default()
            }],
            ..RoleConfig::default()
        }],
        ..AuthConfig::default()
    };
    let pacing = PacingConfig {
        max_consecutive_auth_failures: Some(2),
        ..PacingConfig::default()
    };
    let auth = AuthContext::from_config(&config)
        .expect("auth")
        .with_pacing(&pacing, None);
    let client = feral_verify::http::client();
    assert!(auth.authenticate(&client, &base).await.is_err());
    assert!(auth.authenticate(&client, &base).await.is_err());
    assert_eq!(state.hits.load(Ordering::SeqCst), 2);
    let third = auth.authenticate(&client, &base).await;
    let err = third.expect_err("breaker must stay open");
    assert!(
        err.to_string().contains("circuit_breaker_open"),
        "got {err}"
    );
    assert_eq!(state.hits.load(Ordering::SeqCst), 2);
}
