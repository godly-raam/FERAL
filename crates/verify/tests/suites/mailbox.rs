use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use feral_auth::{AuthContext, RequestTemplate, Role};
use feral_core::chain::ChainSetup;
use feral_core::config::MailboxConfig;
use feral_core::mailbox::{
    provider_from_config, MailMessage, MailboxError, MailboxProvider, MailpitProvider,
    WebhookInboxProvider, MAILBOX_TOKEN_ENV,
};
use feral_core::scope::{Scope, SideEffectMode, SideEffectPolicy};
use feral_core::tool::VulnClass;
use feral_verify::{Candidate, ChainVerifier, ProofKind, TargetContext, Verdict, Verifier};
use serde_json::{json, Value};
use time::format_description::well_known::Rfc3339;

#[derive(Clone)]
struct StoredMessage {
    id: String,
    from: String,
    to: String,
    subject: String,
    text: String,
    html: String,
    created: String,
}

#[derive(Clone, Default)]
struct InboxState {
    messages: Arc<Mutex<Vec<StoredMessage>>>,
    auth_headers: Arc<Mutex<Vec<Option<String>>>>,
    oversize: Arc<AtomicBool>,
    discovery_hits: Arc<AtomicUsize>,
    list_hits: Arc<AtomicUsize>,
}

impl InboxState {
    fn push(&self, id: &str, from: &str, to: &str, subject: &str, text: &str, html: &str) {
        let created = time::OffsetDateTime::now_utc()
            .format(&Rfc3339)
            .expect("timestamp");
        self.messages.lock().unwrap().push(StoredMessage {
            id: id.to_string(),
            from: from.to_string(),
            to: to.to_string(),
            subject: subject.to_string(),
            text: text.to_string(),
            html: html.to_string(),
            created,
        });
    }
}

fn record_auth(state: &InboxState, headers: &HeaderMap) {
    state.auth_headers.lock().unwrap().push(
        headers
            .get("authorization")
            .and_then(|value| value.to_str().ok())
            .map(str::to_string),
    );
}

async fn openapi(State(state): State<InboxState>) -> Json<Value> {
    state.discovery_hits.fetch_add(1, Ordering::SeqCst);
    Json(json!({
        "openapi": "3.0.0",
        "paths": {
            "/api/v1/messages": { "get": {} },
            "/api/v1/message/{id}": { "get": {} }
        }
    }))
}

async fn list_messages(
    State(state): State<InboxState>,
    headers: HeaderMap,
) -> (StatusCode, Json<Value>) {
    state.list_hits.fetch_add(1, Ordering::SeqCst);
    record_auth(&state, &headers);
    let messages = state.messages.lock().unwrap();
    let items: Vec<Value> = messages
        .iter()
        .map(|message| {
            json!({
                "ID": message.id,
                "To": [{ "Address": message.to }],
                "Subject": message.subject,
                "Created": message.created
            })
        })
        .collect();
    (
        StatusCode::OK,
        Json(json!({
            "total": items.len(),
            "count": items.len(),
            "messages": items
        })),
    )
}

async fn message_detail(
    State(state): State<InboxState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    record_auth(&state, &headers);
    if state.oversize.load(Ordering::SeqCst) {
        let huge = format!(
            "{{\"ID\":\"{id}\",\"Text\":\"{}\"}}",
            "A".repeat(4 * 1024 * 1024 + 64 * 1024)
        );
        return ([("content-type", "application/json")], huge).into_response();
    }
    let messages = state.messages.lock().unwrap();
    let Some(message) = messages.iter().find(|message| message.id == id) else {
        return (StatusCode::NOT_FOUND, Json(json!({ "error": "not found" }))).into_response();
    };
    (
        StatusCode::OK,
        Json(json!({
            "ID": message.id,
            "From": { "Address": message.from },
            "To": [{ "Address": message.to }],
            "Subject": message.subject,
            "Created": message.created,
            "Text": message.text,
            "HTML": message.html
        })),
    )
        .into_response()
}

async fn spawn_mailpit(state: InboxState) -> String {
    let router = Router::new()
        .route("/api/v1/openapi.json", get(openapi))
        .route("/api/v1/messages", get(list_messages))
        .route("/api/v1/message/{id}", get(message_detail))
        .with_state(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mailpit");
    let addr = listener.local_addr().expect("mailpit addr");
    tokio::spawn(async move {
        axum::serve(listener, router).await.expect("mailpit serve");
    });
    format!("http://{addr}")
}

#[test]
fn mailpit_allocates_deterministic_tagged_addresses() {
    let provider =
        MailpitProvider::new("http://127.0.0.1:8025", "lab.test").with_run_id("abc12345");
    let first = provider.allocate_address("signup");
    let second = provider.allocate_address("signup");
    assert_eq!(first, "feral-abc12345-signup-1@lab.test");
    assert_eq!(second, "feral-abc12345-signup-2@lab.test");
    assert_eq!(provider.name(), "mailpit");
    let config = MailboxConfig::default();
    assert_eq!(config.token_env.as_deref(), Some(MAILBOX_TOKEN_ENV));
    assert_eq!(MAILBOX_TOKEN_ENV, "FERAL_MAILBOX_TOKEN");
}

#[tokio::test]
async fn mailpit_discovers_api_polls_and_extracts_otp_and_magic_link() {
    let state = InboxState::default();
    let base = spawn_mailpit(state.clone()).await;
    let addr = "feral-run1-signup-1@lab.test";
    state.push(
        "m1",
        "no-reply@lab.test",
        addr,
        "Verify your account",
        "Confirm: http://127.0.0.1:3000/verify?token=magic-secret-token and Code: 482913",
        "<a href=\"http://127.0.0.1:3000/reset?token=other&amp;x=1\">reset</a>",
    );
    let provider = MailpitProvider::new(&base, "lab.test")
        .with_run_id("run1")
        .with_token(Some("mbox-secret".to_string()))
        .with_poll_interval(Duration::from_millis(10));
    let messages = provider
        .poll_messages(addr, None, Duration::from_secs(2))
        .await
        .expect("poll");
    assert_eq!(messages.len(), 1);
    assert_eq!(messages[0].subject, "Verify your account");
    assert_eq!(messages[0].sender, "no-reply@lab.test");
    assert!(messages[0].plain_body.contains("482913"));
    assert_eq!(messages[0].primary_otp(), Some("482913"));
    let url = messages[0]
        .primary_verification_url()
        .expect("verification url");
    assert!(
        url.contains("/verify?token=magic-secret-token"),
        "got {url}"
    );
    assert!(messages[0]
        .verification_urls
        .iter()
        .any(|url| url.contains("reset?token=other&x=1")));
    assert!(!messages[0].otp_codes.contains(&"3000".to_string()));
    assert_eq!(state.discovery_hits.load(Ordering::SeqCst), 1);
    assert!(state.list_hits.load(Ordering::SeqCst) >= 1);
    let auth = state.auth_headers.lock().unwrap().clone();
    assert!(!auth.is_empty());
    assert!(auth
        .iter()
        .all(|header| header.as_deref() == Some("Bearer mbox-secret")));

    provider
        .poll_messages(addr, None, Duration::from_secs(1))
        .await
        .expect("second poll");
    assert_eq!(state.discovery_hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn mailpit_poll_times_out_when_no_message_arrives() {
    let state = InboxState::default();
    let base = spawn_mailpit(state).await;
    let provider = MailpitProvider::new(&base, "lab.test")
        .with_run_id("run2")
        .with_poll_interval(Duration::from_millis(20));
    let started = std::time::Instant::now();
    let err = provider
        .poll_messages(
            "feral-run2-signup-1@lab.test",
            None,
            Duration::from_millis(150),
        )
        .await
        .expect_err("must time out");
    assert!(matches!(err, MailboxError::Timeout(_)), "got {err:?}");
    assert!(
        started.elapsed() >= Duration::from_millis(120),
        "returned too fast: {:?}",
        started.elapsed()
    );
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[tokio::test]
async fn mailpit_rejects_responses_above_the_four_mebibyte_cap() {
    let state = InboxState::default();
    let base = spawn_mailpit(state.clone()).await;
    let addr = "feral-run3-signup-1@lab.test";
    state.push("big", "sender@lab.test", addr, "big", "small", "");
    state.oversize.store(true, Ordering::SeqCst);
    let provider = MailpitProvider::new(&base, "lab.test").with_run_id("run3");
    let err = provider
        .poll_messages(addr, None, Duration::from_secs(5))
        .await
        .expect_err("must reject oversize body");
    assert!(matches!(err, MailboxError::Response(_)), "got {err:?}");
    assert!(err.to_string().contains("4 MiB"), "got {err}");
}

#[test]
fn mail_bodies_are_redacted_before_planner_summaries() {
    let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature-value";
    let message = MailMessage::from_parts(
        "m2",
        "Magic link token=subject-secret",
        "no-reply@lab.test",
        vec!["feral-run4-signup-1@lab.test".to_string()],
        format!(
            "Authorization: Bearer top-secret-token-value\nLogin with http://127.0.0.1:3000/magic?token=url-secret-value\npassword=hunter2\njwt {jwt}\nCode: 482913"
        ),
        "<p>html password=html-secret</p>",
        "2026-12-22T00:00:00Z",
    );
    let redacted = message.redacted();
    let planner = message.planner_request();
    let summary = message.planner_summary();
    for secret in [
        "top-secret-token-value",
        "url-secret-value",
        "hunter2",
        "html-secret",
        "subject-secret",
        jwt,
    ] {
        assert!(
            !redacted.subject.contains(secret),
            "subject leaked {secret}"
        );
        assert!(
            !redacted.plain_body.contains(secret),
            "plain body leaked {secret}"
        );
        assert!(
            !redacted.html_body.contains(secret),
            "html body leaked {secret}"
        );
        assert!(!planner.user.contains(secret), "planner leaked {secret}");
        assert!(!summary.contains(secret), "summary leaked {secret}");
    }
    assert!(planner.user.contains("<redacted"));
    assert_eq!(message.primary_otp(), Some("482913"));
    assert!(message
        .primary_verification_url()
        .unwrap()
        .contains("token=url-secret-value"));
}

#[derive(Clone, Default)]
struct WebhookState {
    auth_headers: Arc<Mutex<Vec<Option<String>>>>,
}

async fn webhook_inbox(State(state): State<WebhookState>, headers: HeaderMap) -> Json<Value> {
    state.auth_headers.lock().unwrap().push(
        headers
            .get("authorization")
            .and_then(|value| value.to_str().ok())
            .map(str::to_string),
    );
    Json(json!({
        "messages": [
            {
                "id": "w1",
                "from": "no-reply@lab.test",
                "to": ["feral-run5-signup-1@lab.test"],
                "subject": "Confirm your email",
                "text": "Open http://127.0.0.1:3000/confirm?token=abc and use code 771234",
                "html": "",
                "created": "2026-12-22T00:00:00Z"
            },
            {
                "id": "w2",
                "from": "no-reply@lab.test",
                "to": "someone-else@lab.test",
                "subject": "Other",
                "text": "code 999999",
                "html": "",
                "created": "2026-12-22T00:00:00Z"
            }
        ]
    }))
}

#[tokio::test]
async fn webhook_inbox_pulls_and_filters_messages_with_bearer_token() {
    let state = WebhookState::default();
    let router = Router::new()
        .route("/inbox", get(webhook_inbox))
        .with_state(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind webhook");
    let addr = listener.local_addr().expect("webhook addr");
    tokio::spawn(async move {
        axum::serve(listener, router).await.expect("webhook serve");
    });
    let provider = WebhookInboxProvider::new(format!("http://{addr}/inbox"), "lab.test")
        .with_run_id("run5")
        .with_token(Some("hook-secret".to_string()))
        .with_poll_interval(Duration::from_millis(10));
    let messages = provider
        .poll_messages("feral-run5-signup-1@lab.test", None, Duration::from_secs(2))
        .await
        .expect("poll");
    assert_eq!(messages.len(), 1);
    assert_eq!(messages[0].id, "w1");
    assert_eq!(messages[0].primary_otp(), Some("771234"));
    assert!(messages[0]
        .primary_verification_url()
        .expect("url")
        .contains("/confirm?token=abc"));
    let auth = state.auth_headers.lock().unwrap().clone();
    assert!(!auth.is_empty());
    assert!(auth
        .iter()
        .all(|header| header.as_deref() == Some("Bearer hook-secret")));
}

#[tokio::test]
async fn provider_config_reads_the_token_from_the_configured_env_var() {
    let state = InboxState::default();
    let base = spawn_mailpit(state.clone()).await;
    let env_name = "FERAL_MAILBOX_TOKEN_TEST_STEP3_9421";
    std::env::set_var(env_name, "env-mbox-secret");
    let config = MailboxConfig {
        provider: "mailpit".to_string(),
        base_url: Some(base),
        domain: "lab.test".to_string(),
        token_env: Some(env_name.to_string()),
        run_id: Some("envrun".to_string()),
        ..MailboxConfig::default()
    };
    let provider = provider_from_config(&config)
        .expect("provider config")
        .expect("provider");
    assert_eq!(provider.name(), "mailpit");
    let addr = provider.allocate_address("signup");
    assert_eq!(addr, "feral-envrun-signup-1@lab.test");
    state.push(
        "env1",
        "no-reply@lab.test",
        &addr,
        "Code",
        "Code: 135790",
        "",
    );
    let messages = provider
        .poll_messages(&addr, None, Duration::from_secs(2))
        .await
        .expect("poll");
    std::env::remove_var(env_name);
    assert_eq!(messages.len(), 1);
    let auth = state.auth_headers.lock().unwrap().clone();
    assert!(!auth.is_empty());
    assert!(auth
        .iter()
        .all(|header| header.as_deref() == Some("Bearer env-mbox-secret")));
}

#[test]
fn side_effects_allow_single_feral_mailbox_recipient_but_block_broadcasts() {
    let scope =
        Scope::new(vec!["http://127.0.0.1:3000".to_string()]).with_side_effects(SideEffectPolicy {
            mode: SideEffectMode::Block,
            allow_patterns: Vec::new(),
            allow_single_recipient: false,
            allowed_recipient_domains: vec!["lab.test".to_string()],
        });
    let send = "http://127.0.0.1:3000/api/emails/send";
    assert!(scope
        .guard_request(
            send,
            "POST",
            Some(&json!({"to": "feral-run-signup-1@lab.test", "subject": "hi"})),
        )
        .is_ok());
    assert!(scope
        .guard_request(send, "POST", Some(&json!({"to": "victim@example.test"})))
        .is_err());
    assert!(scope
        .guard_request(send, "POST", Some(&json!({"to": "someone@lab.test"})))
        .is_err());
    assert!(scope
        .guard_request(
            send,
            "POST",
            Some(&json!({"to": ["feral-run-1@lab.test", "feral-run-2@lab.test"]})),
        )
        .is_err());
    assert!(scope
        .guard_request(
            "http://127.0.0.1:3000/api/notifications/broadcast",
            "POST",
            Some(&json!({"to": "feral-run-signup-1@lab.test"})),
        )
        .is_err());
}

#[derive(Clone)]
struct SignupState {
    base: String,
    inbox: InboxState,
    token: Arc<Mutex<String>>,
    code: String,
    verify_hits: Arc<AtomicUsize>,
}

async fn signup(
    State(state): State<SignupState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    if headers.get("x-user").is_none() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "login required"})),
        );
    }
    let email = body
        .get("email")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    if !email.starts_with("feral-") || !email.ends_with("@lab.test") {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": "bad email"})));
    }
    let token = "verify-token-secret".to_string();
    *state.token.lock().unwrap() = token.clone();
    let verify_url = format!("{}/api/verify?token={}", state.base, token);
    let text = format!(
        "Welcome! Verify your account: {verify_url}\nYour verification code is {}.",
        state.code
    );
    state.inbox.push(
        "m-signup",
        "no-reply@lab.test",
        &email,
        "Verify your account",
        &text,
        "<p>verify</p>",
    );
    (
        StatusCode::CREATED,
        Json(json!({"data": {"id": "acct-1", "email": email}})),
    )
}

async fn verify(
    State(state): State<SignupState>,
    headers: HeaderMap,
    Query(params): Query<BTreeMap<String, String>>,
) -> (StatusCode, Json<Value>) {
    if headers.get("x-user").is_none() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "login required"})),
        );
    }
    let expected = state.token.lock().unwrap().clone();
    if params.get("token").map(String::as_str) != Some(expected.as_str()) {
        return (StatusCode::FORBIDDEN, Json(json!({"error": "bad token"})));
    }
    state.verify_hits.fetch_add(1, Ordering::SeqCst);
    (
        StatusCode::OK,
        Json(json!({
            "data": {
                "id": "acct-1",
                "email": "u1@example.test",
                "verified": true
            }
        })),
    )
}

async fn spawn_signup_app(inbox: InboxState) -> (String, Arc<AtomicUsize>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind signup app");
    let addr = listener.local_addr().expect("signup addr");
    let base = format!("http://{addr}");
    let verify_hits = Arc::new(AtomicUsize::new(0));
    let state = SignupState {
        base: base.clone(),
        inbox,
        token: Arc::new(Mutex::new(String::new())),
        code: "482913".to_string(),
        verify_hits: Arc::clone(&verify_hits),
    };
    let router = Router::new()
        .route("/api/signup", post(signup))
        .route("/api/verify", get(verify))
        .with_state(state);
    tokio::spawn(async move {
        axum::serve(listener, router).await.expect("signup serve");
    });
    (base, verify_hits)
}

#[tokio::test]
async fn chain_verifier_signup_polls_mailbox_and_confirms_verification_attack() {
    let inbox = InboxState::default();
    let mailpit_base = spawn_mailpit(inbox.clone()).await;
    let (app_base, verify_hits) = spawn_signup_app(inbox.clone()).await;
    let provider = Arc::new(
        MailpitProvider::new(&mailpit_base, "lab.test")
            .with_run_id("e2e")
            .with_poll_interval(Duration::from_millis(20)),
    );
    let auth = AuthContext::default()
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
        });
    let scope = Scope::new(vec![app_base.clone()]);
    let context = TargetContext::new(&app_base, None).with_auth(auth);
    let setup = ChainSetup {
        role: "user_a".to_string(),
        method: "POST".to_string(),
        location: "/api/signup".to_string(),
        body: Some(
            json!({
                "email": "{{mailbox_address}}",
                "password": "Feral-Passw0rd!"
            })
            .to_string(),
        ),
        extract: [
            ("account_id".to_string(), "json:data.id".to_string()),
            ("verification_url".to_string(), "mailbox:url".to_string()),
            ("verification_code".to_string(), "mailbox:otp".to_string()),
        ]
        .into_iter()
        .collect(),
    };
    let candidate = Candidate {
        target: app_base.clone(),
        location: "GET {{verification_url}}".to_string(),
        class: VulnClass::AuthBypass,
        technique: "chain: signup, read mailbox, then replay verification as attacker".to_string(),
        request: Some(RequestTemplate {
            method: "GET".to_string(),
            path: "{{verification_url}}".to_string(),
            headers: BTreeMap::new(),
            body: None,
        }),
        setup: Some(setup),
    };
    let verdict = ChainVerifier::new()
        .with_scope(scope)
        .with_mailbox(provider)
        .with_mailbox_timeout(Duration::from_secs(3))
        .verify(&context, &candidate)
        .await
        .expect("verify")
        .expect("chain recipe");
    match verdict {
        Verdict::Confirmed(proof) => {
            assert_eq!(proof.kind, ProofKind::DataLeak);
            assert!(
                proof.evidence.contains("verification_url="),
                "got {}",
                proof.evidence
            );
            assert!(
                !proof.evidence.contains("verify-token-secret"),
                "evidence leaked token: {}",
                proof.evidence
            );
            assert!(
                proof
                    .reproducible_steps
                    .iter()
                    .any(|step| step.starts_with("Extracted")),
                "{:?}",
                proof.reproducible_steps
            );
            assert!(
                proof
                    .reproducible_steps
                    .iter()
                    .any(|step| step.starts_with("Mailbox verification message:")),
                "{:?}",
                proof.reproducible_steps
            );
            let steps = proof.reproducible_steps.join("\n");
            assert!(
                !steps.contains("verify-token-secret"),
                "steps leaked token: {steps}"
            );
        }
        other => panic!("expected confirmation, got {other:?}"),
    }
    assert!(
        verify_hits.load(Ordering::SeqCst) >= 2,
        "owner control and attacker replay must both reach the verification endpoint"
    );
    assert_eq!(inbox.discovery_hits.load(Ordering::SeqCst), 1);
}
