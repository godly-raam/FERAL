use std::collections::BTreeMap;
use std::sync::Arc;

use axum::extract::Path;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use feral_core::config::VariantsConfig;
use feral_core::ledger::{AttemptResult, Endpoint, Ledger, LedgerEntry, ProofRecord};
use feral_core::scope::Scope;
use feral_core::task_graph::{TaskGraph, TaskStatus};
use feral_core::tool::VulnClass;
use feral_verify::variants::{tested_routes, verify_variant, VariantSweep};
use feral_verify::{AuthContext, Candidate, IdorVerifier, Role, Verdict, VerificationEngine};
use serde_json::{json, Value};

async fn resource(Path(id): Path<u64>, headers: HeaderMap) -> (StatusCode, Json<Value>) {
    if headers.get("x-user").is_none() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "login required" })),
        );
    }
    if !(1..=2).contains(&id) {
        return (StatusCode::NOT_FOUND, Json(json!({ "error": "not found" })));
    }
    (
        StatusCode::OK,
        Json(json!({
            "data": {
                "id": id,
                "owner": id,
                "email": format!("u{id}@example.test")
            }
        })),
    )
}

async fn graphql(headers: HeaderMap, Json(body): Json<Value>) -> (StatusCode, Json<Value>) {
    if headers.get("x-user").is_none() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "errors": [{ "message": "login required" }] })),
        );
    }
    let query = body
        .get("query")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    (
        StatusCode::OK,
        Json(json!({
            "data": {
                "orders": { "id": 2, "owner": 2, "email": "u2@example.test" },
                "invoices": { "id": 2, "owner": 2, "email": "u2@example.test" },
                "query": query
            }
        })),
    )
}

struct Fixture;

async fn spawn_fixture() -> String {
    let app = Router::new()
        .route("/api/v1/orders/{id}", get(resource))
        .route("/api/v1/invoices/{id}", get(resource))
        .route("/api/v1/payments/{id}", get(resource))
        .route("/api/v1/refunds/{id}", get(resource))
        .route("/graphql", post(graphql))
        .with_state(Arc::new(Fixture));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let address = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve");
    });
    format!("http://{address}")
}

fn auth() -> AuthContext {
    AuthContext::default()
        .with_role(Role {
            name: "user_a".to_string(),
            headers: [("x-user".to_string(), "1".to_string())]
                .into_iter()
                .collect::<BTreeMap<_, _>>(),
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
                .collect::<BTreeMap<_, _>>(),
            values: [
                ("uid".to_string(), "2".to_string()),
                ("email".to_string(), "u2@example.test".to_string()),
            ]
            .into_iter()
            .collect(),
        })
}

fn scope(base: &str) -> Scope {
    Scope::new(vec![base.to_string()])
}

fn engine(base: &str) -> VerificationEngine {
    VerificationEngine::direct(
        base.to_string(),
        Box::new(IdorVerifier::new().with_scope(scope(base))),
    )
    .with_auth(auth())
}

async fn seed_confirmation(ledger: &Ledger, base: &str) -> (LedgerEntry, ProofRecord) {
    for route in [
        ("/api/v1/orders/{id}", "GET"),
        ("/api/v1/invoices/{id}", "GET"),
        ("/api/v1/payments/{id}", "GET"),
        ("/api/v1/refunds/{id}", "GET"),
        ("/graphql#orders", "POST"),
        ("/graphql#invoices", "POST"),
    ] {
        ledger
            .record_endpoint(&Endpoint {
                target: base.to_string(),
                method: route.1.to_string(),
                route: route.0.to_string(),
                parameter: Some("id".to_string()),
                technology: None,
                source: if route.0.starts_with("/graphql") {
                    "graphql".to_string()
                } else {
                    "openapi".to_string()
                },
            })
            .await
            .expect("endpoint");
    }
    let entry = LedgerEntry::new(
        format!("GET {base}/api/v1/orders/2"),
        VulnClass::Idor,
        "fixture: the order read skips the ownership check",
        "fixture",
        AttemptResult::FoundCandidate,
        0,
    );
    ledger.record(&entry).await.expect("entry");
    let verifier = engine(base);
    let candidate = Candidate {
        target: base.to_string(),
        location: format!("{base}/api/v1/orders/2"),
        class: VulnClass::Idor,
        technique: "fixture: cross-account order read".to_string(),
        request: None,
        setup: None,
    };
    let confirm = match verifier
        .verify(&candidate)
        .await
        .expect("verify seed")
        .expect("idor verifier applies")
    {
        Verdict::Confirmed(artifact) => artifact,
        other => panic!("seed confirmation failed: {other:?}"),
    };
    let mut proof = ProofRecord::new(
        entry.id,
        AttemptResult::Confirmed,
        Some(confirm.kind.as_str().to_string()),
        confirm.evidence,
        confirm.reproducible_steps,
    );
    if let Some(curl) = confirm.curl {
        proof = proof.with_curl(curl);
    }
    ledger.record_proof(&proof).await.expect("seed proof");
    ledger
        .set_result(entry.id, AttemptResult::Confirmed)
        .await
        .expect("set result");
    (entry, proof)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn confirmed_order_sweeps_sibling_invoices_with_lineage() {
    let base = spawn_fixture().await;
    let ledger = Ledger::in_memory().await.expect("ledger");
    let (seed_entry, seed_proof) = seed_confirmation(&ledger, &base).await;
    let base_scope = scope(&base);
    let sweep = VariantSweep::new(&VariantsConfig {
        max_per_confirmed: 5,
    });
    let endpoints = ledger.endpoints().await.expect("endpoints");
    let existing = tested_routes(&ledger).await.expect("routes");
    let mut task_graph = TaskGraph::from_nodes(ledger.task_nodes().await.expect("tasks"));
    let plans = sweep
        .enqueue(
            &ledger,
            &mut task_graph,
            &seed_entry,
            &seed_proof,
            &endpoints,
            &existing,
            Some(&base_scope),
        )
        .await
        .expect("enqueue variants");
    assert!(
        plans
            .iter()
            .any(|plan| plan.route == "/api/v1/invoices/{id}"),
        "expected invoices sibling, got {plans:?}"
    );
    assert!(
        plans
            .iter()
            .all(|plan| plan.parent_proof_id == seed_proof.id),
        "every plan must carry the seed proof id"
    );
    assert!(
        plans.iter().all(|plan| plan.location.contains("/api/v1/")),
        "siblings must be concrete URLs: {plans:?}"
    );
    let graphql_plan = sweep.plan(
        &LedgerEntry::new(
            format!("POST {base}/graphql#orders"),
            VulnClass::Idor,
            "graphql seed",
            "fixture",
            AttemptResult::Confirmed,
            0,
        ),
        &seed_proof,
        &endpoints,
        &existing,
        Some(&base_scope),
    );
    assert!(
        graphql_plan
            .iter()
            .any(|plan| plan.route == "/graphql#invoices"),
        "expected GraphQL object sibling, got {graphql_plan:?}"
    );

    let invoice = plans
        .iter()
        .find(|plan| plan.route == "/api/v1/invoices/{id}")
        .expect("invoice plan");
    let verifier = engine(&base);
    let outcome = verify_variant(&verifier, &ledger, invoice, &base_scope)
        .await
        .expect("verify invoice");
    assert_eq!(outcome, AttemptResult::Confirmed);
    let proofs = ledger.proofs().await.expect("proofs");
    let variant_proof = proofs
        .iter()
        .find(|proof| proof.parent_proof_id == Some(seed_proof.id))
        .expect("variant proof with lineage");
    assert_eq!(variant_proof.outcome, AttemptResult::Confirmed);
    assert!(variant_proof
        .variant_of
        .as_deref()
        .unwrap_or_default()
        .contains(&seed_proof.id.to_string()));
    let tasks = ledger.task_nodes().await.expect("tasks");
    let invoice_task = tasks
        .iter()
        .find(|task| task.id == invoice.task_id)
        .expect("invoice task persisted");
    assert_eq!(invoice_task.status, TaskStatus::Verified);
    assert!(invoice_task
        .detail
        .contains(&format!("parent_proof_id={}", seed_proof.id)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn variant_sweep_respects_max_per_confirmed_cap() {
    let base = spawn_fixture().await;
    let ledger = Ledger::in_memory().await.expect("ledger");
    let (seed_entry, seed_proof) = seed_confirmation(&ledger, &base).await;
    let base_scope = scope(&base);
    let sweep = VariantSweep::new(&VariantsConfig {
        max_per_confirmed: 1,
    });
    let endpoints = ledger.endpoints().await.expect("endpoints");
    let existing = tested_routes(&ledger).await.expect("routes");
    let mut task_graph = TaskGraph::from_nodes(ledger.task_nodes().await.expect("tasks"));
    let plans = sweep
        .enqueue(
            &ledger,
            &mut task_graph,
            &seed_entry,
            &seed_proof,
            &endpoints,
            &existing,
            Some(&base_scope),
        )
        .await
        .expect("enqueue variants");
    assert_eq!(plans.len(), 1, "cap must bound follow-up tasks: {plans:?}");
    assert_eq!(plans[0].route, "/api/v1/invoices/{id}");
    let tasks = ledger.task_nodes().await.expect("tasks");
    assert_eq!(tasks.len(), 1, "only the capped task may be queued");
    let again = sweep
        .enqueue(
            &ledger,
            &mut task_graph,
            &seed_entry,
            &seed_proof,
            &endpoints,
            &tested_routes(&ledger).await.expect("routes"),
            Some(&base_scope),
        )
        .await
        .expect("repeat enqueue");
    assert!(again.is_empty(), "cap already reached; got {again:?}");

    let zero = VariantSweep::new(&VariantsConfig {
        max_per_confirmed: 0,
    });
    let no_plans = zero.plan(
        &seed_entry,
        &seed_proof,
        &endpoints,
        &tested_routes(&ledger).await.expect("routes"),
        Some(&base_scope),
    );
    assert!(no_plans.is_empty());
}
