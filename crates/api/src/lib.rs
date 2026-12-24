#![forbid(unsafe_code)]

use std::convert::Infallible;
use std::net::{SocketAddr, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Path, Request, State};
use axum::http::{header, StatusCode};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use feral_core::ledger::{
    rfc3339, tokens_per_confirmed, AttemptResult, CoverageSummary, Ledger, LedgerEntry, ProofRecord,
};
use feral_core::task_graph::TaskStatus;
use serde_json::{json, Value};
use tokio_stream::{wrappers::IntervalStream, StreamExt};

#[derive(Clone)]
struct AppState {
    ledger: Ledger,
    auth_token: Option<String>,
    max_cost_usd: Option<f64>,
    warn_at_ratio: f64,
}

#[derive(Debug, Clone)]
pub struct ServeOptions {
    pub allow_remote: bool,
    pub auth_token: Option<String>,
    pub max_cost_usd: Option<f64>,
    pub warn_at_ratio: f64,
}

impl Default for ServeOptions {
    fn default() -> Self {
        Self {
            allow_remote: false,
            auth_token: None,
            max_cost_usd: None,
            warn_at_ratio: 0.8,
        }
    }
}

pub fn validation_error(message: impl Into<String>) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::PermissionDenied, message.into())
}

pub fn validate_bind(
    bind: &str,
    allow_remote: bool,
    auth_token: Option<&str>,
) -> std::io::Result<SocketAddr> {
    let addresses: Vec<SocketAddr> = match bind.parse::<SocketAddr>() {
        Ok(address) => vec![address],
        Err(err) => bind
            .to_socket_addrs()
            .map_err(|resolve| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("invalid bind address '{bind}': {err} ({resolve})"),
                )
            })?
            .collect(),
    };
    let Some(first) = addresses.first().copied() else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("bind address '{bind}' resolved to no addresses"),
        ));
    };
    if addresses.iter().any(|address| !address.ip().is_loopback()) {
        if !allow_remote {
            return Err(validation_error(format!(
                "refusing non-loopback bind {bind}: pass --allow-remote with an auth token"
            )));
        }
        if auth_token
            .map(str::trim)
            .filter(|token| !token.is_empty())
            .is_none()
        {
            return Err(validation_error(format!(
                "refusing non-loopback bind {bind}: --allow-remote requires an auth token"
            )));
        }
    }
    Ok(first)
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.iter()
        .zip(right)
        .fold(0u8, |acc, (a, b)| acc | (a ^ b))
        == 0
}

async fn require_auth(
    State(state): State<Arc<AppState>>,
    request: Request,
    next: Next,
) -> Response {
    let Some(expected) = state
        .auth_token
        .as_deref()
        .map(str::trim)
        .filter(|token| !token.is_empty())
    else {
        return next.run(request).await;
    };
    let provided = request
        .headers()
        .get("x-feral-token")
        .and_then(|value| value.to_str().ok())
        .map(str::to_string)
        .or_else(|| {
            request
                .headers()
                .get(header::AUTHORIZATION)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| {
                    value
                        .strip_prefix("Bearer ")
                        .or_else(|| value.strip_prefix("bearer "))
                })
                .map(str::to_string)
        });
    let allowed = provided
        .as_deref()
        .is_some_and(|token| constant_time_eq(token.trim().as_bytes(), expected.as_bytes()));
    if !allowed {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
    }
    next.run(request).await
}

pub fn router(ledger: Ledger) -> Router {
    router_with_token(ledger, None)
}

pub fn router_with_token(ledger: Ledger, auth_token: Option<String>) -> Router {
    router_with_budget(ledger, auth_token, None, 0.8)
}

pub fn router_with_budget(
    ledger: Ledger,
    auth_token: Option<String>,
    max_cost_usd: Option<f64>,
    warn_at_ratio: f64,
) -> Router {
    let state = Arc::new(AppState {
        ledger,
        auth_token: auth_token.filter(|token| !token.trim().is_empty()),
        max_cost_usd,
        warn_at_ratio,
    });
    Router::new()
        .route("/", get(index))
        .route("/api/summary", get(summary))
        .route("/api/coverage", get(coverage))
        .route("/api/graph", get(graph))
        .route("/api/events", get(graph_events))
        .route("/api/ledger", get(entries))
        .route("/api/proofs", get(proofs))
        .route("/api/proofs/{id}/agent", get(proof_agent))
        .route("/events", get(events))
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            require_auth,
        ))
        .with_state(state)
}

pub async fn serve(ledger: Ledger, bind: &str) -> std::io::Result<()> {
    serve_with_options(ledger, bind, ServeOptions::default()).await
}

pub async fn serve_with_options(
    ledger: Ledger,
    bind: &str,
    options: ServeOptions,
) -> std::io::Result<()> {
    let address = validate_bind(bind, options.allow_remote, options.auth_token.as_deref())?;
    let listener = tokio::net::TcpListener::bind(address).await?;
    axum::serve(
        listener,
        router_with_budget(
            ledger,
            options.auth_token,
            options.max_cost_usd,
            options.warn_at_ratio,
        ),
    )
    .await
}

async fn index() -> Response {
    Html(FLOW_UI).into_response()
}

async fn summary(State(state): State<Arc<AppState>>) -> Response {
    let entries = match state.ledger.entries().await {
        Ok(entries) => entries,
        Err(err) => return internal(err.to_string()),
    };
    let proofs = match state.ledger.proofs().await {
        Ok(proofs) => proofs,
        Err(err) => return internal(err.to_string()),
    };

    let coverage = match state.ledger.endpoint_coverage().await {
        Ok(coverage) => coverage,
        Err(err) => return internal(err.to_string()),
    };

    let spend = match spend_payload(&state.ledger, state.max_cost_usd, state.warn_at_ratio).await {
        Ok(spend) => spend,
        Err(err) => return internal(err.to_string()),
    };
    let mut payload = metrics(&entries);
    payload["proofs"] = json!(proofs.len());
    payload["coverage"] = json!(coverage);
    payload["spent_usd"] = spend["spent_usd"].clone();
    payload["cost_usd"] = spend["cost_usd"].clone();
    payload["remaining_usd"] = spend["remaining_usd"].clone();
    payload["max_cost_usd"] = spend["max_cost_usd"].clone();
    payload["budget_exhausted"] = spend["budget_exhausted"].clone();
    payload["cost_by_phase"] = spend["cost_by_phase"].clone();
    payload["spend"] = spend;
    Json(payload).into_response()
}

async fn coverage(State(state): State<Arc<AppState>>) -> Response {
    match state.ledger.endpoint_coverage().await {
        Ok(coverage) => Json(coverage).into_response(),
        Err(err) => internal(err.to_string()),
    }
}

async fn graph(State(state): State<Arc<AppState>>) -> Response {
    match graph_payload(&state.ledger, state.max_cost_usd, state.warn_at_ratio).await {
        Ok(payload) => (
            [(header::CONTENT_TYPE, "application/json")],
            safe_json(&payload),
        )
            .into_response(),
        Err(err) => internal(err.to_string()),
    }
}

async fn entries(State(state): State<Arc<AppState>>) -> Response {
    match state.ledger.entries().await {
        Ok(entries) => {
            let rows: Vec<Value> = entries.iter().map(entry_json).collect();
            Json(Value::Array(rows)).into_response()
        }
        Err(err) => internal(err.to_string()),
    }
}

async fn proofs(State(state): State<Arc<AppState>>) -> Response {
    match state.ledger.proofs().await {
        Ok(proofs) => {
            let rows: Vec<Value> = proofs.iter().map(proof_json).collect();
            Json(Value::Array(rows)).into_response()
        }
        Err(err) => internal(err.to_string()),
    }
}

async fn graph_events(
    State(state): State<Arc<AppState>>,
) -> Sse<impl tokio_stream::Stream<Item = Result<Event, Infallible>>> {
    let stream =
        IntervalStream::new(tokio::time::interval(Duration::from_secs(1))).then(move |_| {
            let state = state.clone();
            async move {
                let payload =
                    match graph_payload(&state.ledger, state.max_cost_usd, state.warn_at_ratio)
                        .await
                    {
                        Ok(payload) => safe_json(&payload),
                        Err(err) => json!({ "error": err.to_string() }).to_string(),
                    };
                Ok(Event::default().event("graph").data(payload))
            }
        });
    Sse::new(stream).keep_alive(KeepAlive::default())
}

async fn events(
    State(state): State<Arc<AppState>>,
) -> Sse<impl tokio_stream::Stream<Item = Result<Event, Infallible>>> {
    let stream =
        IntervalStream::new(tokio::time::interval(Duration::from_secs(1))).then(move |_| {
            let state = state.clone();
            async move {
                let entries = state.ledger.entries().await.unwrap_or_default();
                let proofs = state.ledger.proofs().await.unwrap_or_default();
                let payload = json!({
                    "entries": entries.iter().map(entry_json).collect::<Vec<_>>(),
                    "proofs": proofs.iter().map(proof_json).collect::<Vec<_>>(),
                    "metrics": metrics(&entries),
                });
                Ok(Event::default().event("snapshot").data(payload.to_string()))
            }
        });

    Sse::new(stream).keep_alive(KeepAlive::default())
}

fn safe_json(value: &Value) -> String {
    value
        .to_string()
        .replace('&', "\\u0026")
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('\'', "\\u0027")
}

fn proof_json(proof: &ProofRecord) -> Value {
    json!({
        "id": proof.id,
        "ledger_id": proof.ledger_id,
        "outcome": proof.outcome.as_str(),
        "kind": proof.kind,
        "evidence": proof.evidence,
        "steps": proof.steps,
        "curl": proof.curl,
        "parent_proof_id": proof.parent_proof_id,
        "variant_of": proof.variant_of,
        "ts": rfc3339(proof.timestamp),
    })
}

async fn proof_agent(State(state): State<Arc<AppState>>, Path(id): Path<String>) -> Response {
    let proof_id = id.trim().to_string();
    match state.ledger.confirmed_proof_by_key(&proof_id).await {
        Ok(Some(item)) => {
            let payload = feral_core::poc::agent_payload(&item.finding, &item.proof);
            (
                [(header::CONTENT_TYPE, "application/json")],
                safe_json(&payload),
            )
                .into_response()
        }
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "confirmed proof not found" })),
        )
            .into_response(),
        Err(err) => {
            let message = err.to_string();
            if message.contains("proof id") {
                (StatusCode::BAD_REQUEST, Json(json!({ "error": message }))).into_response()
            } else {
                internal(message)
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn node(
    id: &str,
    label: &str,
    stage: u8,
    kind: &str,
    status: &str,
    x: f64,
    y: f64,
    tokens: u64,
    latency_ms: u64,
    count: u64,
    detail: Value,
) -> Value {
    json!({
        "id": id,
        "label": label,
        "stage": stage,
        "kind": kind,
        "status": status,
        "x": x,
        "y": y,
        "metrics": { "tokens": tokens, "latency_ms": latency_ms, "count": count },
        "detail": detail,
    })
}

fn edge(from: &str, to: &str, active: bool) -> Value {
    json!({ "from": from, "to": to, "active": active })
}

fn proof_digest(proof: &ProofRecord) -> String {
    feral_core::attestation::sha256_hex(proof.evidence.as_bytes())
}

async fn spend_payload(
    ledger: &Ledger,
    max_cost_usd: Option<f64>,
    warn_at_ratio: f64,
) -> Result<Value, feral_core::FeralError> {
    let summary = ledger.llm_spend_summary().await?;
    let run_status = ledger.run_status().await?;
    let remaining_usd = max_cost_usd.map(|max| (max - summary.spent_usd).max(0.0));
    let budget_exhausted = run_status
        .as_ref()
        .is_some_and(|status| status.status.eq_ignore_ascii_case("partial"))
        || max_cost_usd.is_some_and(|max| summary.spent_usd >= max - 1e-9);
    let mut cost_by_phase = serde_json::Map::new();
    for (phase, item) in &summary.by_phase {
        cost_by_phase.insert(phase.clone(), json!(item.spent_usd));
    }
    Ok(json!({
        "spent_usd": summary.spent_usd,
        "cost_usd": summary.spent_usd,
        "remaining_usd": remaining_usd,
        "max_cost_usd": max_cost_usd,
        "warn_at_ratio": warn_at_ratio,
        "budget_exhausted": budget_exhausted,
        "calls": summary.calls,
        "input_tokens": summary.input_tokens,
        "output_tokens": summary.output_tokens,
        "cached_input_tokens": summary.cached_input_tokens,
        "by_phase": summary.by_phase,
        "cost_by_phase": cost_by_phase,
        "run_status": run_status.map(|status| json!({
            "status": status.status,
            "detail": status.detail,
            "ts": rfc3339(status.timestamp),
        })),
    }))
}

async fn graph_payload(
    ledger: &Ledger,
    max_cost_usd: Option<f64>,
    warn_at_ratio: f64,
) -> Result<Value, feral_core::FeralError> {
    let entries = ledger.entries().await?;
    let endpoints = ledger.endpoints().await?;
    let shadows = ledger.shadow_routes().await?;
    let runs = ledger.subagent_runs().await?;
    let hypotheses = ledger.hypotheses().await?;
    let proofs = ledger.proofs().await?;
    let tasks = ledger.task_nodes().await?;
    let retests = ledger.retests().await?;
    let blocks = ledger.policy_blocks().await?;
    let identities = ledger.identities().await?;
    let device_actions = ledger.device_action_count().await?;
    let coverage = ledger.endpoint_coverage().await?;
    let entry_metrics = metrics(&entries);
    let spend = spend_payload(ledger, max_cost_usd, warn_at_ratio).await?;
    let confirmed = entry_metrics["confirmed"].as_u64().unwrap_or(0);
    let likely = entry_metrics["likely"].as_u64().unwrap_or(0);
    let rejected = entry_metrics["rejected"].as_u64().unwrap_or(0);
    let inconclusive = entry_metrics["inconclusive"].as_u64().unwrap_or(0);
    let run_tokens: u64 = runs.iter().map(|run| run.tokens_used).sum();
    let total_tokens = entries.iter().map(|entry| entry.cost_tokens).sum::<u64>() + run_tokens;
    let tool_ms = entries.iter().map(|entry| entry.duration_ms).sum::<u64>();
    let tokens_per_finding = (confirmed > 0).then(|| total_tokens.div_ceil(confirmed));
    let creative_chain_count = entries.iter().filter(|entry| entry.setup.is_some()).count();

    let mut nodes = Vec::new();
    let mut edges = Vec::new();

    let expired_blocks: Vec<Value> = blocks
        .iter()
        .take(6)
        .map(|block| {
            json!({
                "violation": block.violation,
                "target": block.target,
                "ts": rfc3339(block.timestamp),
            })
        })
        .collect();
    nodes.push(node(
        "manifest",
        "Manifest & Scope Guard",
        0,
        "manifest",
        "ready",
        60.0,
        130.0,
        0,
        0,
        blocks.len() as u64,
        json!({
            "summary": "Engagement manifest and scope guard enforce targets, testing window, allowed classes and system clearance before any probe.",
            "expires_at": "enforced from active engagement config",
            "testing_window": "enforced from active engagement config",
            "allowed_classes": "enforced from active engagement config",
            "system_clearance": "allowlist / off (fail-closed)",
            "policy_blocks": expired_blocks,
            "spend": spend.clone(),
        }),
    ));

    let sources: Value = {
        let mut map = serde_json::Map::new();
        for endpoint in &endpoints {
            let key = endpoint.source.clone();
            let count = map
                .get(&key)
                .and_then(Value::as_u64)
                .unwrap_or(0)
                .saturating_add(1);
            map.insert(key, json!(count));
        }
        Value::Object(map)
    };
    let endpoint_rows: Vec<Value> = endpoints
        .iter()
        .take(40)
        .map(|endpoint| {
            let shadow = shadows
                .iter()
                .any(|(target, route)| target == &endpoint.target && route == &endpoint.route);
            json!({
                "target": endpoint.target,
                "method": endpoint.method,
                "route": endpoint.route,
                "parameter": endpoint.parameter,
                "technology": endpoint.technology,
                "source": endpoint.source,
                "shadow": shadow,
            })
        })
        .collect();
    let shadow_rows: Vec<Value> = shadows
        .iter()
        .map(|(target, route)| json!({ "target": target, "route": route }))
        .collect();
    nodes.push(node(
        "ingestion",
        "Ingestion & Drift",
        1,
        "ingestion",
        if endpoints.is_empty() { "idle" } else { "success" },
        300.0,
        130.0,
        0,
        0,
        endpoints.len() as u64,
        json!({
            "summary": "OpenAPI, HAR, GraphQL, SARIF, custom recon tools and shadow-endpoint drift.",
            "sources": sources,
            "endpoints": endpoint_rows,
            "shadow_routes": shadow_rows,
        }),
    ));

    let state_names = ["anon", "expired_jwt", "user_a", "user_b", "admin"];
    let matrix_status = if identities.is_empty() && hypotheses.is_empty() {
        "idle"
    } else {
        "success"
    };
    nodes.push(node(
        "matrix",
        "MatrixSweep",
        2,
        "matrix",
        matrix_status,
        540.0,
        130.0,
        0,
        0,
        identities.len() as u64,
        json!({
            "summary": "Zero-token 5-state role differential sweep.",
            "states": state_names,
            "identities": identities.iter().map(|identity| json!({
                "target": identity.target,
                "role": identity.role,
                "identifiers": identity.identifiers,
            })).collect::<Vec<_>>(),
            "rejected_rows": rejected,
            "inconclusive_rows": inconclusive,
        }),
    ));

    let run_rows: Vec<Value> = runs
        .iter()
        .map(|run| {
            json!({
                "id": run.id,
                "subagent": run.subagent,
                "stage": run.stage,
                "status": run.status,
                "detail": run.detail,
                "tokens_used": run.tokens_used,
                "ts": rfc3339(run.timestamp),
            })
        })
        .collect();
    let chain_rows: Vec<Value> = hypotheses
        .iter()
        .map(|hypothesis| {
            json!({
                "id": hypothesis.id,
                "target": hypothesis.target,
                "method": hypothesis.method,
                "route": hypothesis.route,
                "vuln_class": hypothesis.vuln_class.as_str(),
                "technique": hypothesis.technique,
                "actor_role": hypothesis.actor_role,
                "status": hypothesis.status,
            })
        })
        .collect();
    let creative_status =
        runs.last()
            .map(|run| run.status.as_str())
            .unwrap_or(if hypotheses.is_empty() {
                "idle"
            } else {
                "success"
            });
    let creative_active = status_is_active(creative_status);
    nodes.push(node(
        "creative",
        "Subagent Chain",
        3,
        "creative",
        creative_status,
        790.0,
        130.0,
        run_tokens,
        0,
        creative_chain_count as u64,
        json!({
            "summary": "Specialist subagents: SurfaceMapper, AuthWeaver, CreativeExplorer, VerifierSwarm and DeviceOperator.",
            "runs": run_rows,
            "hypotheses": chain_rows,
            "creative_chain_hypotheses": creative_chain_count,
        }),
    ));

    for (index, run) in runs.iter().take(12).enumerate() {
        let id = format!("run-{}", run.id);
        nodes.push(node(
            &id,
            &format!("{} · {}", run.subagent, run.stage),
            3,
            "subagent",
            &run.status,
            790.0,
            230.0 + index as f64 * 70.0,
            run.tokens_used,
            0,
            0,
            json!({
                "summary": run.detail,
                "subagent": run.subagent,
                "stage": run.stage,
                "tokens_used": run.tokens_used,
                "ts": rfc3339(run.timestamp),
            }),
        ));
        edges.push(edge("creative", &id, status_is_active(&run.status)));
        if status_is_active(&run.status) {
            edges.push(edge(&id, "confirmed", true));
        }
    }
    for (index, hypothesis) in hypotheses.iter().take(8).enumerate() {
        let id = format!("chain-{}", hypothesis.id);
        nodes.push(node(
            &id,
            &format!(
                "{} {} {}",
                hypothesis.method,
                hypothesis.route,
                hypothesis.vuln_class.as_str()
            ),
            3,
            "chain",
            &hypothesis.status,
            950.0,
            230.0 + index as f64 * 70.0,
            0,
            0,
            coverage_for_route(&coverage, &hypothesis.route),
            json!({
                "summary": hypothesis.technique,
                "target": hypothesis.target,
                "route": hypothesis.route,
                "method": hypothesis.method,
                "parameter": hypothesis.parameter,
                "vuln_class": hypothesis.vuln_class.as_str(),
                "actor_role": hypothesis.actor_role,
                "status": hypothesis.status,
            }),
        ));
        edges.push(edge("creative", &id, status_is_active(&hypothesis.status)));
        if matches!(hypothesis.status.as_str(), "confirmed" | "likely") {
            edges.push(edge(&id, &hypothesis.status, true));
        }
    }

    let verdict_specs = [
        (
            "confirmed",
            "Confirmed Proof",
            "confirmed",
            confirmed,
            40.0,
            AttemptResult::Confirmed,
        ),
        (
            "likely",
            "Likely Proof",
            "likely",
            likely,
            130.0,
            AttemptResult::Likely,
        ),
        (
            "rejected",
            "Rejected",
            "rejected",
            rejected,
            220.0,
            AttemptResult::Rejected,
        ),
        (
            "inconclusive",
            "Inconclusive",
            "inconclusive",
            inconclusive,
            310.0,
            AttemptResult::Inconclusive,
        ),
    ];
    for (id, label, status, count, y, outcome) in verdict_specs {
        let rows: Vec<Value> = proofs
            .iter()
            .filter(|proof| proof.outcome == outcome)
            .take(20)
            .map(|proof| {
                json!({
                    "id": proof.id,
                    "ledger_id": proof.ledger_id,
                    "outcome": proof.outcome.as_str(),
                    "kind": proof.kind,
                    "evidence": proof.evidence,
                    "steps": proof.steps,
                    "curl": proof.curl,
                    "parent_proof_id": proof.parent_proof_id,
                    "variant_of": proof.variant_of,
                    "digest": proof_digest(proof),
                    "ts": rfc3339(proof.timestamp),
                })
            })
            .collect();
        nodes.push(node(
            id,
            label,
            4,
            "verdict",
            if count == 0 { "idle" } else { status },
            1060.0,
            y,
            0,
            0,
            count,
            json!({
                "summary": format!("{count} {status} differential oracle outcome(s)"),
                "proofs": rows,
                "policy_blocks": if status == "rejected" { expired_blocks.clone() } else { Vec::<Value>::new() },
            }),
        ));
    }

    let retest_rows: Vec<Value> = retests
        .iter()
        .map(|retest| {
            json!({
                "retest_id": retest.retest_id,
                "proof_id": retest.proof_id,
                "finding_id": retest.finding_id,
                "outcome": retest.outcome.as_str(),
                "summary": retest.summary,
                "error_detail": retest.error_detail,
                "ts": rfc3339(retest.created_at),
            })
        })
        .collect();
    let attest_status = if retests.is_empty() {
        "idle"
    } else {
        "success"
    };
    nodes.push(node(
        "attest",
        "Retest & Attestation",
        5,
        "attestation",
        attest_status,
        1330.0,
        170.0,
        0,
        tool_ms,
        proofs.len() as u64,
        json!({
            "summary": "Retest gate, fix arena and attestation digest.",
            "proofs": proofs.len(),
            "retests": retest_rows,
            "device_actions": device_actions,
            "total_tokens": total_tokens,
            "tool_latency_ms": tool_ms,
        }),
    ));

    for (index, block) in blocks.iter().take(6).enumerate() {
        let id = format!("policy-{index}");
        nodes.push(node(
            &id,
            &format!("Policy block · {}", block.violation),
            0,
            "policy",
            "blocked",
            60.0,
            260.0 + index as f64 * 70.0,
            0,
            0,
            1,
            json!({
                "summary": block.violation,
                "target": block.target,
                "ts": rfc3339(block.timestamp),
                "policy_block_reason": block.violation,
            }),
        ));
        edges.push(edge("manifest", &id, false));
        edges.push(edge(&id, "rejected", false));
    }

    edges.push(edge("manifest", "ingestion", !endpoints.is_empty()));
    edges.push(edge("ingestion", "matrix", !identities.is_empty()));
    edges.push(edge("matrix", "creative", creative_active));
    edges.push(edge("creative", "confirmed", confirmed > 0));
    edges.push(edge("creative", "likely", likely > 0));
    edges.push(edge("creative", "rejected", rejected > 0));
    edges.push(edge("creative", "inconclusive", inconclusive > 0));
    edges.push(edge("confirmed", "attest", confirmed > 0));
    edges.push(edge("likely", "attest", likely > 0));
    edges.push(edge("rejected", "attest", rejected > 0));
    edges.push(edge("inconclusive", "attest", inconclusive > 0));

    let mut task_counts = serde_json::Map::new();
    for status in [
        TaskStatus::Pending,
        TaskStatus::Running,
        TaskStatus::Verified,
        TaskStatus::Failed,
        TaskStatus::Pruned,
    ] {
        task_counts.insert(
            status.as_str().to_string(),
            json!(tasks.iter().filter(|task| task.status == status).count()),
        );
    }
    let task_rows: Vec<Value> = tasks
        .iter()
        .map(|task| {
            json!({
                "id": task.id,
                "label": task.label,
                "parents": task.parents,
                "target": task.target,
                "method": task.method,
                "route": task.route,
                "vuln_class": task.vuln_class,
                "status": task.status.as_str(),
                "detail": task.detail,
                "branch": match task.status {
                    TaskStatus::Verified => "verified",
                    TaskStatus::Failed => "replan",
                    TaskStatus::Pruned => "pruned",
                    TaskStatus::Running | TaskStatus::Pending => "active",
                },
            })
        })
        .collect();
    let mut task_edges = Vec::new();
    for task in &tasks {
        for parent in &task.parents {
            task_edges.push(json!({
                "from": parent,
                "to": task.id,
                "active": matches!(task.status, TaskStatus::Running | TaskStatus::Verified),
            }));
        }
    }
    for (index, task) in tasks.iter().take(40).enumerate() {
        let id = format!("ptg-{}", task.id);
        let active = matches!(task.status, TaskStatus::Running | TaskStatus::Verified);
        nodes.push(node(
            &id,
            &task.label,
            3,
            "task",
            task.status.as_str(),
            790.0,
            900.0 + index as f64 * 70.0,
            0,
            0,
            0,
            json!({
                "summary": task.detail,
                "target": task.target,
                "method": task.method,
                "route": task.route,
                "vuln_class": task.vuln_class,
                "status": task.status.as_str(),
                "parents": task.parents,
            }),
        ));
        if task.parents.is_empty() {
            edges.push(edge("creative", &id, active));
        } else {
            for parent in &task.parents {
                edges.push(edge(&format!("ptg-{parent}"), &id, active));
            }
        }
    }

    let endpoints_for_matrix: Vec<Value> = coverage
        .endpoints
        .iter()
        .map(|row| {
            json!({
                "target": row.target,
                "method": row.method,
                "route": row.route,
                "status": row.status,
                "classes_tested": row.classes_tested,
                "hypotheses_total": row.hypotheses_total,
                "probes_completed": row.probes_completed,
                "confirmed_count": row.confirmed_count,
            })
        })
        .collect();

    Ok(json!({
        "nodes": nodes,
        "edges": edges,
        "metrics": {
            "confirmed": confirmed,
            "likely": likely,
            "rejected": rejected,
            "inconclusive": inconclusive,
            "coverage_pct": coverage.coverage_pct,
            "total_tokens": total_tokens,
            "tokens_per_confirmed": tokens_per_finding,
            "tokens_per_confirmed_finding": tokens_per_finding,
            "entries": entries.len(),
            "endpoints": endpoints.len(),
            "shadow_routes": shadows.len(),
            "proofs": proofs.len(),
            "retests": retests.len(),
            "policy_blocks": blocks.len(),
            "device_actions": device_actions,
            "subagent_runs": runs.len(),
            "tool_ms": tool_ms,
            "ptg_nodes": tasks.len(),
            "ptg_verified": task_counts.get("verified").and_then(Value::as_u64).unwrap_or(0),
            "spent_usd": spend["spent_usd"].clone(),
            "remaining_usd": spend["remaining_usd"].clone(),
            "max_cost_usd": spend["max_cost_usd"].clone(),
            "budget_exhausted": spend["budget_exhausted"].clone(),
        },
        "spend": spend,
        "endpoints": endpoints_for_matrix,
        "coverage": coverage,
        "task_graph": {
            "nodes": task_rows,
            "edges": task_edges,
            "counts": task_counts,
        },
    }))
}

fn status_is_active(status: &str) -> bool {
    matches!(
        status,
        "running" | "success" | "confirmed" | "likely" | "claimed"
    )
}

fn coverage_for_route(coverage: &CoverageSummary, route: &str) -> u64 {
    coverage
        .endpoints
        .iter()
        .find(|row| row.route == route)
        .map(|row| row.probes_completed as u64)
        .unwrap_or(0)
}

fn metrics(entries: &[LedgerEntry]) -> Value {
    let mut tried = 0usize;
    let mut pending = 0usize;
    let mut confirmed = 0usize;
    let mut likely = 0usize;
    let mut rejected = 0usize;
    let mut inconclusive = 0usize;
    let mut tokens = 0u64;
    let mut tool_ms = 0u64;
    for entry in entries {
        tokens += entry.cost_tokens;
        tool_ms += entry.duration_ms;
        match entry.result {
            AttemptResult::Tried => tried += 1,
            AttemptResult::FoundCandidate => pending += 1,
            AttemptResult::Confirmed => confirmed += 1,
            AttemptResult::Likely => likely += 1,
            AttemptResult::Rejected => rejected += 1,
            AttemptResult::Inconclusive => inconclusive += 1,
        }
    }
    let verified = confirmed + likely + rejected;
    let candidate_rejection_rate =
        (verified > 0).then_some(rejected as f64 * 100.0 / verified as f64);

    json!({
        "entries": entries.len(),
        "tried": tried,
        "pending": pending,
        "candidates": pending,
        "confirmed": confirmed,
        "likely": likely,
        "rejected": rejected,
        "inconclusive": inconclusive,
        "verified": verified,
        "candidate_rejection_rate": candidate_rejection_rate,
        "total_tokens": tokens,
        "tokens": tokens,
        "tokens_per_confirmed_finding": tokens_per_confirmed(tokens, confirmed),
        "tool_ms": tool_ms,
    })
}

fn entry_json(entry: &LedgerEntry) -> Value {
    json!({
        "id": entry.id,
        "target": entry.endpoint_or_target,
        "vuln_class": entry.hypothesis.as_str(),
        "technique": entry.technique,
        "agent": entry.agent_id,
        "result": entry.result.as_str(),
        "cost_tokens": entry.cost_tokens,
        "duration_ms": entry.duration_ms,
        "ts": rfc3339(entry.timestamp),
    })
}

fn internal(message: String) -> Response {
    (StatusCode::INTERNAL_SERVER_ERROR, message).into_response()
}

const FLOW_UI: &str = include_str!("flow_ui.html");
