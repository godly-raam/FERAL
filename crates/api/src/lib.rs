#![forbid(unsafe_code)]

use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use harness_core::ledger::{
    tokens_per_confirmed, AttemptResult, CoverageSummary, Ledger, LedgerEntry, ProofRecord,
};
use serde_json::{json, Value};
use tokio_stream::{wrappers::IntervalStream, StreamExt};

#[derive(Clone)]
struct AppState {
    ledger: Ledger,
}

pub fn router(ledger: Ledger) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/api/summary", get(summary))
        .route("/api/coverage", get(coverage))
        .route("/api/ledger", get(entries))
        .route("/api/proofs", get(proofs))
        .route("/events", get(events))
        .with_state(Arc::new(AppState { ledger }))
}

pub async fn serve(ledger: Ledger, bind: &str) -> std::io::Result<()> {
    let listener = tokio::net::TcpListener::bind(bind).await?;
    axum::serve(listener, router(ledger)).await
}

async fn index(State(state): State<Arc<AppState>>) -> Response {
    let coverage = match state.ledger.endpoint_coverage().await {
        Ok(coverage) => coverage,
        Err(err) => return internal(err.to_string()),
    };
    let page = INDEX
        .replace("{{COVERAGE_CARDS}}", &coverage_cards(&coverage))
        .replace("{{COVERAGE_ROWS}}", &coverage_rows(&coverage));
    Html(page).into_response()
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

    let mut payload = metrics(&entries);
    payload["proofs"] = json!(proofs.len());
    payload["coverage"] = json!(coverage);
    Json(payload).into_response()
}

async fn coverage(State(state): State<Arc<AppState>>) -> Response {
    match state.ledger.endpoint_coverage().await {
        Ok(coverage) => Json(coverage).into_response(),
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
        (verified > 0).then(|| rejected as f64 * 100.0 / verified as f64);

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
        "ts": entry.timestamp.to_rfc3339(),
    })
}

fn proof_json(proof: &ProofRecord) -> Value {
    json!({
        "ledger_id": proof.ledger_id,
        "outcome": proof.outcome.as_str(),
        "kind": proof.kind,
        "evidence": proof.evidence,
        "steps": proof.steps,
        "ts": proof.timestamp.to_rfc3339(),
    })
}

fn internal(message: String) -> Response {
    (StatusCode::INTERNAL_SERVER_ERROR, message).into_response()
}

fn escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

fn coverage_cards(coverage: &CoverageSummary) -> String {
    let cards = [
        ("discovered", coverage.discovered_endpoints.to_string()),
        ("probed", coverage.tested_endpoints.to_string()),
        ("confirmed", coverage.confirmed_endpoints.to_string()),
        ("untested", coverage.untested_endpoints.to_string()),
        ("coverage", format!("{:.0}%", coverage.coverage_pct)),
    ];
    cards
        .iter()
        .map(|(label, value)| {
            format!(
                "<div class=\"card\"><b>{}</b><span>{}</span></div>",
                escape(value),
                escape(label)
            )
        })
        .collect()
}

fn coverage_rows(coverage: &CoverageSummary) -> String {
    if coverage.endpoints.is_empty() {
        return "<tr><td colspan=\"6\" class=\"muted\">no endpoints in the ledger yet</td></tr>"
            .to_string();
    }
    coverage
        .endpoints
        .iter()
        .map(|row| {
            let classes = if row.classes_tested.is_empty() {
                "-".to_string()
            } else {
                row.classes_tested
                    .iter()
                    .map(|class| escape(class))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            format!(
                "<tr><td><code>{}</code></td><td>{}<div class=\"muted\">{}</div></td><td><span class=\"badge {}\">{}</span></td><td>{}</td><td>{} / {}</td><td>{}</td></tr>",
                escape(&row.method),
                escape(&row.route),
                escape(&row.target),
                escape(&row.status),
                escape(&row.status),
                classes,
                row.probes_completed,
                row.hypotheses_total,
                row.confirmed_count
            )
        })
        .collect()
}

const INDEX: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Harness ledger</title>
<style>
  :root { color-scheme: dark; }
  body { font: 14px/1.5 ui-monospace, SFMono-Regular, Menlo, monospace; margin: 0; padding: 24px; background: #101418; color: #d7dee8; }
  h1 { font-size: 18px; margin: 0 0 4px; }
  h2 { font-size: 14px; text-transform: uppercase; letter-spacing: .08em; color: #8fa8c0; margin: 28px 0 8px; }
  .sub { color: #7e93a8; margin-bottom: 20px; }
  .cards { display: flex; gap: 10px; flex-wrap: wrap; }
  .card { background: #19212a; border: 1px solid #263340; border-radius: 8px; padding: 10px 14px; min-width: 120px; }
  .card b { display: block; font-size: 20px; color: #f0f6ff; }
  .card span { color: #8fa8c0; font-size: 11px; text-transform: uppercase; letter-spacing: .06em; }
  table { width: 100%; border-collapse: collapse; background: #151c24; border: 1px solid #24303d; border-radius: 8px; overflow: hidden; }
  th, td { text-align: left; padding: 7px 10px; border-bottom: 1px solid #1f2a35; vertical-align: top; }
  th { color: #8fa8c0; font-weight: 600; font-size: 11px; text-transform: uppercase; letter-spacing: .06em; }
  .confirmed { color: #6ee7a8; } .likely { color: #8fc2f2; } .rejected { color: #f29b9b; } .inconclusive { color: #c3a6f2; } .candidate { color: #f2d479; } .tried { color: #9fb2c6; }
  .tested { color: #8fc2f2; } .partial { color: #f2d479; } .discovered { color: #9fb2c6; }
  .badge { display: inline-block; padding: 1px 8px; border-radius: 999px; border: 1px solid currentColor; font-size: 10px; text-transform: uppercase; letter-spacing: .05em; }
  .muted { color: #73879b; }
  .proof { background: #151c24; border: 1px solid #24303d; border-radius: 8px; padding: 10px 12px; margin: 6px 0; }
  code { color: #c7d6e6; }
</style>
</head>
<body>
<h1>Harness ledger</h1>
<div class="sub">Live from SQLite. Read-only view; scope stays on the operator's machine.</div>
<div class="cards" id="cards"></div>
<h2>Endpoint coverage</h2>
<div class="cards">{{COVERAGE_CARDS}}</div>
<table><thead><tr><th>method</th><th>route</th><th>status</th><th>classes tested</th><th>probes</th><th>confirmed</th></tr></thead><tbody>{{COVERAGE_ROWS}}</tbody></table>
<h2>Ledger</h2>
<table><thead><tr><th>target</th><th>class</th><th>technique</th><th>result</th><th>tokens</th><th>agent</th></tr></thead><tbody id="ledger"></tbody></table>
<h2>Proof artifacts</h2><div id="proofs" class="muted">none yet</div>
<script>
function esc(value) {
  return String(value ?? '').replace(/[&<>"']/g, ch => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[ch]));
}
function render(entries, proofs) {
  const counts = { tried: 0, found_candidate: 0, confirmed: 0, likely: 0, rejected: 0, inconclusive: 0 };
  let tokens = 0;
  entries.forEach(e => { counts[e.result] = (counts[e.result] || 0) + 1; tokens += Number(e.cost_tokens || 0); });
  const perFinding = counts.confirmed ? Math.floor(tokens / counts.confirmed) : null;
  const verified = counts.confirmed + counts.likely + counts.rejected;
  const rejectionRate = verified ? (counts.rejected * 100 / verified) : null;
  const cards = [
    ['attempts', entries.length],
    ['pending', counts.found_candidate],
    ['confirmed', counts.confirmed],
    ['likely', counts.likely],
    ['rejected', counts.rejected],
    ['inconclusive', counts.inconclusive],
    ['rejection rate', rejectionRate === null ? 'n/a' : rejectionRate.toFixed(0) + '%'],
    ['total tokens', tokens],
    ['tokens / confirmed', perFinding === null ? 'n/a' : perFinding],
  ];
  document.getElementById('cards').innerHTML = cards.map(([label, value]) =>
    '<div class="card"><b>' + esc(value) + '</b><span>' + esc(label) + '</span></div>').join('');
  document.getElementById('ledger').innerHTML = entries.slice().reverse().map(e =>
    '<tr><td>' + esc(e.target) + '</td><td>' + esc(e.vuln_class) + '</td><td>' + esc(e.technique) +
    '</td><td class="' + esc(e.result) + '">' + esc(e.result) + '</td><td>' + esc(e.cost_tokens) +
    '</td><td class="muted">' + esc(e.agent) + '</td></tr>').join('');
  document.getElementById('proofs').innerHTML = proofs.length ? proofs.map(p =>
    '<div class="proof"><b class="' + esc(p.outcome) + '">' + esc(p.outcome) + '</b> ' +
    (p.kind ? '<code>' + esc(p.kind) + '</code> ' : '') + esc(p.evidence) +
    '<div class="muted">' + (p.steps || []).map(esc).join('<br>') + '</div></div>').join('') : 'none yet';
}
function refresh() {
  fetch('/api/ledger').then(r => r.json()).then(entries =>
    fetch('/api/proofs').then(r => r.json()).then(proofs => render(entries, proofs))).catch(() => {});
}
const source = new EventSource('/events');
source.addEventListener('snapshot', event => {
  const data = JSON.parse(event.data);
  render(data.entries, data.proofs);
});
source.onerror = () => { source.close(); refresh(); };
refresh();
</script>
</body>
</html>
"#;
