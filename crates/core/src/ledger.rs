use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::str::FromStr;
use std::time::Duration;

use serde::Serialize;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteRow};
use sqlx::{Row, SqlitePool};
use thiserror::Error;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::error::FeralError;
use crate::orchestrator::route_template;
use crate::planner::LlmUsage;
use crate::skills::Signals;
use crate::task_graph::{TaskNode, TaskStatus};
use crate::tool::{UnknownVulnClass, VulnClass};

const SCHEMA: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS ledger (
        id          TEXT PRIMARY KEY,
        target      TEXT NOT NULL,
        vuln_class  TEXT NOT NULL,
        technique   TEXT NOT NULL,
        agent_id    TEXT NOT NULL,
        result      TEXT NOT NULL,
        cost_tokens INTEGER NOT NULL,
        duration_ms INTEGER NOT NULL DEFAULT 0,
        chain_id    TEXT,
        setup       TEXT,
        ts          TEXT NOT NULL
    )",
    "CREATE INDEX IF NOT EXISTS idx_ledger_target_class ON ledger (target, vuln_class)",
    "CREATE TABLE IF NOT EXISTS proofs (
        id              TEXT PRIMARY KEY,
        ledger_id       TEXT NOT NULL,
        outcome         TEXT NOT NULL,
        kind            TEXT,
        evidence        TEXT NOT NULL,
        steps           TEXT NOT NULL,
        curl            TEXT,
        parent_proof_id TEXT,
        variant_of      TEXT,
        ts              TEXT NOT NULL
    )",
    "CREATE INDEX IF NOT EXISTS idx_proofs_ledger ON proofs (ledger_id)",
    "CREATE TABLE IF NOT EXISTS endpoints (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        target      TEXT NOT NULL,
        method      TEXT NOT NULL,
        route       TEXT NOT NULL,
        parameter   TEXT,
        technology  TEXT,
        source      TEXT NOT NULL,
        ts          TEXT NOT NULL,
        UNIQUE(target, method, route, parameter)
    )",
    "CREATE TABLE IF NOT EXISTS identities (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        target      TEXT NOT NULL,
        role        TEXT NOT NULL,
        identifiers TEXT NOT NULL,
        ts          TEXT NOT NULL,
        UNIQUE(target, role)
    )",
    "CREATE TABLE IF NOT EXISTS hypotheses (
        id           TEXT PRIMARY KEY,
        dedupe_key   TEXT NOT NULL UNIQUE,
        target       TEXT NOT NULL,
        method       TEXT NOT NULL,
        route        TEXT NOT NULL,
        parameter    TEXT,
        vuln_class   TEXT NOT NULL,
        actor_role   TEXT NOT NULL,
        technique    TEXT NOT NULL,
        priority     REAL NOT NULL,
        status       TEXT NOT NULL,
        ts           TEXT NOT NULL
    )",
    "CREATE TABLE IF NOT EXISTS verdicts (
        id            INTEGER PRIMARY KEY AUTOINCREMENT,
        dedupe_key    TEXT NOT NULL,
        ledger_id     TEXT,
        outcome       TEXT NOT NULL,
        kind          TEXT,
        evidence      TEXT NOT NULL,
        ts            TEXT NOT NULL
    )",
    "CREATE INDEX IF NOT EXISTS idx_verdicts_key ON verdicts (dedupe_key)",
    "CREATE TABLE IF NOT EXISTS retest_records (
        retest_id    TEXT PRIMARY KEY,
        proof_id     TEXT NOT NULL,
        finding_id   TEXT NOT NULL,
        outcome      TEXT NOT NULL,
        summary      TEXT NOT NULL,
        error_detail TEXT,
        created_at   TEXT NOT NULL
    )",
    "CREATE INDEX IF NOT EXISTS idx_retests_proof ON retest_records (proof_id)",
    "CREATE TABLE IF NOT EXISTS fix_regressions (\n        id         INTEGER PRIMARY KEY AUTOINCREMENT,\n        proof_id   TEXT NOT NULL,\n        finding_id TEXT NOT NULL,\n        status     TEXT NOT NULL,\n        checked    INTEGER NOT NULL,\n        ts         TEXT NOT NULL\n    )",
    "CREATE TABLE IF NOT EXISTS policy_blocks (
        id         INTEGER PRIMARY KEY AUTOINCREMENT,
        violation  TEXT NOT NULL,
        target     TEXT NOT NULL,
        ts         TEXT NOT NULL
    )",
    "CREATE INDEX IF NOT EXISTS idx_policy_blocks_violation ON policy_blocks (violation)",
    "CREATE TABLE IF NOT EXISTS shadow_endpoints (
        target     TEXT NOT NULL,
        method     TEXT NOT NULL,
        route      TEXT NOT NULL,
        ts         TEXT NOT NULL,
        UNIQUE(target, method, route)
    )",
    "CREATE TABLE IF NOT EXISTS device_actions (
        id            INTEGER PRIMARY KEY AUTOINCREMENT,
        binary        TEXT NOT NULL,
        args          TEXT NOT NULL,
        exit_status   INTEGER,
        output_sha256 TEXT NOT NULL,
        ts            TEXT NOT NULL
    )",
    "CREATE TABLE IF NOT EXISTS subagent_runs (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        subagent    TEXT NOT NULL,
        stage       TEXT NOT NULL,
        status      TEXT NOT NULL,
        detail      TEXT NOT NULL,
        tokens_used INTEGER NOT NULL,
        ts          TEXT NOT NULL
    )",
    "CREATE TABLE IF NOT EXISTS resource_objects (
        id            INTEGER PRIMARY KEY AUTOINCREMENT,
        target        TEXT NOT NULL DEFAULT '',
        resource_type TEXT NOT NULL,
        role          TEXT NOT NULL,
        object_id     TEXT NOT NULL,
        ts            TEXT NOT NULL,
        UNIQUE(target, resource_type, role, object_id)
    )",
    "CREATE TABLE IF NOT EXISTS llm_traces (
        id                  INTEGER PRIMARY KEY AUTOINCREMENT,
        iteration           INTEGER NOT NULL,
        subagent            TEXT NOT NULL,
        model               TEXT NOT NULL,
        prompt_redacted     TEXT NOT NULL,
        response_raw        TEXT NOT NULL,
        parsed_ok           INTEGER NOT NULL,
        tokens_in           INTEGER NOT NULL,
        tokens_out          INTEGER NOT NULL,
        cached_input_tokens INTEGER NOT NULL DEFAULT 0,
        cost_usd            REAL NOT NULL DEFAULT 0,
        latency_ms          INTEGER NOT NULL,
        ts                  TEXT NOT NULL
    )",
    "CREATE TABLE IF NOT EXISTS llm_spend (
        id                  INTEGER PRIMARY KEY AUTOINCREMENT,
        phase               TEXT NOT NULL,
        provider            TEXT NOT NULL,
        model               TEXT NOT NULL,
        input_tokens        INTEGER NOT NULL,
        output_tokens       INTEGER NOT NULL,
        cached_input_tokens INTEGER NOT NULL,
        cost_usd            REAL NOT NULL,
        latency_ms          INTEGER NOT NULL DEFAULT 0,
        ts                  TEXT NOT NULL
    )",
    "CREATE INDEX IF NOT EXISTS idx_llm_spend_phase ON llm_spend (phase)",
    "CREATE TABLE IF NOT EXISTS run_status (
        id     INTEGER PRIMARY KEY CHECK (id = 1),
        status TEXT NOT NULL,
        detail TEXT NOT NULL,
        ts     TEXT NOT NULL
    )",
    "CREATE TABLE IF NOT EXISTS task_nodes (
        id         TEXT PRIMARY KEY,
        label      TEXT NOT NULL,
        parents    TEXT NOT NULL,
        target     TEXT NOT NULL,
        method     TEXT NOT NULL,
        route      TEXT NOT NULL,
        vuln_class TEXT NOT NULL,
        status     TEXT NOT NULL,
        detail     TEXT NOT NULL,
        ts         TEXT NOT NULL
    )",
    "CREATE TABLE IF NOT EXISTS response_digests (
        id     INTEGER PRIMARY KEY AUTOINCREMENT,
        target TEXT NOT NULL,
        route  TEXT NOT NULL,
        digest TEXT NOT NULL,
        ts     TEXT NOT NULL
    )",
    "CREATE TABLE IF NOT EXISTS probe_run (
        id     INTEGER PRIMARY KEY CHECK (id = 1),
        run_id TEXT NOT NULL
    )",
    "CREATE TABLE IF NOT EXISTS probe_markers (
        id     INTEGER PRIMARY KEY AUTOINCREMENT,
        run_id TEXT NOT NULL,
        seq    INTEGER NOT NULL,
        marker TEXT NOT NULL UNIQUE,
        kind   TEXT NOT NULL,
        status TEXT NOT NULL,
        ts     TEXT NOT NULL,
        UNIQUE(run_id, seq)
    )",
    "CREATE INDEX IF NOT EXISTS idx_probe_markers_marker ON probe_markers (marker)",
    "CREATE TABLE IF NOT EXISTS proxy_requests (\n        id          INTEGER PRIMARY KEY AUTOINCREMENT,\n        method      TEXT NOT NULL,\n        target      TEXT NOT NULL,\n        resolved_ip TEXT,\n        status      INTEGER NOT NULL,\n        detail      TEXT NOT NULL,\n        ts          TEXT NOT NULL\n    )",
    "CREATE INDEX IF NOT EXISTS idx_proxy_requests_ts ON proxy_requests (ts)",
    "CREATE TABLE IF NOT EXISTS audit_snapshots (\n        id            TEXT PRIMARY KEY,\n        target        TEXT NOT NULL,\n        manifest_hash TEXT NOT NULL,\n        manifest_json TEXT NOT NULL,\n        ts            TEXT NOT NULL\n    )",
    "CREATE TABLE IF NOT EXISTS audit_segments (\n        snapshot_id TEXT NOT NULL,\n        segment_id  TEXT NOT NULL,\n        file        TEXT NOT NULL,\n        symbol      TEXT,\n        start_line  INTEGER NOT NULL,\n        end_line    INTEGER NOT NULL,\n        status      TEXT NOT NULL,\n        detail      TEXT NOT NULL,\n        ts          TEXT NOT NULL,\n        PRIMARY KEY (snapshot_id, segment_id)\n    )",
    "CREATE INDEX IF NOT EXISTS idx_audit_segments_snapshot ON audit_segments (snapshot_id)",
    "CREATE TABLE IF NOT EXISTS audit_findings (\n        id          TEXT PRIMARY KEY,\n        snapshot_id TEXT NOT NULL,\n        segment_id  TEXT NOT NULL,\n        file        TEXT NOT NULL,\n        start_line  INTEGER NOT NULL,\n        end_line    INTEGER NOT NULL,\n        snippet     TEXT NOT NULL,\n        vuln_class  TEXT NOT NULL,\n        title       TEXT NOT NULL,\n        rationale   TEXT NOT NULL,\n        verdict     TEXT NOT NULL,\n        proof_kind  TEXT,\n        ledger_id   TEXT,\n        proof_id    TEXT,\n        ts          TEXT NOT NULL,\n        UNIQUE(snapshot_id, segment_id, file, start_line, end_line, title)\n    )",
];

pub const MAX_REJECTION_DELTAS: usize = 8;

pub fn rfc3339(timestamp: OffsetDateTime) -> String {
    timestamp
        .format(&Rfc3339)
        .unwrap_or_else(|_| timestamp.to_string())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttemptResult {
    Tried,
    FoundCandidate,
    Confirmed,
    Likely,
    Rejected,
    Inconclusive,
}

impl AttemptResult {
    pub fn as_str(self) -> &'static str {
        match self {
            AttemptResult::Tried => "tried",
            AttemptResult::FoundCandidate => "found_candidate",
            AttemptResult::Confirmed => "confirmed",
            AttemptResult::Likely => "likely",
            AttemptResult::Rejected => "rejected",
            AttemptResult::Inconclusive => "inconclusive",
        }
    }

    pub fn is_verdict(self) -> bool {
        matches!(
            self,
            AttemptResult::Confirmed
                | AttemptResult::Likely
                | AttemptResult::Rejected
                | AttemptResult::Inconclusive
        )
    }
}

pub fn tokens_per_confirmed(total_tokens: u64, confirmed: usize) -> Option<u64> {
    (confirmed > 0).then(|| total_tokens / confirmed as u64)
}

#[derive(Debug, Error, PartialEq, Eq)]
#[error("unknown attempt result: {0}")]
pub struct UnknownAttemptResult(pub String);

impl FromStr for AttemptResult {
    type Err = UnknownAttemptResult;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Ok(match value {
            "tried" => AttemptResult::Tried,
            "found_candidate" => AttemptResult::FoundCandidate,
            "confirmed" => AttemptResult::Confirmed,
            "likely" => AttemptResult::Likely,
            "rejected" | "discarded" => AttemptResult::Rejected,
            "inconclusive" | "pending" => AttemptResult::Inconclusive,
            other => return Err(UnknownAttemptResult(other.to_string())),
        })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct LedgerEntry {
    pub id: Uuid,
    pub endpoint_or_target: String,
    pub hypothesis: VulnClass,
    pub technique: String,
    pub agent_id: String,
    pub result: AttemptResult,
    pub cost_tokens: u64,
    pub duration_ms: u64,
    pub chain_id: Option<String>,
    pub setup: Option<String>,
    pub timestamp: OffsetDateTime,
}

impl LedgerEntry {
    pub fn new(
        endpoint_or_target: impl Into<String>,
        hypothesis: VulnClass,
        technique: impl Into<String>,
        agent_id: impl Into<String>,
        result: AttemptResult,
        cost_tokens: u64,
    ) -> Self {
        Self {
            id: Uuid::new_v4(),
            endpoint_or_target: endpoint_or_target.into(),
            hypothesis,
            technique: technique.into(),
            agent_id: agent_id.into(),
            result,
            cost_tokens,
            duration_ms: 0,
            chain_id: None,
            setup: None,
            timestamp: OffsetDateTime::now_utc(),
        }
    }

    pub fn with_duration(mut self, duration_ms: u64) -> Self {
        self.duration_ms = duration_ms;
        self
    }

    pub fn with_chain(mut self, chain_id: impl Into<String>) -> Self {
        self.chain_id = Some(chain_id.into());
        self
    }

    pub fn with_setup(mut self, setup: impl Into<String>) -> Self {
        self.setup = Some(setup.into());
        self
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ProofRecord {
    pub id: Uuid,
    pub ledger_id: Uuid,
    pub outcome: AttemptResult,
    pub kind: Option<String>,
    pub evidence: String,
    pub steps: Vec<String>,
    pub curl: Option<String>,
    pub parent_proof_id: Option<Uuid>,
    pub variant_of: Option<String>,
    pub timestamp: OffsetDateTime,
}

impl ProofRecord {
    pub fn new(
        ledger_id: Uuid,
        outcome: AttemptResult,
        kind: Option<String>,
        evidence: impl Into<String>,
        steps: Vec<String>,
    ) -> Self {
        Self {
            id: Uuid::new_v4(),
            ledger_id,
            outcome,
            kind,
            evidence: evidence.into(),
            steps,
            curl: None,
            parent_proof_id: None,
            variant_of: None,
            timestamp: OffsetDateTime::now_utc(),
        }
    }

    pub fn with_curl(mut self, curl: impl Into<String>) -> Self {
        self.curl = Some(curl.into());
        self
    }

    pub fn with_lineage(mut self, parent_proof_id: Uuid, variant_of: impl Into<String>) -> Self {
        self.parent_proof_id = Some(parent_proof_id);
        self.variant_of = Some(variant_of.into());
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyBlock {
    pub violation: String,
    pub target: String,
    pub timestamp: OffsetDateTime,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyRequestLog {
    pub method: String,
    pub target: String,
    pub resolved_ip: Option<String>,
    pub status: u16,
    pub detail: String,
    pub timestamp: OffsetDateTime,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceAction {
    pub binary: String,
    pub args: Vec<String>,
    pub exit_status: Option<i32>,
    pub output_sha256: String,
    pub timestamp: OffsetDateTime,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeMarkerRecord {
    pub run_id: String,
    pub seq: i64,
    pub marker: String,
    pub kind: String,
    pub status: String,
    pub timestamp: OffsetDateTime,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceObject {
    pub target: String,
    pub resource_type: String,
    pub role: String,
    pub object_id: String,
    pub timestamp: OffsetDateTime,
}

#[derive(Debug, Clone, PartialEq)]
pub struct LlmTrace {
    pub id: i64,
    pub iteration: u64,
    pub subagent: String,
    pub model: String,
    pub prompt_redacted: String,
    pub response_raw: String,
    pub parsed_ok: bool,
    pub tokens_in: u64,
    pub tokens_out: u64,
    pub cached_input_tokens: u64,
    pub cost_usd: f64,
    pub latency_ms: u64,
    pub timestamp: OffsetDateTime,
}

impl LlmTrace {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        iteration: u64,
        subagent: impl Into<String>,
        model: impl Into<String>,
        prompt: impl Into<String>,
        response: impl Into<String>,
        parsed_ok: bool,
        tokens_in: u64,
        tokens_out: u64,
        latency_ms: u64,
    ) -> Self {
        Self {
            id: 0,
            iteration,
            subagent: subagent.into(),
            model: model.into(),
            prompt_redacted: prompt.into(),
            response_raw: response.into(),
            parsed_ok,
            tokens_in,
            tokens_out,
            cached_input_tokens: 0,
            cost_usd: 0.0,
            latency_ms,
            timestamp: OffsetDateTime::now_utc(),
        }
    }

    pub fn with_spend(mut self, cached_input_tokens: u64, cost_usd: f64) -> Self {
        self.cached_input_tokens = cached_input_tokens;
        self.cost_usd = cost_usd;
        self
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct LlmSpendRecord {
    pub id: i64,
    pub phase: String,
    pub provider: String,
    pub model: String,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cached_input_tokens: u64,
    pub cost_usd: f64,
    pub latency_ms: u64,
    pub timestamp: OffsetDateTime,
}

impl LlmSpendRecord {
    pub fn new(
        phase: impl Into<String>,
        provider: impl Into<String>,
        model: impl Into<String>,
        usage: LlmUsage,
        cost_usd: f64,
        latency_ms: u64,
    ) -> Self {
        Self {
            id: 0,
            phase: phase.into(),
            provider: provider.into(),
            model: model.into(),
            input_tokens: usage.input_tokens,
            output_tokens: usage.output_tokens,
            cached_input_tokens: usage.cached_input_tokens,
            cost_usd,
            latency_ms,
            timestamp: OffsetDateTime::now_utc(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct PhaseSpend {
    pub spent_usd: f64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cached_input_tokens: u64,
    pub calls: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct SpendSummary {
    pub spent_usd: f64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cached_input_tokens: u64,
    pub calls: u64,
    pub by_phase: BTreeMap<String, PhaseSpend>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunStatus {
    pub status: String,
    pub detail: String,
    pub timestamp: OffsetDateTime,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditSnapshotRecord {
    pub id: String,
    pub target: String,
    pub manifest_hash: String,
    pub manifest_json: String,
    pub timestamp: OffsetDateTime,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditSegmentRecord {
    pub snapshot_id: String,
    pub segment_id: String,
    pub file: String,
    pub symbol: Option<String>,
    pub start_line: usize,
    pub end_line: usize,
    pub status: String,
    pub detail: String,
    pub timestamp: OffsetDateTime,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditFindingRecord {
    pub id: Uuid,
    pub snapshot_id: String,
    pub segment_id: String,
    pub file: String,
    pub start_line: usize,
    pub end_line: usize,
    pub snippet: String,
    pub vuln_class: String,
    pub title: String,
    pub rationale: String,
    pub verdict: String,
    pub proof_kind: Option<String>,
    pub ledger_id: Option<Uuid>,
    pub proof_id: Option<Uuid>,
    pub timestamp: OffsetDateTime,
}

pub fn redact_secrets(text: &str) -> String {
    let bearer = regex::Regex::new(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+").expect("bearer regex");
    let jwt = regex::Regex::new(r"\beyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b")
        .expect("jwt regex");
    let token_pattern = regex::Regex::new(
        r"\b(?:sk-[A-Za-z0-9._-]{16,}|gh[pousr]_[A-Za-z0-9_-]{20,}|github_pat_[A-Za-z0-9_]{20,})\b",
    )
    .expect("token pattern regex");
    let quoted = regex::Regex::new(
        r#"(?i)"((?:proxy-)?authorization|(?:set-)?cookie|x-api-key|x-api-token|access[_-]?token|refresh[_-]?token|id[_-]?token|password|secret|token|aws[_-]?secret[_-]?access[_-]?key|aws[_-]?access[_-]?key[_-]?id|aws[_-]?session[_-]?token|secret[_-]?access[_-]?key|client[_-]?secret|private[_-]?key)"\s*:\s*"([^"]*)""#,
    )
    .expect("quoted secret regex");
    let env_quoted = regex::Regex::new(
        r#"(?i)\b(aws_secret_access_key|aws_access_key_id|aws_session_token|secret_access_key|client_secret|private_key)\s*([:=])\s*['"][^'"]*['"]"#,
    )
    .expect("quoted env secret regex");
    let env = regex::Regex::new(
        r#"(?i)\b(aws_secret_access_key|aws_access_key_id|aws_session_token|secret_access_key|client_secret|private_key)\s*[:=]\s*([^&\s"'<>]+)"#,
    )
    .expect("env secret regex");
    let header = regex::Regex::new(
        r"(?i)\b((?:proxy-)?authorization|(?:set-)?cookie|x-api-key|x-api-token)\s*:\s*[^\r\n]+",
    )
    .expect("header secret regex");
    let token = regex::Regex::new(
        r#"(?i)\b((?:access|refresh|id|auth)[_-]?token|token|api[_-]?key|x-api-key|secret|password|aws_secret_access_key|aws_access_key_id|aws_session_token|secret_access_key|client_secret|private_key)=([^&\s"'<>]+)"#,
    )
    .expect("token regex");
    let masked = bearer.replace_all(text, "Bearer <redacted>").into_owned();
    let masked = jwt.replace_all(&masked, "<redacted-jwt>").into_owned();
    let masked = token_pattern
        .replace_all(&masked, "<redacted-token>")
        .into_owned();
    let masked = quoted
        .replace_all(&masked, |captures: &regex::Captures| {
            let original = captures
                .get(0)
                .map(|matched| matched.as_str())
                .unwrap_or_default();
            let key = captures
                .get(1)
                .map(|matched| matched.as_str())
                .unwrap_or_default();
            let value = captures
                .get(2)
                .map(|matched| matched.as_str().trim())
                .unwrap_or_default();
            let placeholder = value.is_empty()
                || matches!(
                    value.to_ascii_lowercase().as_str(),
                    "string"
                        | "example"
                        | "placeholder"
                        | "null"
                        | "none"
                        | "true"
                        | "false"
                        | "<redacted>"
                )
                || (value.starts_with('<') && value.ends_with('>'))
                || (value.starts_with('{') && value.ends_with('}'))
                || (value.starts_with('$') && value.ends_with('}'));
            if placeholder {
                original.to_string()
            } else {
                format!("\"{key}\":\"<redacted>\"")
            }
        })
        .into_owned();
    let masked = env_quoted
        .replace_all(&masked, r#"$1$2"<redacted>""#)
        .into_owned();
    let masked = env.replace_all(&masked, "$1=<redacted>").into_owned();
    let masked = header.replace_all(&masked, "$1: <redacted>").into_owned();
    token.replace_all(&masked, "$1=<redacted>").into_owned()
}

static LOCAL_PROBE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub fn local_probe_marker() -> String {
    let seq = LOCAL_PROBE_SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
    format!("feral-local-{seq}")
}

fn summarize_rejection(target: &str, evidence: &str) -> String {
    let status = evidence
        .split("HTTP ")
        .nth(1)
        .and_then(|rest| {
            let digits: String = rest.chars().take_while(|ch| ch.is_ascii_digit()).collect();
            (!digits.is_empty()).then_some(digits)
        })
        .unwrap_or_else(|| "none".to_string());
    let lower = evidence.to_ascii_lowercase();
    let sanitizer = if lower.contains("sanitiz") {
        "stripped"
    } else if lower.contains("escaped") || lower.contains("encoded") {
        "escaped"
    } else {
        "none"
    };
    let compact: String = evidence
        .lines()
        .next()
        .unwrap_or(evidence)
        .chars()
        .take(140)
        .collect();
    format!("target={target}; status={status}; sanitizer={sanitizer}; error={compact}")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubagentRun {
    pub id: i64,
    pub subagent: String,
    pub stage: String,
    pub status: String,
    pub detail: String,
    pub tokens_used: u64,
    pub timestamp: OffsetDateTime,
}

#[derive(Clone)]
pub struct Ledger {
    pool: SqlitePool,
}

impl Ledger {
    pub async fn open(path: impl AsRef<Path>) -> Result<Self, FeralError> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }

        let options = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .busy_timeout(Duration::from_secs(5));
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(options)
            .await?;

        let ledger = Self { pool };
        ledger.migrate().await?;
        Ok(ledger)
    }

    pub async fn in_memory() -> Result<Self, FeralError> {
        let options = SqliteConnectOptions::new().in_memory(true);
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(options)
            .await?;

        let ledger = Self { pool };
        ledger.migrate().await?;
        Ok(ledger)
    }

    async fn migrate(&self) -> Result<(), FeralError> {
        for statement in SCHEMA {
            sqlx::query(statement).execute(&self.pool).await?;
        }
        let has_duration: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM pragma_table_info('ledger') WHERE name = 'duration_ms'",
        )
        .fetch_one(&self.pool)
        .await?;
        if has_duration == 0 {
            sqlx::query("ALTER TABLE ledger ADD COLUMN duration_ms INTEGER NOT NULL DEFAULT 0")
                .execute(&self.pool)
                .await?;
        }
        let has_chain: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM pragma_table_info('ledger') WHERE name = 'chain_id'",
        )
        .fetch_one(&self.pool)
        .await?;
        if has_chain == 0 {
            sqlx::query("ALTER TABLE ledger ADD COLUMN chain_id TEXT")
                .execute(&self.pool)
                .await?;
        }
        let has_setup: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM pragma_table_info('ledger') WHERE name = 'setup'",
        )
        .fetch_one(&self.pool)
        .await?;
        if has_setup == 0 {
            sqlx::query("ALTER TABLE ledger ADD COLUMN setup TEXT")
                .execute(&self.pool)
                .await?;
        }
        let has_curl: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM pragma_table_info('proofs') WHERE name = 'curl'",
        )
        .fetch_one(&self.pool)
        .await?;
        if has_curl == 0 {
            sqlx::query("ALTER TABLE proofs ADD COLUMN curl TEXT")
                .execute(&self.pool)
                .await?;
        }
        let has_parent_proof: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM pragma_table_info('proofs') WHERE name = 'parent_proof_id'",
        )
        .fetch_one(&self.pool)
        .await?;
        if has_parent_proof == 0 {
            sqlx::query("ALTER TABLE proofs ADD COLUMN parent_proof_id TEXT")
                .execute(&self.pool)
                .await?;
        }
        let has_variant_of: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM pragma_table_info('proofs') WHERE name = 'variant_of'",
        )
        .fetch_one(&self.pool)
        .await?;
        if has_variant_of == 0 {
            sqlx::query("ALTER TABLE proofs ADD COLUMN variant_of TEXT")
                .execute(&self.pool)
                .await?;
        }
        let has_cached_tokens: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM pragma_table_info('llm_traces') WHERE name = 'cached_input_tokens'",
        )
        .fetch_one(&self.pool)
        .await?;
        if has_cached_tokens == 0 {
            sqlx::query(
                "ALTER TABLE llm_traces ADD COLUMN cached_input_tokens INTEGER NOT NULL DEFAULT 0",
            )
            .execute(&self.pool)
            .await?;
        }
        let has_trace_cost: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM pragma_table_info('llm_traces') WHERE name = 'cost_usd'",
        )
        .fetch_one(&self.pool)
        .await?;
        if has_trace_cost == 0 {
            sqlx::query("ALTER TABLE llm_traces ADD COLUMN cost_usd REAL NOT NULL DEFAULT 0")
                .execute(&self.pool)
                .await?;
        }
        Ok(())
    }

    pub async fn already_tried(
        &self,
        target: &str,
        vuln_class: VulnClass,
    ) -> Result<bool, FeralError> {
        let row = sqlx::query("SELECT 1 FROM ledger WHERE target = ? AND vuln_class = ? LIMIT 1")
            .bind(target)
            .bind(vuln_class.as_str())
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.is_some())
    }

    pub async fn record(&self, entry: &LedgerEntry) -> Result<(), FeralError> {
        sqlx::query(
            "INSERT INTO ledger (id, target, vuln_class, technique, agent_id, result, cost_tokens, duration_ms, chain_id, setup, ts)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(entry.id.to_string())
        .bind(&entry.endpoint_or_target)
        .bind(entry.hypothesis.as_str())
        .bind(&entry.technique)
        .bind(&entry.agent_id)
        .bind(entry.result.as_str())
        .bind(entry.cost_tokens as i64)
        .bind(entry.duration_ms as i64)
        .bind(entry.chain_id.as_deref())
        .bind(entry.setup.as_deref())
        .bind(rfc3339(entry.timestamp))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn entries(&self) -> Result<Vec<LedgerEntry>, FeralError> {
        let rows = sqlx::query(
            "SELECT id, target, vuln_class, technique, agent_id, result, cost_tokens, duration_ms, chain_id, setup, ts
             FROM ledger ORDER BY ts ASC, rowid ASC",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(map_entry).collect()
    }

    pub async fn candidates(&self) -> Result<Vec<LedgerEntry>, FeralError> {
        let rows = sqlx::query(
            "SELECT id, target, vuln_class, technique, agent_id, result, cost_tokens, duration_ms, chain_id, setup, ts
             FROM ledger WHERE result = ? ORDER BY ts ASC, rowid ASC",
        )
        .bind(AttemptResult::FoundCandidate.as_str())
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(map_entry).collect()
    }

    pub async fn set_chain(&self, id: Uuid, chain_id: &str) -> Result<(), FeralError> {
        let affected = sqlx::query("UPDATE ledger SET chain_id = ? WHERE id = ?")
            .bind(chain_id)
            .bind(id.to_string())
            .execute(&self.pool)
            .await?
            .rows_affected();
        if affected == 0 {
            return Err(FeralError::CorruptRow(format!(
                "ledger entry {id} not found"
            )));
        }
        Ok(())
    }

    pub async fn confirmed(&self) -> Result<Vec<LedgerEntry>, FeralError> {
        let rows = sqlx::query(
            "SELECT id, target, vuln_class, technique, agent_id, result, cost_tokens, duration_ms, chain_id, setup, ts
             FROM ledger WHERE result = ? ORDER BY ts ASC, rowid ASC",
        )
        .bind(AttemptResult::Confirmed.as_str())
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(map_entry).collect()
    }

    pub async fn set_result(&self, id: Uuid, result: AttemptResult) -> Result<(), FeralError> {
        if !result.is_verdict() {
            return Err(FeralError::Config(format!(
                "only verdict states may rewrite a ledger row (got '{}')",
                result.as_str()
            )));
        }

        let affected = sqlx::query("UPDATE ledger SET result = ? WHERE id = ?")
            .bind(result.as_str())
            .bind(id.to_string())
            .execute(&self.pool)
            .await?
            .rows_affected();
        if affected == 0 {
            return Err(FeralError::CorruptRow(format!(
                "ledger entry {id} not found"
            )));
        }
        Ok(())
    }

    pub async fn record_proof(&self, proof: &ProofRecord) -> Result<(), FeralError> {
        let steps = serde_json::to_string(&proof.steps)
            .map_err(|err| FeralError::CorruptRow(format!("proof steps: {err}")))?;
        sqlx::query(
            "INSERT INTO proofs (id, ledger_id, outcome, kind, evidence, steps, curl, parent_proof_id, variant_of, ts)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(proof.id.to_string())
        .bind(proof.ledger_id.to_string())
        .bind(proof.outcome.as_str())
        .bind(proof.kind.as_deref())
        .bind(&proof.evidence)
        .bind(steps)
        .bind(proof.curl.as_deref())
        .bind(proof.parent_proof_id.map(|id| id.to_string()))
        .bind(proof.variant_of.as_deref())
        .bind(rfc3339(proof.timestamp))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn proofs(&self) -> Result<Vec<ProofRecord>, FeralError> {
        let rows = sqlx::query(
            "SELECT id, ledger_id, outcome, kind, evidence, steps, curl, parent_proof_id, variant_of, ts
             FROM proofs ORDER BY ts ASC, rowid ASC",
        )
        .fetch_all(&self.pool)
        .await?;

        rows.iter()
            .map(|row| {
                let id: String = row.try_get("id")?;
                let ledger_id: String = row.try_get("ledger_id")?;
                let outcome: String = row.try_get("outcome")?;
                let steps: String = row.try_get("steps")?;
                let ts: String = row.try_get("ts")?;
                let parent_proof_id: Option<String> = row.try_get("parent_proof_id")?;

                Ok(ProofRecord {
                    id: Uuid::parse_str(&id)
                        .map_err(|err| FeralError::CorruptRow(format!("proof id '{id}': {err}")))?,
                    ledger_id: Uuid::parse_str(&ledger_id).map_err(|err| {
                        FeralError::CorruptRow(format!("proof ledger_id '{ledger_id}': {err}"))
                    })?,
                    outcome: AttemptResult::from_str(&outcome).map_err(
                        |err: UnknownAttemptResult| FeralError::CorruptRow(err.to_string()),
                    )?,
                    kind: row.try_get("kind")?,
                    evidence: row.try_get("evidence")?,
                    steps: serde_json::from_str(&steps).map_err(|err| {
                        FeralError::CorruptRow(format!("proof steps '{steps}': {err}"))
                    })?,
                    curl: row.try_get("curl")?,
                    parent_proof_id: parent_proof_id
                        .map(|id| {
                            Uuid::parse_str(&id).map_err(|err| {
                                FeralError::CorruptRow(format!(
                                    "proof parent_proof_id '{id}': {err}"
                                ))
                            })
                        })
                        .transpose()?,
                    variant_of: row.try_get("variant_of")?,
                    timestamp: OffsetDateTime::parse(&ts, &Rfc3339)
                        .map_err(|err| FeralError::CorruptRow(format!("proof ts '{ts}': {err}")))?,
                })
            })
            .collect()
    }

    pub async fn entry(&self, id: Uuid) -> Result<Option<LedgerEntry>, FeralError> {
        let row = sqlx::query(
            "SELECT id, target, vuln_class, technique, agent_id, result, cost_tokens, duration_ms, chain_id, setup, ts
             FROM ledger WHERE id = ?",
        )
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await?;
        match row {
            Some(row) => Ok(Some(map_entry(&row)?)),
            None => Ok(None),
        }
    }

    pub async fn proof(&self, id: Uuid) -> Result<Option<ProofRecord>, FeralError> {
        Ok(self
            .proofs()
            .await?
            .into_iter()
            .find(|proof| proof.id == id))
    }

    pub async fn confirmed_proof_by_key(
        &self,
        selector: &str,
    ) -> Result<Option<ConfirmedProof>, FeralError> {
        let id = Uuid::parse_str(selector.trim())
            .map_err(|err| FeralError::Config(format!("proof id '{selector}': {err}")))?;
        self.confirmed_proof(id).await
    }

    pub async fn confirmed_proofs(&self) -> Result<Vec<ConfirmedProof>, FeralError> {
        let mut out = Vec::new();
        for proof in self.proofs().await? {
            if proof.outcome != AttemptResult::Confirmed {
                continue;
            }
            let Some(finding) = self.entry(proof.ledger_id).await? else {
                continue;
            };
            if finding.result == AttemptResult::Confirmed {
                out.push(ConfirmedProof { proof, finding });
            }
        }
        Ok(out)
    }

    pub async fn confirmed_proof(
        &self,
        proof_id: Uuid,
    ) -> Result<Option<ConfirmedProof>, FeralError> {
        let Some(proof) = self.proof(proof_id).await? else {
            return Ok(None);
        };
        let Some(finding) = self.entry(proof.ledger_id).await? else {
            return Ok(None);
        };
        if proof.outcome != AttemptResult::Confirmed || finding.result != AttemptResult::Confirmed {
            return Ok(None);
        }
        Ok(Some(ConfirmedProof { proof, finding }))
    }

    pub async fn proof_for_finding(
        &self,
        finding_id: Uuid,
    ) -> Result<Option<ConfirmedProof>, FeralError> {
        let Some(finding) = self.entry(finding_id).await? else {
            return Ok(None);
        };
        for proof in self.proofs().await? {
            if proof.ledger_id == finding_id && proof.outcome == AttemptResult::Confirmed {
                return Ok(Some(ConfirmedProof { proof, finding }));
            }
        }
        Ok(None)
    }

    pub async fn record_retest(&self, record: &RetestRecord) -> Result<(), FeralError> {
        sqlx::query(
            "INSERT INTO retest_records (retest_id, proof_id, finding_id, outcome, summary, error_detail, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(record.retest_id.to_string())
        .bind(record.proof_id.to_string())
        .bind(record.finding_id.to_string())
        .bind(record.outcome.as_str())
        .bind(&record.summary)
        .bind(record.error_detail.as_deref())
        .bind(rfc3339(record.created_at))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn record_fix_regression(
        &self,
        record: &FixRegressionRecord,
    ) -> Result<(), FeralError> {
        sqlx::query(
            "INSERT INTO fix_regressions (proof_id, finding_id, status, checked, ts)
             VALUES (?, ?, ?, ?, ?)",
        )
        .bind(record.proof_id.to_string())
        .bind(record.finding_id.to_string())
        .bind(&record.status)
        .bind(record.checked as i64)
        .bind(rfc3339(record.timestamp))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn latest_fix_regression(&self) -> Result<Option<FixRegressionRecord>, FeralError> {
        let row = sqlx::query(
            "SELECT proof_id, finding_id, status, checked, ts
             FROM fix_regressions ORDER BY id DESC LIMIT 1",
        )
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(map_fix_regression).transpose()
    }

    pub async fn record_policy_block(
        &self,
        violation: &str,
        target: &str,
    ) -> Result<(), FeralError> {
        sqlx::query("INSERT INTO policy_blocks (violation, target, ts) VALUES (?, ?, ?)")
            .bind(violation)
            .bind(target)
            .bind(rfc3339(OffsetDateTime::now_utc()))
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn record_proxy_request(
        &self,
        method: &str,
        target: &str,
        resolved_ip: Option<&str>,
        status: u16,
        detail: &str,
    ) -> Result<(), FeralError> {
        sqlx::query(
            "INSERT INTO proxy_requests (method, target, resolved_ip, status, detail, ts)\n             VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(method)
        .bind(redact_secrets(target))
        .bind(resolved_ip.map(redact_secrets))
        .bind(i64::from(status))
        .bind(redact_secrets(detail))
        .bind(rfc3339(OffsetDateTime::now_utc()))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn proxy_requests(&self) -> Result<Vec<ProxyRequestLog>, FeralError> {
        let rows = sqlx::query(
            "SELECT method, target, resolved_ip, status, detail, ts\n             FROM proxy_requests ORDER BY id ASC",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| {
                let ts: String = row.try_get("ts")?;
                let status: i64 = row.try_get("status")?;
                Ok(ProxyRequestLog {
                    method: row.try_get("method")?,
                    target: row.try_get("target")?,
                    resolved_ip: row.try_get("resolved_ip")?,
                    status: status.clamp(0, i64::from(u16::MAX)) as u16,
                    detail: row.try_get("detail")?,
                    timestamp: OffsetDateTime::parse(&ts, &Rfc3339).map_err(|err| {
                        FeralError::CorruptRow(format!("proxy request ts '{ts}': {err}"))
                    })?,
                })
            })
            .collect()
    }

    pub async fn policy_blocks(&self) -> Result<Vec<PolicyBlock>, FeralError> {
        let rows = sqlx::query(
            "SELECT violation, target, ts FROM policy_blocks ORDER BY ts ASC, rowid ASC",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| {
                let ts: String = row.try_get("ts")?;
                Ok(PolicyBlock {
                    violation: row.try_get("violation")?,
                    target: row.try_get("target")?,
                    timestamp: OffsetDateTime::parse(&ts, &Rfc3339).map_err(|err| {
                        FeralError::CorruptRow(format!("policy block ts '{ts}': {err}"))
                    })?,
                })
            })
            .collect()
    }

    pub async fn record_device_action(
        &self,
        binary: &str,
        args: &[String],
        exit_status: Option<i32>,
        output_sha256: &str,
    ) -> Result<(), FeralError> {
        let redacted: Vec<String> = args.iter().map(|arg| redact_secrets(arg)).collect();
        let args = serde_json::to_string(&redacted)
            .map_err(|err| FeralError::Config(format!("device action args: {err}")))?;
        sqlx::query(
            "INSERT INTO device_actions (binary, args, exit_status, output_sha256, ts)
             VALUES (?, ?, ?, ?, ?)",
        )
        .bind(binary)
        .bind(args)
        .bind(exit_status)
        .bind(output_sha256)
        .bind(rfc3339(OffsetDateTime::now_utc()))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn device_actions(&self) -> Result<Vec<DeviceAction>, FeralError> {
        let rows = sqlx::query(
            "SELECT binary, args, exit_status, output_sha256, ts
             FROM device_actions ORDER BY id ASC",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| {
                let args: String = row.try_get("args")?;
                let ts: String = row.try_get("ts")?;
                Ok(DeviceAction {
                    binary: row.try_get("binary")?,
                    args: serde_json::from_str(&args).map_err(|err| {
                        FeralError::CorruptRow(format!("device action args '{args}': {err}"))
                    })?,
                    exit_status: row.try_get("exit_status")?,
                    output_sha256: row.try_get("output_sha256")?,
                    timestamp: OffsetDateTime::parse(&ts, &Rfc3339).map_err(|err| {
                        FeralError::CorruptRow(format!("device action ts '{ts}': {err}"))
                    })?,
                })
            })
            .collect()
    }

    pub async fn device_action_count(&self) -> Result<u64, FeralError> {
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM device_actions")
            .fetch_one(&self.pool)
            .await?;
        Ok(count.max(0) as u64)
    }

    pub async fn allocate_probe_marker(&self, kind: &str) -> Result<String, FeralError> {
        let mut tx = self.pool.begin().await?;
        let existing: Option<String> =
            sqlx::query_scalar("SELECT run_id FROM probe_run WHERE id = 1")
                .fetch_optional(&mut *tx)
                .await?;
        let run_id = match existing {
            Some(run_id) => run_id,
            None => {
                let generated = Uuid::new_v4().simple().to_string()[..8].to_string();
                sqlx::query("INSERT INTO probe_run (id, run_id) VALUES (1, ?)")
                    .bind(&generated)
                    .execute(&mut *tx)
                    .await?;
                generated
            }
        };
        let seq: i64 = sqlx::query_scalar(
            "SELECT COALESCE(MAX(seq), 0) + 1 FROM probe_markers WHERE run_id = ?",
        )
        .bind(&run_id)
        .fetch_one(&mut *tx)
        .await?;
        let marker = format!("feral-{run_id}-{seq}");
        sqlx::query(
            "INSERT INTO probe_markers (run_id, seq, marker, kind, status, ts)
             VALUES (?, ?, ?, ?, 'allocated', ?)",
        )
        .bind(&run_id)
        .bind(seq)
        .bind(&marker)
        .bind(kind)
        .bind(rfc3339(OffsetDateTime::now_utc()))
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(marker)
    }

    pub async fn probe_markers(&self) -> Result<Vec<ProbeMarkerRecord>, FeralError> {
        let rows = sqlx::query(
            "SELECT run_id, seq, marker, kind, status, ts FROM probe_markers ORDER BY id ASC",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| {
                let ts: String = row.try_get("ts")?;
                Ok(ProbeMarkerRecord {
                    run_id: row.try_get("run_id")?,
                    seq: row.try_get("seq")?,
                    marker: row.try_get("marker")?,
                    kind: row.try_get("kind")?,
                    status: row.try_get("status")?,
                    timestamp: OffsetDateTime::parse(&ts, &Rfc3339).map_err(|err| {
                        FeralError::CorruptRow(format!("probe marker ts '{ts}': {err}"))
                    })?,
                })
            })
            .collect()
    }

    pub async fn probe_marker_tracked(&self, marker: &str) -> Result<bool, FeralError> {
        let row = sqlx::query("SELECT 1 FROM probe_markers WHERE marker = ? LIMIT 1")
            .bind(marker)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.is_some())
    }

    pub async fn record_subagent_run(
        &self,
        subagent: &str,
        stage: &str,
        status: &str,
        detail: &str,
        tokens_used: u64,
    ) -> Result<(), FeralError> {
        sqlx::query(
            "INSERT INTO subagent_runs (subagent, stage, status, detail, tokens_used, ts)
             VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(subagent)
        .bind(stage)
        .bind(status)
        .bind(detail)
        .bind(tokens_used as i64)
        .bind(rfc3339(OffsetDateTime::now_utc()))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn subagent_runs(&self) -> Result<Vec<SubagentRun>, FeralError> {
        let rows = sqlx::query(
            "SELECT id, subagent, stage, status, detail, tokens_used, ts
             FROM subagent_runs ORDER BY id ASC",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| {
                let ts: String = row.try_get("ts")?;
                Ok(SubagentRun {
                    id: row.try_get("id")?,
                    subagent: row.try_get("subagent")?,
                    stage: row.try_get("stage")?,
                    status: row.try_get("status")?,
                    detail: row.try_get("detail")?,
                    tokens_used: row.try_get::<i64, _>("tokens_used")?.max(0) as u64,
                    timestamp: OffsetDateTime::parse(&ts, &Rfc3339).map_err(|err| {
                        FeralError::CorruptRow(format!("subagent run ts '{ts}': {err}"))
                    })?,
                })
            })
            .collect()
    }

    pub async fn retests(&self) -> Result<Vec<RetestRecord>, FeralError> {
        let rows = sqlx::query(
            "SELECT retest_id, proof_id, finding_id, outcome, summary, error_detail, created_at
             FROM retest_records ORDER BY created_at ASC, rowid ASC",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(map_retest).collect()
    }

    pub async fn retests_for_proof(&self, proof_id: Uuid) -> Result<Vec<RetestRecord>, FeralError> {
        Ok(self
            .retests()
            .await?
            .into_iter()
            .filter(|record| record.proof_id == proof_id)
            .collect())
    }

    pub async fn endpoint_coverage(&self) -> Result<CoverageSummary, FeralError> {
        let endpoints = self.endpoints().await?;
        let hypotheses = self.hypotheses().await?;
        let entries = self.entries().await?;
        let mut groups: BTreeMap<(String, String, String), CoverageAccum> = BTreeMap::new();

        for endpoint in &endpoints {
            groups
                .entry((
                    coverage_origin(&endpoint.target),
                    endpoint.method.clone(),
                    route_template(&endpoint.route),
                ))
                .or_default();
        }

        for hypothesis in &hypotheses {
            let accum = groups
                .entry((
                    coverage_origin(&hypothesis.target),
                    hypothesis.method.clone(),
                    route_template(&hypothesis.route),
                ))
                .or_default();
            accum.hypotheses_total += 1;
            accum
                .classes
                .insert(hypothesis.vuln_class.as_str().to_string());
            match hypothesis.status.as_str() {
                "confirmed" => {
                    accum.hypotheses_completed += 1;
                    accum.hypothesis_confirmed += 1;
                }
                "likely" | "rejected" | "discarded" => accum.hypotheses_completed += 1,
                _ => accum.has_pending = true,
            }
        }

        for entry in &entries {
            let (method, location) = split_ledger_location(&entry.endpoint_or_target);
            let accum = groups
                .entry((
                    coverage_origin(&location),
                    method,
                    route_template(&location),
                ))
                .or_default();
            accum.entries_seen += 1;
            accum.classes.insert(entry.hypothesis.as_str().to_string());
            match entry.result {
                AttemptResult::Confirmed => {
                    accum.probes_completed += 1;
                    accum.entry_confirmed += 1;
                }
                AttemptResult::Rejected | AttemptResult::Likely | AttemptResult::Tried => {
                    accum.probes_completed += 1
                }
                AttemptResult::FoundCandidate | AttemptResult::Inconclusive => {
                    accum.has_pending = true
                }
            }
        }

        let mut rows = Vec::with_capacity(groups.len());
        for ((target, method, route), accum) in groups {
            let hypotheses_total = accum.hypotheses_total
                + if accum.hypotheses_total == 0 {
                    accum.entries_seen
                } else {
                    0
                };
            let confirmed_count = accum.entry_confirmed.max(accum.hypothesis_confirmed);
            let probes_completed = accum.probes_completed;
            let status = if confirmed_count > 0 {
                "confirmed"
            } else if probes_completed == 0 {
                "discovered"
            } else if accum.has_pending
                || probes_completed < hypotheses_total
                || accum.hypotheses_completed < accum.hypotheses_total
            {
                "partial"
            } else {
                "tested"
            };
            rows.push(EndpointCoverageRow {
                target,
                method,
                route,
                status: status.to_string(),
                classes_tested: accum.classes.into_iter().collect(),
                hypotheses_total,
                probes_completed,
                confirmed_count,
            });
        }

        let discovered_endpoints = rows.len();
        let tested_endpoints = rows.iter().filter(|row| row.probes_completed > 0).count();
        let confirmed_endpoints = rows.iter().filter(|row| row.status == "confirmed").count();
        let untested_endpoints = discovered_endpoints.saturating_sub(tested_endpoints);
        let coverage_pct = if discovered_endpoints == 0 {
            0.0
        } else {
            tested_endpoints as f64 * 100.0 / discovered_endpoints as f64
        };

        Ok(CoverageSummary {
            discovered_endpoints,
            tested_endpoints,
            confirmed_endpoints,
            untested_endpoints,
            coverage_pct,
            endpoints: rows,
        })
    }

    pub async fn total_tokens(&self) -> Result<u64, FeralError> {
        let total: i64 = sqlx::query_scalar("SELECT COALESCE(SUM(cost_tokens), 0) FROM ledger")
            .fetch_one(&self.pool)
            .await?;
        Ok(total as u64)
    }

    pub async fn tokens_per_confirmed_finding(&self) -> Result<Option<u64>, FeralError> {
        let confirmed = self.confirmed().await?.len();
        Ok(tokens_per_confirmed(self.total_tokens().await?, confirmed))
    }

    pub async fn len(&self) -> Result<i64, FeralError> {
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM ledger")
            .fetch_one(&self.pool)
            .await?;
        Ok(count)
    }

    pub async fn is_empty(&self) -> Result<bool, FeralError> {
        Ok(self.len().await? == 0)
    }

    pub async fn record_shadow_endpoint(&self, endpoint: &Endpoint) -> Result<(), FeralError> {
        sqlx::query(
            "INSERT OR IGNORE INTO shadow_endpoints (target, method, route, ts) VALUES (?, ?, ?, ?)",
        )
        .bind(&endpoint.target)
        .bind(&endpoint.method)
        .bind(&endpoint.route)
        .bind(rfc3339(OffsetDateTime::now_utc()))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn shadow_routes(&self) -> Result<Vec<(String, String)>, FeralError> {
        let rows = sqlx::query("SELECT target, route FROM shadow_endpoints ORDER BY ts ASC")
            .fetch_all(&self.pool)
            .await?;
        rows.iter()
            .map(|row| Ok((row.try_get("target")?, row.try_get("route")?)))
            .collect()
    }

    pub async fn record_endpoint(&self, endpoint: &Endpoint) -> Result<(), FeralError> {
        sqlx::query(
            "INSERT OR IGNORE INTO endpoints (target, method, route, parameter, technology, source, ts)
             VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&endpoint.target)
        .bind(&endpoint.method)
        .bind(&endpoint.route)
        .bind(endpoint.parameter.clone().unwrap_or_default())
        .bind(endpoint.technology.as_deref())
        .bind(&endpoint.source)
        .bind(rfc3339(OffsetDateTime::now_utc()))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn endpoints(&self) -> Result<Vec<Endpoint>, FeralError> {
        let rows = sqlx::query(
            "SELECT target, method, route, parameter, technology, source
             FROM endpoints ORDER BY target, route, method",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| {
                let parameter: String = row.try_get("parameter")?;
                Ok(Endpoint {
                    target: row.try_get("target")?,
                    method: row.try_get("method")?,
                    route: row.try_get("route")?,
                    parameter: (!parameter.is_empty()).then_some(parameter),
                    technology: row.try_get("technology")?,
                    source: row.try_get("source")?,
                })
            })
            .collect()
    }

    pub async fn record_identity(&self, identity: &IdentityRecord) -> Result<(), FeralError> {
        let identifiers = serde_json::to_string(&identity.identifiers)
            .map_err(|err| FeralError::CorruptRow(format!("identifiers: {err}")))?;
        sqlx::query(
            "INSERT INTO identities (target, role, identifiers, ts) VALUES (?, ?, ?, ?)
             ON CONFLICT(target, role) DO UPDATE SET identifiers = excluded.identifiers, ts = excluded.ts",
        )
        .bind(&identity.target)
        .bind(&identity.role)
        .bind(identifiers)
        .bind(rfc3339(OffsetDateTime::now_utc()))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn identities(&self) -> Result<Vec<IdentityRecord>, FeralError> {
        let rows = sqlx::query("SELECT target, role, identifiers FROM identities ORDER BY role")
            .fetch_all(&self.pool)
            .await?;
        rows.iter()
            .map(|row| {
                let identifiers: String = row.try_get("identifiers")?;
                Ok(IdentityRecord {
                    target: row.try_get("target")?,
                    role: row.try_get("role")?,
                    identifiers: serde_json::from_str(&identifiers).map_err(|err| {
                        FeralError::CorruptRow(format!("identifiers '{identifiers}': {err}"))
                    })?,
                })
            })
            .collect()
    }

    pub async fn record_hypothesis(
        &self,
        hypothesis: &HypothesisRecord,
    ) -> Result<bool, FeralError> {
        let affected = sqlx::query(
            "INSERT OR IGNORE INTO hypotheses
             (id, dedupe_key, target, method, route, parameter, vuln_class, actor_role, technique, priority, status, ts)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(hypothesis.id.to_string())
        .bind(&hypothesis.dedupe_key)
        .bind(&hypothesis.target)
        .bind(&hypothesis.method)
        .bind(&hypothesis.route)
        .bind(hypothesis.parameter.clone().unwrap_or_default())
        .bind(hypothesis.vuln_class.as_str())
        .bind(&hypothesis.actor_role)
        .bind(&hypothesis.technique)
        .bind(hypothesis.priority as f64)
        .bind(&hypothesis.status)
        .bind(rfc3339(OffsetDateTime::now_utc()))
        .execute(&self.pool)
        .await?
        .rows_affected();
        Ok(affected > 0)
    }

    pub async fn hypothesis_seen(&self, dedupe_key: &str) -> Result<bool, FeralError> {
        let row = sqlx::query("SELECT 1 FROM hypotheses WHERE dedupe_key = ? LIMIT 1")
            .bind(dedupe_key)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.is_some())
    }

    pub async fn set_hypothesis_status(
        &self,
        dedupe_key: &str,
        status: &str,
    ) -> Result<(), FeralError> {
        sqlx::query("UPDATE hypotheses SET status = ? WHERE dedupe_key = ?")
            .bind(status)
            .bind(dedupe_key)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn hypotheses(&self) -> Result<Vec<HypothesisRecord>, FeralError> {
        let rows = sqlx::query(
            "SELECT id, dedupe_key, target, method, route, parameter, vuln_class, actor_role, technique, priority, status
             FROM hypotheses ORDER BY priority DESC, rowid ASC",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| {
                let id: String = row.try_get("id")?;
                let class: String = row.try_get("vuln_class")?;
                let parameter: String = row.try_get("parameter")?;
                Ok(HypothesisRecord {
                    id: Uuid::parse_str(&id).map_err(|err| {
                        FeralError::CorruptRow(format!("hypothesis id '{id}': {err}"))
                    })?,
                    dedupe_key: row.try_get("dedupe_key")?,
                    target: row.try_get("target")?,
                    method: row.try_get("method")?,
                    route: row.try_get("route")?,
                    parameter: (!parameter.is_empty()).then_some(parameter),
                    vuln_class: VulnClass::from_str(&class)
                        .map_err(|err: UnknownVulnClass| FeralError::CorruptRow(err.to_string()))?,
                    actor_role: row.try_get("actor_role")?,
                    technique: row.try_get("technique")?,
                    priority: row.try_get::<f64, _>("priority")? as f32,
                    status: row.try_get("status")?,
                })
            })
            .collect()
    }

    pub async fn record_verdict(&self, verdict: &VerdictRecord) -> Result<(), FeralError> {
        sqlx::query(
            "INSERT INTO verdicts (dedupe_key, ledger_id, outcome, kind, evidence, ts)
             VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(&verdict.dedupe_key)
        .bind(verdict.ledger_id.map(|id| id.to_string()))
        .bind(&verdict.outcome)
        .bind(verdict.kind.as_deref())
        .bind(&verdict.evidence)
        .bind(rfc3339(OffsetDateTime::now_utc()))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn verdicts(&self) -> Result<Vec<VerdictRecord>, FeralError> {
        let rows = sqlx::query(
            "SELECT dedupe_key, ledger_id, outcome, kind, evidence FROM verdicts ORDER BY id ASC",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| {
                let ledger_id: Option<String> = row.try_get("ledger_id")?;
                Ok(VerdictRecord {
                    dedupe_key: row.try_get("dedupe_key")?,
                    ledger_id: ledger_id
                        .map(|id| {
                            Uuid::parse_str(&id).map_err(|err| {
                                FeralError::CorruptRow(format!("verdict ledger_id '{id}': {err}"))
                            })
                        })
                        .transpose()?,
                    outcome: row.try_get("outcome")?,
                    kind: row.try_get("kind")?,
                    evidence: row.try_get("evidence")?,
                })
            })
            .collect()
    }

    pub async fn record_resource_object(&self, object: &ResourceObject) -> Result<(), FeralError> {
        sqlx::query(
            "INSERT OR IGNORE INTO resource_objects (target, resource_type, role, object_id, ts)
             VALUES (?, ?, ?, ?, ?)",
        )
        .bind(&object.target)
        .bind(&object.resource_type)
        .bind(&object.role)
        .bind(&object.object_id)
        .bind(rfc3339(object.timestamp))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn resource_objects(&self) -> Result<Vec<ResourceObject>, FeralError> {
        let rows = sqlx::query(
            "SELECT target, resource_type, role, object_id, ts
             FROM resource_objects ORDER BY id ASC",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| {
                let ts: String = row.try_get("ts")?;
                Ok(ResourceObject {
                    target: row.try_get("target")?,
                    resource_type: row.try_get("resource_type")?,
                    role: row.try_get("role")?,
                    object_id: row.try_get("object_id")?,
                    timestamp: OffsetDateTime::parse(&ts, &Rfc3339).map_err(|err| {
                        FeralError::CorruptRow(format!("resource object ts '{ts}': {err}"))
                    })?,
                })
            })
            .collect()
    }

    pub async fn record_task_node(&self, task: &TaskNode) -> Result<(), FeralError> {
        let parents = serde_json::to_string(&task.parents)
            .map_err(|err| FeralError::CorruptRow(format!("task parents: {err}")))?;
        sqlx::query(
            "INSERT INTO task_nodes (id, label, parents, target, method, route, vuln_class, status, detail, ts)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(id) DO UPDATE SET
                label = excluded.label,
                parents = excluded.parents,
                target = excluded.target,
                method = excluded.method,
                route = excluded.route,
                vuln_class = excluded.vuln_class,
                status = excluded.status,
                detail = excluded.detail,
                ts = excluded.ts",
        )
        .bind(&task.id)
        .bind(&task.label)
        .bind(parents)
        .bind(&task.target)
        .bind(&task.method)
        .bind(&task.route)
        .bind(&task.vuln_class)
        .bind(task.status.as_str())
        .bind(redact_secrets(&task.detail))
        .bind(rfc3339(OffsetDateTime::now_utc()))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn task_nodes(&self) -> Result<Vec<TaskNode>, FeralError> {
        let rows = sqlx::query(
            "SELECT id, label, parents, target, method, route, vuln_class, status, detail
             FROM task_nodes ORDER BY rowid ASC",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| {
                let parents: String = row.try_get("parents")?;
                let status: String = row.try_get("status")?;
                Ok(TaskNode {
                    id: row.try_get("id")?,
                    label: row.try_get("label")?,
                    parents: serde_json::from_str(&parents).map_err(|err| {
                        FeralError::CorruptRow(format!("task parents '{parents}': {err}"))
                    })?,
                    target: row.try_get("target")?,
                    method: row.try_get("method")?,
                    route: row.try_get("route")?,
                    vuln_class: row.try_get("vuln_class")?,
                    status: TaskStatus::parse(&status)
                        .ok_or_else(|| FeralError::CorruptRow(format!("task status '{status}'")))?,
                    detail: row.try_get("detail")?,
                })
            })
            .collect()
    }

    pub async fn record_response_digest(
        &self,
        target: &str,
        route: &str,
        digest: &str,
    ) -> Result<(), FeralError> {
        sqlx::query("INSERT INTO response_digests (target, route, digest, ts) VALUES (?, ?, ?, ?)")
            .bind(target)
            .bind(route)
            .bind(redact_secrets(digest))
            .bind(rfc3339(OffsetDateTime::now_utc()))
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn response_digests(&self) -> Result<Vec<String>, FeralError> {
        let rows =
            sqlx::query("SELECT target, route, digest FROM response_digests ORDER BY id ASC")
                .fetch_all(&self.pool)
                .await?;
        let mut digests: Vec<String> = rows
            .iter()
            .map(|row| {
                let target: String = row.try_get("target")?;
                let route: String = row.try_get("route")?;
                let digest: String = row.try_get("digest")?;
                Ok(format!("target={target}; route={route}; {digest}"))
            })
            .collect::<Result<Vec<_>, FeralError>>()?;
        let start = digests.len().saturating_sub(MAX_REJECTION_DELTAS);
        Ok(digests.split_off(start))
    }

    pub async fn record_llm_trace(&self, trace: &LlmTrace) -> Result<(), FeralError> {
        let prompt = redact_secrets(&trace.prompt_redacted);
        let response = redact_secrets(&trace.response_raw);
        sqlx::query(
            "INSERT INTO llm_traces
             (iteration, subagent, model, prompt_redacted, response_raw, parsed_ok, tokens_in, tokens_out, cached_input_tokens, cost_usd, latency_ms, ts)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(trace.iteration as i64)
        .bind(&trace.subagent)
        .bind(&trace.model)
        .bind(prompt)
        .bind(response)
        .bind(i64::from(trace.parsed_ok))
        .bind(trace.tokens_in as i64)
        .bind(trace.tokens_out as i64)
        .bind(trace.cached_input_tokens as i64)
        .bind(trace.cost_usd)
        .bind(trace.latency_ms as i64)
        .bind(rfc3339(trace.timestamp))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn llm_traces(&self) -> Result<Vec<LlmTrace>, FeralError> {
        let rows = sqlx::query(
            "SELECT id, iteration, subagent, model, prompt_redacted, response_raw, parsed_ok,
                    tokens_in, tokens_out, cached_input_tokens, cost_usd, latency_ms, ts
             FROM llm_traces ORDER BY id ASC",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| {
                let ts: String = row.try_get("ts")?;
                Ok(LlmTrace {
                    id: row.try_get("id")?,
                    iteration: row.try_get::<i64, _>("iteration")?.max(0) as u64,
                    subagent: row.try_get("subagent")?,
                    model: row.try_get("model")?,
                    prompt_redacted: row.try_get("prompt_redacted")?,
                    response_raw: row.try_get("response_raw")?,
                    parsed_ok: row.try_get::<i64, _>("parsed_ok")? != 0,
                    tokens_in: row.try_get::<i64, _>("tokens_in")?.max(0) as u64,
                    tokens_out: row.try_get::<i64, _>("tokens_out")?.max(0) as u64,
                    cached_input_tokens: row.try_get::<i64, _>("cached_input_tokens")?.max(0)
                        as u64,
                    cost_usd: row.try_get("cost_usd")?,
                    latency_ms: row.try_get::<i64, _>("latency_ms")?.max(0) as u64,
                    timestamp: OffsetDateTime::parse(&ts, &Rfc3339).map_err(|err| {
                        FeralError::CorruptRow(format!("llm trace ts '{ts}': {err}"))
                    })?,
                })
            })
            .collect()
    }

    pub async fn record_llm_spend(&self, record: &LlmSpendRecord) -> Result<(), FeralError> {
        sqlx::query(
            "INSERT INTO llm_spend
             (phase, provider, model, input_tokens, output_tokens, cached_input_tokens, cost_usd, latency_ms, ts)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&record.phase)
        .bind(&record.provider)
        .bind(&record.model)
        .bind(record.input_tokens as i64)
        .bind(record.output_tokens as i64)
        .bind(record.cached_input_tokens as i64)
        .bind(record.cost_usd)
        .bind(record.latency_ms as i64)
        .bind(rfc3339(record.timestamp))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn llm_spend_records(&self) -> Result<Vec<LlmSpendRecord>, FeralError> {
        let rows = sqlx::query(
            "SELECT id, phase, provider, model, input_tokens, output_tokens, cached_input_tokens,
                    cost_usd, latency_ms, ts
             FROM llm_spend ORDER BY id ASC",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| {
                let ts: String = row.try_get("ts")?;
                Ok(LlmSpendRecord {
                    id: row.try_get("id")?,
                    phase: row.try_get("phase")?,
                    provider: row.try_get("provider")?,
                    model: row.try_get("model")?,
                    input_tokens: row.try_get::<i64, _>("input_tokens")?.max(0) as u64,
                    output_tokens: row.try_get::<i64, _>("output_tokens")?.max(0) as u64,
                    cached_input_tokens: row.try_get::<i64, _>("cached_input_tokens")?.max(0)
                        as u64,
                    cost_usd: row.try_get("cost_usd")?,
                    latency_ms: row.try_get::<i64, _>("latency_ms")?.max(0) as u64,
                    timestamp: OffsetDateTime::parse(&ts, &Rfc3339).map_err(|err| {
                        FeralError::CorruptRow(format!("llm spend ts '{ts}': {err}"))
                    })?,
                })
            })
            .collect()
    }

    pub async fn llm_spend_total_cost(&self) -> Result<f64, FeralError> {
        let total: f64 =
            sqlx::query_scalar("SELECT CAST(COALESCE(SUM(cost_usd), 0.0) AS REAL) FROM llm_spend")
                .fetch_one(&self.pool)
                .await?;
        Ok(total)
    }

    pub async fn llm_spend_summary(&self) -> Result<SpendSummary, FeralError> {
        let records = self.llm_spend_records().await?;
        let mut summary = SpendSummary::default();
        for record in records {
            summary.spent_usd += record.cost_usd;
            summary.input_tokens += record.input_tokens;
            summary.output_tokens += record.output_tokens;
            summary.cached_input_tokens += record.cached_input_tokens;
            summary.calls += 1;
            let phase = summary.by_phase.entry(record.phase).or_default();
            phase.spent_usd += record.cost_usd;
            phase.input_tokens += record.input_tokens;
            phase.output_tokens += record.output_tokens;
            phase.cached_input_tokens += record.cached_input_tokens;
            phase.calls += 1;
        }
        Ok(summary)
    }

    pub async fn record_run_status(&self, status: &str, detail: &str) -> Result<(), FeralError> {
        sqlx::query(
            "INSERT INTO run_status (id, status, detail, ts) VALUES (1, ?, ?, ?)
             ON CONFLICT(id) DO UPDATE SET status = excluded.status, detail = excluded.detail, ts = excluded.ts",
        )
        .bind(status)
        .bind(redact_secrets(detail))
        .bind(rfc3339(OffsetDateTime::now_utc()))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn run_status(&self) -> Result<Option<RunStatus>, FeralError> {
        let row = sqlx::query("SELECT status, detail, ts FROM run_status WHERE id = 1")
            .fetch_optional(&self.pool)
            .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let ts: String = row.try_get("ts")?;
        Ok(Some(RunStatus {
            status: row.try_get("status")?,
            detail: row.try_get("detail")?,
            timestamp: OffsetDateTime::parse(&ts, &Rfc3339)
                .map_err(|err| FeralError::CorruptRow(format!("run status ts '{ts}': {err}")))?,
        }))
    }

    pub async fn record_audit_snapshot(
        &self,
        snapshot: &AuditSnapshotRecord,
    ) -> Result<(), FeralError> {
        sqlx::query(
            "INSERT OR IGNORE INTO audit_snapshots (id, target, manifest_hash, manifest_json, ts)
             VALUES (?, ?, ?, ?, ?)",
        )
        .bind(&snapshot.id)
        .bind(redact_secrets(&snapshot.target))
        .bind(&snapshot.manifest_hash)
        .bind(&snapshot.manifest_json)
        .bind(rfc3339(snapshot.timestamp))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn audit_snapshots(&self) -> Result<Vec<AuditSnapshotRecord>, FeralError> {
        let rows = sqlx::query(
            "SELECT id, target, manifest_hash, manifest_json, ts
             FROM audit_snapshots ORDER BY ts ASC, rowid ASC",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| {
                let ts: String = row.try_get("ts")?;
                Ok(AuditSnapshotRecord {
                    id: row.try_get("id")?,
                    target: row.try_get("target")?,
                    manifest_hash: row.try_get("manifest_hash")?,
                    manifest_json: row.try_get("manifest_json")?,
                    timestamp: OffsetDateTime::parse(&ts, &Rfc3339).map_err(|err| {
                        FeralError::CorruptRow(format!("audit snapshot ts '{ts}': {err}"))
                    })?,
                })
            })
            .collect()
    }

    pub async fn record_audit_segment(
        &self,
        segment: &AuditSegmentRecord,
    ) -> Result<(), FeralError> {
        sqlx::query(
            "INSERT INTO audit_segments
             (snapshot_id, segment_id, file, symbol, start_line, end_line, status, detail, ts)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(snapshot_id, segment_id) DO UPDATE SET
                file = excluded.file,
                symbol = excluded.symbol,
                start_line = excluded.start_line,
                end_line = excluded.end_line,
                status = excluded.status,
                detail = excluded.detail,
                ts = excluded.ts",
        )
        .bind(&segment.snapshot_id)
        .bind(&segment.segment_id)
        .bind(&segment.file)
        .bind(segment.symbol.as_deref())
        .bind(segment.start_line as i64)
        .bind(segment.end_line as i64)
        .bind(&segment.status)
        .bind(redact_secrets(&segment.detail))
        .bind(rfc3339(segment.timestamp))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn audit_segments(
        &self,
        snapshot_id: &str,
    ) -> Result<Vec<AuditSegmentRecord>, FeralError> {
        let rows = sqlx::query(
            "SELECT snapshot_id, segment_id, file, symbol, start_line, end_line, status, detail, ts
             FROM audit_segments WHERE snapshot_id = ?
             ORDER BY file ASC, start_line ASC, segment_id ASC",
        )
        .bind(snapshot_id)
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| {
                let ts: String = row.try_get("ts")?;
                Ok(AuditSegmentRecord {
                    snapshot_id: row.try_get("snapshot_id")?,
                    segment_id: row.try_get("segment_id")?,
                    file: row.try_get("file")?,
                    symbol: row.try_get("symbol")?,
                    start_line: row.try_get::<i64, _>("start_line")?.max(0) as usize,
                    end_line: row.try_get::<i64, _>("end_line")?.max(0) as usize,
                    status: row.try_get("status")?,
                    detail: row.try_get("detail")?,
                    timestamp: OffsetDateTime::parse(&ts, &Rfc3339).map_err(|err| {
                        FeralError::CorruptRow(format!("audit segment ts '{ts}': {err}"))
                    })?,
                })
            })
            .collect()
    }

    pub async fn record_audit_finding(
        &self,
        finding: &AuditFindingRecord,
    ) -> Result<AuditFindingRecord, FeralError> {
        sqlx::query(
            "INSERT INTO audit_findings
             (id, snapshot_id, segment_id, file, start_line, end_line, snippet, vuln_class, title, rationale, verdict, proof_kind, ledger_id, proof_id, ts)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(snapshot_id, segment_id, file, start_line, end_line, title) DO UPDATE SET
                snippet = excluded.snippet,
                vuln_class = excluded.vuln_class,
                rationale = excluded.rationale,
                verdict = excluded.verdict,
                proof_kind = excluded.proof_kind,
                ts = excluded.ts",
        )
        .bind(finding.id.to_string())
        .bind(&finding.snapshot_id)
        .bind(&finding.segment_id)
        .bind(&finding.file)
        .bind(finding.start_line as i64)
        .bind(finding.end_line as i64)
        .bind(redact_secrets(&finding.snippet))
        .bind(&finding.vuln_class)
        .bind(redact_secrets(&finding.title))
        .bind(redact_secrets(&finding.rationale))
        .bind(&finding.verdict)
        .bind(finding.proof_kind.as_deref())
        .bind(finding.ledger_id.map(|id| id.to_string()))
        .bind(finding.proof_id.map(|id| id.to_string()))
        .bind(rfc3339(finding.timestamp))
        .execute(&self.pool)
        .await?;
        let row = sqlx::query(
            "SELECT id, snapshot_id, segment_id, file, start_line, end_line, snippet, vuln_class, title, rationale, verdict, proof_kind, ledger_id, proof_id, ts
             FROM audit_findings
             WHERE snapshot_id = ? AND segment_id = ? AND file = ? AND start_line = ? AND end_line = ? AND title = ?",
        )
        .bind(&finding.snapshot_id)
        .bind(&finding.segment_id)
        .bind(&finding.file)
        .bind(finding.start_line as i64)
        .bind(finding.end_line as i64)
        .bind(redact_secrets(&finding.title))
        .fetch_one(&self.pool)
        .await?;
        map_audit_finding(&row)
    }

    pub async fn link_audit_finding(
        &self,
        id: Uuid,
        ledger_id: Uuid,
        proof_id: Uuid,
    ) -> Result<(), FeralError> {
        sqlx::query("UPDATE audit_findings SET ledger_id = ?, proof_id = ? WHERE id = ?")
            .bind(ledger_id.to_string())
            .bind(proof_id.to_string())
            .bind(id.to_string())
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn audit_findings(
        &self,
        snapshot_id: Option<&str>,
    ) -> Result<Vec<AuditFindingRecord>, FeralError> {
        let rows = match snapshot_id {
            Some(snapshot_id) => {
                sqlx::query(
                    "SELECT id, snapshot_id, segment_id, file, start_line, end_line, snippet, vuln_class, title, rationale, verdict, proof_kind, ledger_id, proof_id, ts
                     FROM audit_findings WHERE snapshot_id = ? ORDER BY ts ASC, rowid ASC",
                )
                .bind(snapshot_id)
                .fetch_all(&self.pool)
                .await?
            }
            None => {
                sqlx::query(
                    "SELECT id, snapshot_id, segment_id, file, start_line, end_line, snippet, vuln_class, title, rationale, verdict, proof_kind, ledger_id, proof_id, ts
                     FROM audit_findings ORDER BY ts ASC, rowid ASC",
                )
                .fetch_all(&self.pool)
                .await?
            }
        };
        rows.iter().map(map_audit_finding).collect()
    }

    pub async fn attack_surface(&self) -> Result<AttackSurface, FeralError> {
        let entries = self.entries().await?;
        let proofs = self.proofs().await?;
        let negative_feedback = proofs
            .iter()
            .filter(|proof| {
                matches!(
                    proof.outcome,
                    AttemptResult::Rejected | AttemptResult::Inconclusive
                )
            })
            .filter_map(|proof| {
                let target = entries
                    .iter()
                    .find(|entry| entry.id == proof.ledger_id)
                    .map(|entry| entry.endpoint_or_target.clone())
                    .unwrap_or_default();
                let evidence: String = proof.evidence.chars().take(240).collect();
                (!target.is_empty())
                    .then(|| format!("{target} -> {}: {evidence}", proof.outcome.as_str()))
            })
            .rev()
            .take(8)
            .collect();
        let mut rejection_deltas: Vec<String> = proofs
            .iter()
            .filter(|proof| proof.outcome == AttemptResult::Rejected)
            .filter_map(|proof| {
                let target = entries
                    .iter()
                    .find(|entry| entry.id == proof.ledger_id)
                    .map(|entry| entry.endpoint_or_target.clone())?;
                Some(summarize_rejection(&target, &proof.evidence))
            })
            .collect();
        let start = rejection_deltas.len().saturating_sub(MAX_REJECTION_DELTAS);
        let rejection_deltas = rejection_deltas.split_off(start);
        Ok(AttackSurface {
            endpoints: self.endpoints().await?,
            identities: self.identities().await?,
            hypotheses: self.hypotheses().await?,
            verdicts: self.verdicts().await?,
            shadow_routes: self.shadow_routes().await?,
            negative_feedback,
            rejection_deltas,
            response_digests: self.response_digests().await?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub target: String,
    pub method: String,
    pub route: String,
    pub parameter: Option<String>,
    pub technology: Option<String>,
    pub source: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityRecord {
    pub target: String,
    pub role: String,
    pub identifiers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct HypothesisRecord {
    pub id: Uuid,
    pub dedupe_key: String,
    pub target: String,
    pub method: String,
    pub route: String,
    pub parameter: Option<String>,
    pub vuln_class: VulnClass,
    pub actor_role: String,
    pub technique: String,
    pub priority: f32,
    pub status: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerdictRecord {
    pub dedupe_key: String,
    pub ledger_id: Option<Uuid>,
    pub outcome: String,
    pub kind: Option<String>,
    pub evidence: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetestOutcome {
    StillVulnerable,
    Remediated,
    Error,
}

impl RetestOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            RetestOutcome::StillVulnerable => "still_vulnerable",
            RetestOutcome::Remediated => "remediated",
            RetestOutcome::Error => "error",
        }
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
#[error("unknown retest outcome: {0}")]
pub struct UnknownRetestOutcome(pub String);

impl FromStr for RetestOutcome {
    type Err = UnknownRetestOutcome;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Ok(match value {
            "still_vulnerable" => RetestOutcome::StillVulnerable,
            "remediated" => RetestOutcome::Remediated,
            "error" => RetestOutcome::Error,
            other => return Err(UnknownRetestOutcome(other.to_string())),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixRegressionRecord {
    pub proof_id: Uuid,
    pub finding_id: Uuid,
    pub status: String,
    pub checked: u64,
    pub timestamp: OffsetDateTime,
}

impl FixRegressionRecord {
    pub fn new(proof_id: Uuid, finding_id: Uuid, status: impl Into<String>, checked: u64) -> Self {
        Self {
            proof_id,
            finding_id,
            status: status.into(),
            checked,
            timestamp: OffsetDateTime::now_utc(),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct RetestRecord {
    pub retest_id: Uuid,
    pub proof_id: Uuid,
    pub finding_id: Uuid,
    pub outcome: RetestOutcome,
    pub summary: String,
    pub error_detail: Option<String>,
    pub created_at: OffsetDateTime,
}

impl RetestRecord {
    pub fn new(
        proof_id: Uuid,
        finding_id: Uuid,
        outcome: RetestOutcome,
        summary: impl Into<String>,
    ) -> Self {
        Self {
            retest_id: Uuid::new_v4(),
            proof_id,
            finding_id,
            outcome,
            summary: summary.into(),
            error_detail: None,
            created_at: OffsetDateTime::now_utc(),
        }
    }

    pub fn with_error(mut self, detail: impl Into<String>) -> Self {
        self.error_detail = Some(detail.into());
        self
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ConfirmedProof {
    pub proof: ProofRecord,
    pub finding: LedgerEntry,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EndpointCoverageRow {
    pub target: String,
    pub method: String,
    pub route: String,
    pub status: String,
    pub classes_tested: Vec<String>,
    pub hypotheses_total: usize,
    pub probes_completed: usize,
    pub confirmed_count: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CoverageSummary {
    pub discovered_endpoints: usize,
    pub tested_endpoints: usize,
    pub confirmed_endpoints: usize,
    pub untested_endpoints: usize,
    pub coverage_pct: f64,
    pub endpoints: Vec<EndpointCoverageRow>,
}

#[derive(Debug, Default)]
struct CoverageAccum {
    hypotheses_total: usize,
    hypotheses_completed: usize,
    hypothesis_confirmed: usize,
    entries_seen: usize,
    probes_completed: usize,
    entry_confirmed: usize,
    has_pending: bool,
    classes: BTreeSet<String>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct AttackSurface {
    pub endpoints: Vec<Endpoint>,
    pub identities: Vec<IdentityRecord>,
    pub hypotheses: Vec<HypothesisRecord>,
    pub verdicts: Vec<VerdictRecord>,
    pub shadow_routes: Vec<(String, String)>,
    pub negative_feedback: Vec<String>,
    pub rejection_deltas: Vec<String>,
    pub response_digests: Vec<String>,
}

impl AttackSurface {
    pub fn is_empty(&self) -> bool {
        self.endpoints.is_empty()
            && self.hypotheses.is_empty()
            && self.verdicts.is_empty()
            && self.negative_feedback.is_empty()
            && self.rejection_deltas.is_empty()
            && self.response_digests.is_empty()
    }

    pub fn signals(&self) -> Signals {
        let mut signals = Signals::default();
        for endpoint in &self.endpoints {
            signals.push_route(endpoint.route.clone());
            if let Some(tech) = &endpoint.technology {
                signals.push_technology(tech.clone());
            }
        }
        for hypothesis in &self.hypotheses {
            signals.push_class(hypothesis.vuln_class);
        }
        signals
    }

    pub fn compact_state(&self, max_chars: usize) -> String {
        let mut out = String::new();
        out.push_str("endpoints:\n");
        for endpoint in &self.endpoints {
            let parameter = endpoint
                .parameter
                .as_deref()
                .map(|name| format!("?{name}="))
                .unwrap_or_default();
            let shadow = if self
                .shadow_routes
                .iter()
                .any(|(target, route)| target == &endpoint.target && route == &endpoint.route)
            {
                " [shadow]"
            } else {
                ""
            };
            out.push_str(&format!(
                "- {} {}{}{}{}{}\n",
                endpoint.method,
                endpoint.target,
                endpoint.route,
                parameter,
                endpoint
                    .technology
                    .as_deref()
                    .map(|tech| format!(" [{tech}]"))
                    .unwrap_or_default(),
                shadow
            ));
            if out.len() >= max_chars {
                break;
            }
        }
        if !self.shadow_routes.is_empty() {
            out.push_str("shadow routes (observed, undocumented):\n");
            for (target, route) in self.shadow_routes.iter().take(8) {
                out.push_str(&format!("- {target} {route}\n"));
            }
        }
        if !self.negative_feedback.is_empty() {
            out.push_str("recent negative controls (pivot away from dead ends):\n");
            for feedback in &self.negative_feedback {
                out.push_str(&format!("- {feedback}\n"));
            }
        }
        if !self.rejection_deltas.is_empty() {
            out.push_str(
                "rejection deltas for CreativeExplorer (pivot away from blocked paths):\n",
            );
            let start = self
                .rejection_deltas
                .len()
                .saturating_sub(MAX_REJECTION_DELTAS);
            for delta in self.rejection_deltas.iter().skip(start) {
                out.push_str(&format!("- {delta}\n"));
            }
        }
        if !self.response_digests.is_empty() {
            out.push_str("response digests for CreativeExplorer:\n");
            for digest in &self.response_digests {
                out.push_str(&format!("- {digest}\n"));
            }
        }
        if !self.identities.is_empty() {
            out.push_str("identities:\n");
            for identity in &self.identities {
                out.push_str(&format!(
                    "- {} ({})\n",
                    identity.role,
                    identity.identifiers.join(", ")
                ));
            }
        }
        if !self.hypotheses.is_empty() {
            out.push_str("tested:\n");
            for hypothesis in &self.hypotheses {
                out.push_str(&format!(
                    "- {} {} {} ({}, {}) -> {}\n",
                    hypothesis.method,
                    hypothesis.route,
                    hypothesis.vuln_class.as_str(),
                    hypothesis.parameter.as_deref().unwrap_or("no parameter"),
                    hypothesis.actor_role,
                    hypothesis.status
                ));
                if out.len() >= max_chars {
                    break;
                }
            }
        }
        out.chars().take(max_chars).collect()
    }
}

fn coverage_origin(location: &str) -> String {
    match location.split_once("://") {
        Some((scheme, rest)) => {
            let authority = rest.split('/').next().unwrap_or(rest);
            format!("{scheme}://{authority}")
        }
        None => String::new(),
    }
}

pub fn split_ledger_location(location: &str) -> (String, String) {
    let trimmed = location.trim();
    if let Some((head, tail)) = trimmed.split_once(char::is_whitespace) {
        let upper = head.to_ascii_uppercase();
        if matches!(
            upper.as_str(),
            "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS"
        ) {
            let tail = tail.trim();
            let location = tail.split(" {").next().unwrap_or(tail).trim();
            return (upper, location.to_string());
        }
    }
    ("GET".to_string(), trimmed.to_string())
}

fn map_fix_regression(row: &SqliteRow) -> Result<FixRegressionRecord, FeralError> {
    let proof_id: String = row.try_get("proof_id")?;
    let finding_id: String = row.try_get("finding_id")?;
    let ts: String = row.try_get("ts")?;
    Ok(FixRegressionRecord {
        proof_id: Uuid::parse_str(&proof_id).map_err(|err| {
            FeralError::CorruptRow(format!("fix regression proof_id '{proof_id}': {err}"))
        })?,
        finding_id: Uuid::parse_str(&finding_id).map_err(|err| {
            FeralError::CorruptRow(format!("fix regression finding_id '{finding_id}': {err}"))
        })?,
        status: row.try_get("status")?,
        checked: row.try_get::<i64, _>("checked")?.max(0) as u64,
        timestamp: OffsetDateTime::parse(&ts, &Rfc3339)
            .map_err(|err| FeralError::CorruptRow(format!("fix regression ts '{ts}': {err}")))?,
    })
}

fn map_retest(row: &SqliteRow) -> Result<RetestRecord, FeralError> {
    let retest_id: String = row.try_get("retest_id")?;
    let proof_id: String = row.try_get("proof_id")?;
    let finding_id: String = row.try_get("finding_id")?;
    let outcome: String = row.try_get("outcome")?;
    let created_at: String = row.try_get("created_at")?;

    Ok(RetestRecord {
        retest_id: Uuid::parse_str(&retest_id)
            .map_err(|err| FeralError::CorruptRow(format!("retest_id '{retest_id}': {err}")))?,
        proof_id: Uuid::parse_str(&proof_id).map_err(|err| {
            FeralError::CorruptRow(format!("retest proof_id '{proof_id}': {err}"))
        })?,
        finding_id: Uuid::parse_str(&finding_id).map_err(|err| {
            FeralError::CorruptRow(format!("retest finding_id '{finding_id}': {err}"))
        })?,
        outcome: RetestOutcome::from_str(&outcome)
            .map_err(|err: UnknownRetestOutcome| FeralError::CorruptRow(err.to_string()))?,
        summary: row.try_get("summary")?,
        error_detail: row.try_get("error_detail")?,
        created_at: OffsetDateTime::parse(&created_at, &Rfc3339).map_err(|err| {
            FeralError::CorruptRow(format!("retest created_at '{created_at}': {err}"))
        })?,
    })
}

fn map_audit_finding(row: &SqliteRow) -> Result<AuditFindingRecord, FeralError> {
    let id: String = row.try_get("id")?;
    let ledger_id: Option<String> = row.try_get("ledger_id")?;
    let proof_id: Option<String> = row.try_get("proof_id")?;
    let ts: String = row.try_get("ts")?;
    Ok(AuditFindingRecord {
        id: Uuid::parse_str(&id)
            .map_err(|err| FeralError::CorruptRow(format!("audit finding id '{id}': {err}")))?,
        snapshot_id: row.try_get("snapshot_id")?,
        segment_id: row.try_get("segment_id")?,
        file: row.try_get("file")?,
        start_line: row.try_get::<i64, _>("start_line")?.max(0) as usize,
        end_line: row.try_get::<i64, _>("end_line")?.max(0) as usize,
        snippet: row.try_get("snippet")?,
        vuln_class: row.try_get("vuln_class")?,
        title: row.try_get("title")?,
        rationale: row.try_get("rationale")?,
        verdict: row.try_get("verdict")?,
        proof_kind: row.try_get("proof_kind")?,
        ledger_id: ledger_id
            .map(|value| {
                Uuid::parse_str(&value).map_err(|err| {
                    FeralError::CorruptRow(format!("audit finding ledger_id '{value}': {err}"))
                })
            })
            .transpose()?,
        proof_id: proof_id
            .map(|value| {
                Uuid::parse_str(&value).map_err(|err| {
                    FeralError::CorruptRow(format!("audit finding proof_id '{value}': {err}"))
                })
            })
            .transpose()?,
        timestamp: OffsetDateTime::parse(&ts, &Rfc3339)
            .map_err(|err| FeralError::CorruptRow(format!("audit finding ts '{ts}': {err}")))?,
    })
}

fn map_entry(row: &SqliteRow) -> Result<LedgerEntry, FeralError> {
    let id: String = row.try_get("id")?;
    let vuln_class: String = row.try_get("vuln_class")?;
    let result: String = row.try_get("result")?;
    let ts: String = row.try_get("ts")?;

    Ok(LedgerEntry {
        id: Uuid::parse_str(&id)
            .map_err(|err| FeralError::CorruptRow(format!("id '{id}': {err}")))?,
        endpoint_or_target: row.try_get("target")?,
        hypothesis: VulnClass::from_str(&vuln_class)
            .map_err(|err: UnknownVulnClass| FeralError::CorruptRow(err.to_string()))?,
        technique: row.try_get("technique")?,
        agent_id: row.try_get("agent_id")?,
        result: AttemptResult::from_str(&result)
            .map_err(|err: UnknownAttemptResult| FeralError::CorruptRow(err.to_string()))?,
        cost_tokens: row.try_get::<i64, _>("cost_tokens")? as u64,
        duration_ms: row.try_get::<i64, _>("duration_ms")? as u64,
        chain_id: row.try_get("chain_id")?,
        setup: row.try_get("setup")?,
        timestamp: OffsetDateTime::parse(&ts, &Rfc3339)
            .map_err(|err| FeralError::CorruptRow(format!("ts '{ts}': {err}")))?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hypothesis(route: &str, status: &str, key: &str) -> HypothesisRecord {
        HypothesisRecord {
            id: Uuid::new_v4(),
            dedupe_key: key.to_string(),
            target: "http://127.0.0.1:3000".to_string(),
            method: "GET".to_string(),
            route: route.to_string(),
            parameter: None,
            vuln_class: VulnClass::Idor,
            actor_role: "user_a".to_string(),
            technique: "swap ids".to_string(),
            priority: 0.5,
            status: status.to_string(),
        }
    }

    #[tokio::test]
    async fn classifies_confirmed_tested_partial_and_discovered_endpoints() {
        let ledger = Ledger::in_memory().await.expect("ledger");
        let confirmed = LedgerEntry::new(
            "http://127.0.0.1:3000/rest/basket/7",
            VulnClass::Idor,
            "cross-account basket",
            "agent-1",
            AttemptResult::Confirmed,
            10,
        );
        ledger.record(&confirmed).await.expect("confirmed");
        let tested = LedgerEntry::new(
            "http://127.0.0.1:3000/api/Products/1",
            VulnClass::Idor,
            "public catalog",
            "agent-1",
            AttemptResult::Rejected,
            0,
        );
        ledger.record(&tested).await.expect("tested");
        let partial = LedgerEntry::new(
            "GET http://127.0.0.1:3000/api/Orders/1",
            VulnClass::AuthBypass,
            "order read",
            "agent-1",
            AttemptResult::Rejected,
            0,
        );
        ledger.record(&partial).await.expect("partial");
        ledger
            .record_hypothesis(&hypothesis("/api/Orders/1", "claimed", "k1"))
            .await
            .expect("hypothesis");
        ledger
            .record_endpoint(&Endpoint {
                target: "http://127.0.0.1:3000".to_string(),
                method: "GET".to_string(),
                route: "/health".to_string(),
                parameter: None,
                technology: None,
                source: "ingest".to_string(),
            })
            .await
            .expect("endpoint");

        let summary = ledger.endpoint_coverage().await.expect("coverage");
        assert_eq!(summary.discovered_endpoints, 4);
        assert_eq!(summary.tested_endpoints, 3);
        assert_eq!(summary.confirmed_endpoints, 1);
        assert_eq!(summary.untested_endpoints, 1);
        assert!((summary.coverage_pct - 75.0).abs() < f64::EPSILON);

        let status = |route: &str| {
            summary
                .endpoints
                .iter()
                .find(|row| row.route == route)
                .map(|row| row.status.clone())
        };
        assert_eq!(status("/rest/basket/{id}").as_deref(), Some("confirmed"));
        assert_eq!(status("/api/Products/{id}").as_deref(), Some("tested"));
        assert_eq!(status("/api/Orders/{id}").as_deref(), Some("partial"));
        assert_eq!(status("/health").as_deref(), Some("discovered"));

        let basket = summary
            .endpoints
            .iter()
            .find(|row| row.route == "/rest/basket/{id}")
            .expect("basket row");
        assert_eq!(basket.method, "GET");
        assert_eq!(basket.target, "http://127.0.0.1:3000");
        assert_eq!(basket.confirmed_count, 1);
        assert_eq!(basket.probes_completed, 1);
        assert_eq!(basket.hypotheses_total, 1);
        assert_eq!(basket.classes_tested, vec!["idor".to_string()]);

        let orders = summary
            .endpoints
            .iter()
            .find(|row| row.route == "/api/Orders/{id}")
            .expect("orders row");
        assert_eq!(
            orders.classes_tested,
            vec!["auth_bypass".to_string(), "idor".to_string()]
        );
    }
}
