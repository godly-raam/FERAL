//! Append-only, queryable engagement ledger backed by SQLite.
//!
//! The ledger is the source of truth: agents dedup by reading it, and a crashed
//! engagement can be resumed by replaying it.
//!
//! Attempt rows are append-only. The one permitted mutation is a verifier
//! verdict: a `found_candidate` row may move to `confirmed` or `discarded`,
//! and the verdict must have a matching proof row (written first).

use std::path::Path;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions, SqliteRow};
use sqlx::{Row, SqlitePool};
use thiserror::Error;
use uuid::Uuid;

use crate::error::HarnessError;
use crate::skills::Signals;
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
        ts          TEXT NOT NULL
    )",
    "CREATE INDEX IF NOT EXISTS idx_ledger_target_class ON ledger (target, vuln_class)",
    "CREATE TABLE IF NOT EXISTS proofs (
        id         TEXT PRIMARY KEY,
        ledger_id  TEXT NOT NULL,
        outcome    TEXT NOT NULL,
        kind       TEXT,
        evidence   TEXT NOT NULL,
        steps      TEXT NOT NULL,
        ts         TEXT NOT NULL
    )",
    "CREATE INDEX IF NOT EXISTS idx_proofs_ledger ON proofs (ledger_id)",
    // Structured attack surface. Sub-agents write compact rows here; the
    // supervisor planner only ever reads this state, never raw HTTP bodies.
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
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttemptResult {
    Tried,
    FoundCandidate,
    Confirmed,
    Discarded,
}

impl AttemptResult {
    pub fn as_str(self) -> &'static str {
        match self {
            AttemptResult::Tried => "tried",
            AttemptResult::FoundCandidate => "found_candidate",
            AttemptResult::Confirmed => "confirmed",
            AttemptResult::Discarded => "discarded",
        }
    }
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
            "discarded" => AttemptResult::Discarded,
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
    /// Wall-clock time the adapter invocation took; 0 for seeded rows.
    pub duration_ms: u64,
    /// Links this row to the other verified steps of one attack path. A chain
    /// is a sequence of independently verified rows, never a single narrative.
    pub chain_id: Option<String>,
    pub timestamp: DateTime<Utc>,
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
            timestamp: Utc::now(),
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
}

/// Machine-checkable evidence for one verdict. `outcome` is `confirmed` or
/// `discarded`; discarded rows keep the verifier's reason in `evidence`.
#[derive(Debug, Clone, PartialEq)]
pub struct ProofRecord {
    pub id: Uuid,
    pub ledger_id: Uuid,
    pub outcome: AttemptResult,
    pub kind: Option<String>,
    pub evidence: String,
    pub steps: Vec<String>,
    /// Copy-pasteable, self-contained reproduction command (redacted).
    pub curl: Option<String>,
    pub timestamp: DateTime<Utc>,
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
            timestamp: Utc::now(),
        }
    }

    pub fn with_curl(mut self, curl: impl Into<String>) -> Self {
        self.curl = Some(curl.into());
        self
    }
}

/// Cheap to clone: every clone shares the same connection pool, so concurrent
/// agents all write to one append-only ledger.
#[derive(Clone)]
pub struct Ledger {
    pool: SqlitePool,
}

impl Ledger {
    /// Open (creating if needed) a file-backed ledger and migrate the schema.
    pub async fn open(path: impl AsRef<Path>) -> Result<Self, HarnessError> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }

        let options = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true);
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(options)
            .await?;

        let ledger = Self { pool };
        ledger.migrate().await?;
        Ok(ledger)
    }

    /// In-memory ledger for tests and dry runs.
    pub async fn in_memory() -> Result<Self, HarnessError> {
        let options = SqliteConnectOptions::new().in_memory(true);
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(options)
            .await?;

        let ledger = Self { pool };
        ledger.migrate().await?;
        Ok(ledger)
    }

    async fn migrate(&self) -> Result<(), HarnessError> {
        for statement in SCHEMA {
            sqlx::query(statement).execute(&self.pool).await?;
        }
        // Older ledgers predate duration tracking; add the column in place.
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
        // Chained findings arrived with multi-step reasoning; older ledgers get
        // the linking column in place.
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
        // Reproductions gained a ready-to-paste curl command.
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
        Ok(())
    }

    /// Cheap dedup check, served by the `(target, vuln_class)` index.
    pub async fn already_tried(
        &self,
        target: &str,
        vuln_class: VulnClass,
    ) -> Result<bool, HarnessError> {
        let row = sqlx::query("SELECT 1 FROM ledger WHERE target = ? AND vuln_class = ? LIMIT 1")
            .bind(target)
            .bind(vuln_class.as_str())
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.is_some())
    }

    pub async fn record(&self, entry: &LedgerEntry) -> Result<(), HarnessError> {
        sqlx::query(
            "INSERT INTO ledger (id, target, vuln_class, technique, agent_id, result, cost_tokens, duration_ms, chain_id, ts)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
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
        .bind(entry.timestamp.to_rfc3339())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn entries(&self) -> Result<Vec<LedgerEntry>, HarnessError> {
        let rows = sqlx::query(
            "SELECT id, target, vuln_class, technique, agent_id, result, cost_tokens, duration_ms, chain_id, ts
             FROM ledger ORDER BY ts ASC, rowid ASC",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(map_entry).collect()
    }

    /// Rows waiting for independent verification.
    pub async fn candidates(&self) -> Result<Vec<LedgerEntry>, HarnessError> {
        let rows = sqlx::query(
            "SELECT id, target, vuln_class, technique, agent_id, result, cost_tokens, duration_ms, chain_id, ts
             FROM ledger WHERE result = ? ORDER BY ts ASC, rowid ASC",
        )
        .bind(AttemptResult::FoundCandidate.as_str())
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(map_entry).collect()
    }

    /// Verifier verdicts only: `confirmed` or `discarded`. Attempt rows are
    /// never rewritten any other way.
    /// Link an already-recorded row to an attack chain. Only the chain metadata
    /// changes; the row's attempt data and verdict stay append-only.
    pub async fn set_chain(&self, id: Uuid, chain_id: &str) -> Result<(), HarnessError> {
        let affected = sqlx::query("UPDATE ledger SET chain_id = ? WHERE id = ?")
            .bind(chain_id)
            .bind(id.to_string())
            .execute(&self.pool)
            .await?
            .rows_affected();
        if affected == 0 {
            return Err(HarnessError::CorruptRow(format!(
                "ledger entry {id} not found"
            )));
        }
        Ok(())
    }

    /// Rows a chain reasoning pass may build on: verdicts, not claims.
    pub async fn confirmed(&self) -> Result<Vec<LedgerEntry>, HarnessError> {
        let rows = sqlx::query(
            "SELECT id, target, vuln_class, technique, agent_id, result, cost_tokens, duration_ms, chain_id, ts
             FROM ledger WHERE result = ? ORDER BY ts ASC, rowid ASC",
        )
        .bind(AttemptResult::Confirmed.as_str())
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(map_entry).collect()
    }

    pub async fn set_result(&self, id: Uuid, result: AttemptResult) -> Result<(), HarnessError> {
        if !matches!(result, AttemptResult::Confirmed | AttemptResult::Discarded) {
            return Err(HarnessError::Config(format!(
                "only confirmed/discarded verdicts may rewrite a ledger row (got '{}')",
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
            return Err(HarnessError::CorruptRow(format!(
                "ledger entry {id} not found"
            )));
        }
        Ok(())
    }

    pub async fn record_proof(&self, proof: &ProofRecord) -> Result<(), HarnessError> {
        let steps = serde_json::to_string(&proof.steps)
            .map_err(|err| HarnessError::CorruptRow(format!("proof steps: {err}")))?;
        sqlx::query(
            "INSERT INTO proofs (id, ledger_id, outcome, kind, evidence, steps, curl, ts)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(proof.id.to_string())
        .bind(proof.ledger_id.to_string())
        .bind(proof.outcome.as_str())
        .bind(proof.kind.as_deref())
        .bind(&proof.evidence)
        .bind(steps)
        .bind(proof.curl.as_deref())
        .bind(proof.timestamp.to_rfc3339())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn proofs(&self) -> Result<Vec<ProofRecord>, HarnessError> {
        let rows = sqlx::query(
            "SELECT id, ledger_id, outcome, kind, evidence, steps, curl, ts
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

                Ok(ProofRecord {
                    id: Uuid::parse_str(&id).map_err(|err| {
                        HarnessError::CorruptRow(format!("proof id '{id}': {err}"))
                    })?,
                    ledger_id: Uuid::parse_str(&ledger_id).map_err(|err| {
                        HarnessError::CorruptRow(format!("proof ledger_id '{ledger_id}': {err}"))
                    })?,
                    outcome: AttemptResult::from_str(&outcome).map_err(
                        |err: UnknownAttemptResult| HarnessError::CorruptRow(err.to_string()),
                    )?,
                    kind: row.try_get("kind")?,
                    evidence: row.try_get("evidence")?,
                    steps: serde_json::from_str(&steps).map_err(|err| {
                        HarnessError::CorruptRow(format!("proof steps '{steps}': {err}"))
                    })?,
                    curl: row.try_get("curl")?,
                    timestamp: DateTime::parse_from_rfc3339(&ts)
                        .map_err(|err| HarnessError::CorruptRow(format!("proof ts '{ts}': {err}")))?
                        .with_timezone(&Utc),
                })
            })
            .collect()
    }

    pub async fn len(&self) -> Result<i64, HarnessError> {
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM ledger")
            .fetch_one(&self.pool)
            .await?;
        Ok(count)
    }

    pub async fn is_empty(&self) -> Result<bool, HarnessError> {
        Ok(self.len().await? == 0)
    }

    /// Idempotent surface write: the same endpoint discovered twice is one row.
    pub async fn record_endpoint(&self, endpoint: &Endpoint) -> Result<(), HarnessError> {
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
        .bind(Utc::now().to_rfc3339())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn endpoints(&self) -> Result<Vec<Endpoint>, HarnessError> {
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

    /// Idempotent per (target, role): a later login replaces the identifiers.
    pub async fn record_identity(&self, identity: &IdentityRecord) -> Result<(), HarnessError> {
        let identifiers = serde_json::to_string(&identity.identifiers)
            .map_err(|err| HarnessError::CorruptRow(format!("identifiers: {err}")))?;
        sqlx::query(
            "INSERT INTO identities (target, role, identifiers, ts) VALUES (?, ?, ?, ?)
             ON CONFLICT(target, role) DO UPDATE SET identifiers = excluded.identifiers, ts = excluded.ts",
        )
        .bind(&identity.target)
        .bind(&identity.role)
        .bind(identifiers)
        .bind(Utc::now().to_rfc3339())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn identities(&self) -> Result<Vec<IdentityRecord>, HarnessError> {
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
                        HarnessError::CorruptRow(format!("identifiers '{identifiers}': {err}"))
                    })?,
                })
            })
            .collect()
    }

    /// Record a claimed hypothesis. Returns false when the dedupe key already
    /// exists, so concurrent agents cannot claim the same work twice.
    pub async fn record_hypothesis(
        &self,
        hypothesis: &HypothesisRecord,
    ) -> Result<bool, HarnessError> {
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
        .bind(Utc::now().to_rfc3339())
        .execute(&self.pool)
        .await?
        .rows_affected();
        Ok(affected > 0)
    }

    pub async fn hypothesis_seen(&self, dedupe_key: &str) -> Result<bool, HarnessError> {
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
    ) -> Result<(), HarnessError> {
        sqlx::query("UPDATE hypotheses SET status = ? WHERE dedupe_key = ?")
            .bind(status)
            .bind(dedupe_key)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn hypotheses(&self) -> Result<Vec<HypothesisRecord>, HarnessError> {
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
                        HarnessError::CorruptRow(format!("hypothesis id '{id}': {err}"))
                    })?,
                    dedupe_key: row.try_get("dedupe_key")?,
                    target: row.try_get("target")?,
                    method: row.try_get("method")?,
                    route: row.try_get("route")?,
                    parameter: (!parameter.is_empty()).then_some(parameter),
                    vuln_class: VulnClass::from_str(&class).map_err(|err: UnknownVulnClass| {
                        HarnessError::CorruptRow(err.to_string())
                    })?,
                    actor_role: row.try_get("actor_role")?,
                    technique: row.try_get("technique")?,
                    priority: row.try_get::<f64, _>("priority")? as f32,
                    status: row.try_get("status")?,
                })
            })
            .collect()
    }

    pub async fn record_verdict(&self, verdict: &VerdictRecord) -> Result<(), HarnessError> {
        sqlx::query(
            "INSERT INTO verdicts (dedupe_key, ledger_id, outcome, kind, evidence, ts)
             VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(&verdict.dedupe_key)
        .bind(verdict.ledger_id.map(|id| id.to_string()))
        .bind(&verdict.outcome)
        .bind(verdict.kind.as_deref())
        .bind(&verdict.evidence)
        .bind(Utc::now().to_rfc3339())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn verdicts(&self) -> Result<Vec<VerdictRecord>, HarnessError> {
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
                                HarnessError::CorruptRow(format!("verdict ledger_id '{id}': {err}"))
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

    /// The whole compact state graph the supervisor iterates over.
    pub async fn attack_surface(&self) -> Result<AttackSurface, HarnessError> {
        Ok(AttackSurface {
            endpoints: self.endpoints().await?,
            identities: self.identities().await?,
            hypotheses: self.hypotheses().await?,
            verdicts: self.verdicts().await?,
        })
    }
}

/// One discovered request surface entry. Route templates keep placeholders
/// (`/orders/{id}`) so two concrete ids dedupe to the same hypothesis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub target: String,
    pub method: String,
    pub route: String,
    pub parameter: Option<String>,
    pub technology: Option<String>,
    pub source: String,
}

/// Named actor observed during recon/login, with its non-secret identifiers
/// (account ids, masked emails). Values are used for attribution, never for
/// authentication: credentials stay in the verifier's process memory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityRecord {
    pub target: String,
    pub role: String,
    pub identifiers: Vec<String>,
}

/// A planner hypothesis, stored in the structured state the supervisor reads
/// back on the next iteration. No response bodies are stored here.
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

/// A verifier verdict attached to a hypothesis. `evidence` is the redacted
/// proof summary already recorded next to the ledger row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerdictRecord {
    pub dedupe_key: String,
    pub ledger_id: Option<Uuid>,
    pub outcome: String,
    pub kind: Option<String>,
    pub evidence: String,
}

/// Compact, high-signal engagement state. The supervisor planner sees this,
/// not raw scanner output, so its context stays bounded for long engagements.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct AttackSurface {
    pub endpoints: Vec<Endpoint>,
    pub identities: Vec<IdentityRecord>,
    pub hypotheses: Vec<HypothesisRecord>,
    pub verdicts: Vec<VerdictRecord>,
}

impl AttackSurface {
    pub fn is_empty(&self) -> bool {
        self.endpoints.is_empty() && self.hypotheses.is_empty() && self.verdicts.is_empty()
    }

    /// Signals for progressive skill loading: technologies and classes seen so
    /// far plus discovered routes.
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

    /// Bounded textual state for the planner prompt, at most `max_chars`.
    pub fn compact_state(&self, max_chars: usize) -> String {
        let mut out = String::new();
        out.push_str("endpoints:\n");
        for endpoint in &self.endpoints {
            let parameter = endpoint
                .parameter
                .as_deref()
                .map(|name| format!("?{name}="))
                .unwrap_or_default();
            out.push_str(&format!(
                "- {} {}{}{}{}\n",
                endpoint.method,
                endpoint.target,
                endpoint.route,
                parameter,
                endpoint
                    .technology
                    .as_deref()
                    .map(|tech| format!(" [{tech}]"))
                    .unwrap_or_default()
            ));
            if out.len() >= max_chars {
                break;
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

fn map_entry(row: &SqliteRow) -> Result<LedgerEntry, HarnessError> {
    let id: String = row.try_get("id")?;
    let vuln_class: String = row.try_get("vuln_class")?;
    let result: String = row.try_get("result")?;
    let ts: String = row.try_get("ts")?;

    Ok(LedgerEntry {
        id: Uuid::parse_str(&id)
            .map_err(|err| HarnessError::CorruptRow(format!("id '{id}': {err}")))?,
        endpoint_or_target: row.try_get("target")?,
        hypothesis: VulnClass::from_str(&vuln_class)
            .map_err(|err: UnknownVulnClass| HarnessError::CorruptRow(err.to_string()))?,
        technique: row.try_get("technique")?,
        agent_id: row.try_get("agent_id")?,
        result: AttemptResult::from_str(&result)
            .map_err(|err: UnknownAttemptResult| HarnessError::CorruptRow(err.to_string()))?,
        cost_tokens: row.try_get::<i64, _>("cost_tokens")? as u64,
        duration_ms: row.try_get::<i64, _>("duration_ms")? as u64,
        chain_id: row.try_get("chain_id")?,
        timestamp: DateTime::parse_from_rfc3339(&ts)
            .map_err(|err| HarnessError::CorruptRow(format!("ts '{ts}': {err}")))?
            .with_timezone(&Utc),
    })
}
