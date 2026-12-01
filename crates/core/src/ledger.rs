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
            timestamp: Utc::now(),
        }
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
            "INSERT INTO proofs (id, ledger_id, outcome, kind, evidence, steps, ts)
             VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(proof.id.to_string())
        .bind(proof.ledger_id.to_string())
        .bind(proof.outcome.as_str())
        .bind(proof.kind.as_deref())
        .bind(&proof.evidence)
        .bind(steps)
        .bind(proof.timestamp.to_rfc3339())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn proofs(&self) -> Result<Vec<ProofRecord>, HarnessError> {
        let rows = sqlx::query(
            "SELECT id, ledger_id, outcome, kind, evidence, steps, ts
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
