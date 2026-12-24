use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::{Arc, OnceLock};

use async_trait::async_trait;
use regex::Regex;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use feral_core::ledger::{
    redact_secrets, AttemptResult, AuditFindingRecord, AuditSegmentRecord, AuditSnapshotRecord,
    Ledger, LedgerEntry, ProofRecord,
};
use feral_core::planner::{LlmCompletion, LlmProvider, LlmRequest};
use feral_core::tool::VulnClass;
use feral_core::FeralError;

use crate::error::VerifyError;
use crate::proof::{ProofArtifact, ProofKind, Verdict};

const MAX_FILE_BYTES: u64 = 512 * 1024;
const MAX_SEGMENT_BYTES: usize = 16 * 1024;
const DEFAULT_SEGMENT_LINES: usize = 120;
const MAX_CANDIDATES_PER_SEGMENT: usize = 8;
const SCAN_TOOL: &str = "submit_audit_findings";
const RECOVERY_TOOL: &str = "submit_audit_recovery";
const ADVOCATE_TOOL: &str = "audit_advocate";
const SKEPTIC_TOOL: &str = "audit_skeptic";
const JUDGE_TOOL: &str = "audit_judge";

const SOURCE_EXTENSIONS: &[&str] = &[
    "rs", "py", "js", "jsx", "ts", "tsx", "go", "rb", "java", "kt", "kts", "php", "cs", "c", "h",
    "cc", "cpp", "hpp", "cxx", "swift", "m", "scala", "sh", "bash", "sql", "html", "htm", "vue",
    "svelte", "xml", "yaml", "yml", "json", "toml", "ini", "conf", "cfg", "tf", "groovy", "pl",
];

const SKIPPED_DIRS: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "__pycache__",
    ".feral",
    ".cloud-attachments",
    "node_modules",
    "vendor",
    "target",
];

#[async_trait]
pub trait AuditReproducer: Send + Sync {
    async fn reproduce(
        &self,
        root: &Path,
        candidate: &AuditCandidate,
    ) -> Result<Option<ProofArtifact>, VerifyError>;
}

#[derive(Debug, Clone)]
pub struct AuditCandidate {
    pub file: String,
    pub start_line: usize,
    pub end_line: usize,
    pub snippet: String,
    pub vuln_class: VulnClass,
    pub title: String,
    pub rationale: String,
}

pub struct AuditOptions {
    pub fast: Arc<dyn LlmProvider>,
    pub deep: Arc<dyn LlmProvider>,
    pub max_recovery_passes: usize,
    pub segment_lines: usize,
    pub reproducer: Option<Arc<dyn AuditReproducer>>,
}

impl AuditOptions {
    pub fn new(fast: Arc<dyn LlmProvider>, deep: Arc<dyn LlmProvider>) -> Self {
        Self {
            fast,
            deep,
            max_recovery_passes: 1,
            segment_lines: DEFAULT_SEGMENT_LINES,
            reproducer: None,
        }
    }

    pub fn with_recovery_passes(mut self, passes: usize) -> Self {
        self.max_recovery_passes = passes;
        self
    }

    pub fn with_segment_lines(mut self, lines: usize) -> Self {
        self.segment_lines = lines.max(1);
        self
    }

    pub fn with_reproducer(mut self, reproducer: Arc<dyn AuditReproducer>) -> Self {
        self.reproducer = Some(reproducer);
        self
    }
}

#[derive(Debug, Clone)]
pub struct AuditFinding {
    pub id: Uuid,
    pub file: String,
    pub start_line: usize,
    pub end_line: usize,
    pub snippet: String,
    pub vuln_class: VulnClass,
    pub title: String,
    pub rationale: String,
    pub verdict: Verdict,
    pub ledger_id: Option<Uuid>,
    pub proof_id: Option<Uuid>,
}

#[derive(Debug, Clone)]
pub struct AuditRun {
    pub snapshot_id: String,
    pub status: String,
    pub segments_total: usize,
    pub audited: usize,
    pub skipped: usize,
    pub failed: usize,
    pub pending: usize,
    pub findings: Vec<AuditFinding>,
    pub rejected_candidates: usize,
    pub budget_exhausted: bool,
}

#[derive(Debug, Clone)]
struct SnapshotFile {
    path: String,
    sha256: String,
    bytes: usize,
    text: String,
}

#[derive(Debug, Clone)]
struct SkippedFile {
    path: String,
    reason: String,
}

#[derive(Debug, Clone)]
struct Snapshot {
    id: String,
    target: String,
    files: BTreeMap<String, SnapshotFile>,
    skipped: Vec<SkippedFile>,
}

#[derive(Debug, Clone)]
struct IgnoreRule {
    regex: Regex,
    dir_only: bool,
    negated: bool,
}

#[derive(Debug, Clone)]
struct RawCandidate {
    file: String,
    start_line: usize,
    end_line: usize,
    snippet: String,
    class_raw: String,
    title: String,
    rationale: String,
}

#[derive(Debug, Clone)]
struct ScanOutcome {
    candidates: Vec<RawCandidate>,
    rejected: usize,
    uncertain: bool,
    observation: String,
}

#[derive(Debug, Clone)]
struct CandidateResult {
    candidate: AuditCandidate,
    verdict: Verdict,
}

#[derive(Debug, Clone)]
struct SegmentOutcome {
    results: Vec<CandidateResult>,
    rejected: usize,
}

struct SegmentView<'a> {
    file: &'a SnapshotFile,
    start_line: usize,
    end_line: usize,
    symbol: Option<&'a str>,
}

pub async fn run_audit(
    root: &Path,
    ledger: &Ledger,
    options: &AuditOptions,
) -> Result<AuditRun, FeralError> {
    if !root.is_dir() {
        return Err(FeralError::Config(format!(
            "audit path '{}' is not a directory",
            root.display()
        )));
    }
    let snapshot = build_snapshot(root)?;
    let now = time::OffsetDateTime::now_utc();
    ledger
        .record_audit_snapshot(&AuditSnapshotRecord {
            id: snapshot.id.clone(),
            target: snapshot.target.clone(),
            manifest_hash: snapshot.id.clone(),
            manifest_json: manifest_json(&snapshot),
            timestamp: now,
        })
        .await?;

    let existing = ledger.audit_segments(&snapshot.id).await?;
    let mut segments: BTreeMap<String, AuditSegmentRecord> = existing
        .into_iter()
        .map(|segment| (segment.segment_id.clone(), segment))
        .collect();
    let expected = expected_segments(&snapshot, options.segment_lines);
    let mut worklist = Vec::new();
    for expected_segment in expected {
        let record = match segments.remove(&expected_segment.segment_id) {
            Some(existing) => existing,
            None => {
                let created = AuditSegmentRecord {
                    snapshot_id: snapshot.id.clone(),
                    segment_id: expected_segment.segment_id.clone(),
                    file: expected_segment.file.clone(),
                    symbol: expected_segment.symbol.clone(),
                    start_line: expected_segment.start_line,
                    end_line: expected_segment.end_line,
                    status: expected_segment.status.clone(),
                    detail: expected_segment.detail.clone(),
                    timestamp: time::OffsetDateTime::now_utc(),
                };
                ledger.record_audit_segment(&created).await?;
                created
            }
        };
        worklist.push(record);
    }

    let mut rejected_candidates = 0usize;
    let mut budget_exhausted = false;
    for segment in &mut worklist {
        if segment.status == "audited" || segment.status == "skipped" {
            continue;
        }
        if budget_exhausted {
            continue;
        }
        let Some(file) = snapshot.files.get(&segment.file) else {
            segment.status = "skipped".to_string();
            segment.detail = "file missing from snapshot".to_string();
            segment.timestamp = time::OffsetDateTime::now_utc();
            ledger.record_audit_segment(segment).await?;
            continue;
        };
        let view = SegmentView {
            file,
            start_line: segment.start_line,
            end_line: segment.end_line,
            symbol: segment.symbol.as_deref(),
        };
        match audit_segment(root, &snapshot, &view, options).await {
            Ok(outcome) => {
                rejected_candidates += outcome.rejected;
                for result in outcome.results {
                    persist_finding(ledger, &snapshot.id, &segment.segment_id, &result).await?;
                }
                segment.status = "audited".to_string();
                segment.detail.clear();
            }
            Err(err) => {
                if is_budget_error(&err) {
                    budget_exhausted = true;
                }
                segment.status = "failed".to_string();
                segment.detail = err.to_string();
            }
        }
        segment.timestamp = time::OffsetDateTime::now_utc();
        ledger.record_audit_segment(segment).await?;
    }

    let audited = worklist
        .iter()
        .filter(|segment| segment.status == "audited")
        .count();
    let skipped = worklist
        .iter()
        .filter(|segment| segment.status == "skipped")
        .count();
    let failed = worklist
        .iter()
        .filter(|segment| segment.status == "failed")
        .count();
    let pending = worklist
        .iter()
        .filter(|segment| !matches!(segment.status.as_str(), "audited" | "skipped" | "failed"))
        .count();
    let partial = budget_exhausted || failed > 0 || pending > 0;
    let status = if partial { "Partial" } else { "Completed" };
    let detail = if budget_exhausted {
        "budget_exhausted: audit stopped with unaudited segments".to_string()
    } else if failed > 0 || pending > 0 {
        format!(
            "audit left {} failed and {} pending segments",
            failed, pending
        )
    } else {
        format!("audit covered {audited} segments")
    };
    ledger.record_run_status(status, &detail).await?;

    let mut findings = Vec::new();
    for record in ledger.audit_findings(Some(&snapshot.id)).await? {
        findings.push(load_finding(ledger, record).await?);
    }
    Ok(AuditRun {
        snapshot_id: snapshot.id,
        status: status.to_string(),
        segments_total: worklist.len(),
        audited,
        skipped,
        failed,
        pending,
        findings,
        rejected_candidates,
        budget_exhausted,
    })
}

async fn audit_segment(
    root: &Path,
    snapshot: &Snapshot,
    segment: &SegmentView<'_>,
    options: &AuditOptions,
) -> Result<SegmentOutcome, FeralError> {
    let lines: Vec<&str> = segment.file.text.lines().collect();
    let start = segment.start_line.max(1);
    let end = segment.end_line.min(lines.len());
    if start > end {
        return Ok(SegmentOutcome {
            results: Vec::new(),
            rejected: 0,
        });
    }
    let request = scan_request(segment, &lines, start, end, 0, None);
    let completion = options.fast.complete(request.redacted()).await?;
    let mut scan = parse_scan_completion(completion, segment.file, &lines, segment);
    if scan.uncertain && options.max_recovery_passes > 0 {
        let recovery_request =
            scan_request(segment, &lines, start, end, 1, Some(&scan.observation));
        let recovery_completion = options.fast.complete(recovery_request.redacted()).await?;
        let recovered = parse_scan_completion(recovery_completion, segment.file, &lines, segment);
        scan.candidates.extend(recovered.candidates);
        scan.rejected += recovered.rejected;
    }

    let mut results = Vec::new();
    let mut rejected = scan.rejected;
    for raw in scan
        .candidates
        .into_iter()
        .take(MAX_CANDIDATES_PER_SEGMENT * 2)
    {
        let candidate = match validate_candidate(raw, snapshot, segment) {
            Ok(candidate) => candidate,
            Err(_) => {
                rejected += 1;
                continue;
            }
        };
        let verdict = council(root, options, &candidate, snapshot, segment).await?;
        match verdict {
            Verdict::Confirmed(_) | Verdict::Likely { .. } => {
                results.push(CandidateResult { candidate, verdict });
            }
            Verdict::Rejected { .. } | Verdict::Inconclusive { .. } => {
                rejected += 1;
            }
        }
        if results.len() >= MAX_CANDIDATES_PER_SEGMENT {
            break;
        }
    }
    Ok(SegmentOutcome { results, rejected })
}

fn parse_scan_completion(
    completion: LlmCompletion,
    file: &SnapshotFile,
    lines: &[&str],
    segment: &SegmentView<'_>,
) -> ScanOutcome {
    let Some(input) = completion.tool_input else {
        return ScanOutcome {
            candidates: Vec::new(),
            rejected: 0,
            uncertain: true,
            observation: completion
                .text
                .unwrap_or_else(|| "model returned no audit tool call".to_string()),
        };
    };
    let uncertain = input
        .get("uncertain")
        .and_then(Value::as_bool)
        .unwrap_or(false)
        || input
            .get("missed_defects")
            .and_then(Value::as_bool)
            .unwrap_or(false);
    let observation = input
        .get("notes")
        .and_then(Value::as_str)
        .map(str::to_string)
        .unwrap_or_else(|| input.to_string());
    let Some(items) = input.get("findings").and_then(Value::as_array) else {
        return ScanOutcome {
            candidates: Vec::new(),
            rejected: 1,
            uncertain: true,
            observation,
        };
    };
    let mut candidates = Vec::new();
    let mut rejected = 0usize;
    for item in items {
        let start_line = item.get("start_line").and_then(value_to_usize).unwrap_or(0);
        let end_line = item.get("end_line").and_then(value_to_usize).unwrap_or(0);
        let snippet = item
            .get("snippet")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let class_raw = item
            .get("vuln_class")
            .and_then(Value::as_str)
            .unwrap_or("other")
            .to_string();
        let raw_file = item
            .get("file")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| segment.file.path.clone());
        let title = item
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or("audit finding")
            .to_string();
        let rationale = item
            .get("rationale")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        if start_line == 0
            || end_line == 0
            || snippet.is_empty()
            || start_line > end_line
            || end_line > lines.len()
            || raw_file.is_empty()
            || file.path.is_empty()
        {
            rejected += 1;
            continue;
        }
        candidates.push(RawCandidate {
            file: raw_file,
            start_line,
            end_line,
            snippet,
            class_raw,
            title,
            rationale,
        });
    }
    ScanOutcome {
        candidates,
        rejected,
        uncertain,
        observation,
    }
}

fn scan_request(
    segment: &SegmentView<'_>,
    lines: &[&str],
    start: usize,
    end: usize,
    pass: usize,
    prior: Option<&str>,
) -> LlmRequest {
    let mut excerpt = String::new();
    for (index, line) in lines.iter().enumerate().take(end).skip(start - 1) {
        excerpt.push_str(&format!(
            "{:>5} | {}\n",
            index + 1,
            sanitize_for_prompt(line)
        ));
    }
    let symbol = segment.symbol.unwrap_or("file segment");
    let recovery = prior
        .map(|prior| {
            format!(
                "\nPrevious audit reasoning or response (redacted):\n{}\n\nRecover any missed defect or uncertain reasoning from the previous pass. Submit only candidates whose quoted snippet matches the exact file lines.",
                sanitize_for_prompt(prior)
            )
        })
        .unwrap_or_default();
    let tool_name = if pass == 0 { SCAN_TOOL } else { RECOVERY_TOOL };
    let system = "You are FERAL's white-box source audit scanner. Inspect only the bounded file segment. Report concrete security defects with exact file path, start_line, end_line and a snippet that is byte-for-byte identical to those lines in the file. Never invent code, lines or citations. Set uncertain=true or missed_defects=true if reasoning is incomplete so a bounded recovery pass can run. Return only the audit tool call.".to_string();
    let user = format!(
        "File: {}\nSymbol: {}\nBounded segment lines: {}-{}\n\nNumbered source excerpt (secrets redacted before dispatch):\n{}{}\n\nSubmit findings with exact verbatim snippets. Empty findings is valid when the segment is clean.",
        segment.file.path,
        symbol,
        start,
        end,
        excerpt,
        recovery
    );
    LlmRequest {
        system,
        user,
        tool_name: tool_name.to_string(),
        tool_description:
            "Submit source audit findings with exact line ranges and verbatim snippets.".to_string(),
        tool_schema: json!({
            "type": "object",
            "properties": {
                "findings": {
                    "type": "array",
                    "maxItems": MAX_CANDIDATES_PER_SEGMENT,
                    "items": {
                        "type": "object",
                        "properties": {
                            "file": { "type": "string" },
                            "start_line": { "type": "integer", "minimum": 1 },
                            "end_line": { "type": "integer", "minimum": 1 },
                            "snippet": { "type": "string" },
                            "vuln_class": {
                                "type": "string",
                                "enum": VulnClass::ALL.iter().map(|class| class.as_str()).collect::<Vec<_>>()
                            },
                            "title": { "type": "string" },
                            "rationale": { "type": "string" }
                        },
                        "required": ["file", "start_line", "end_line", "snippet", "vuln_class", "title", "rationale"]
                    }
                },
                "uncertain": { "type": "boolean" },
                "missed_defects": { "type": "boolean" },
                "notes": { "type": "string" }
            },
            "required": ["findings"]
        }),
        max_tokens: 1400,
        temperature: Some(0.0),
    }
}

fn validate_candidate(
    raw: RawCandidate,
    snapshot: &Snapshot,
    segment: &SegmentView<'_>,
) -> Result<AuditCandidate, String> {
    let normalized = normalize_path(&raw.file);
    let Some(file) = snapshot.files.get(&normalized) else {
        return Err(format!("file '{}' is not in the snapshot", raw.file));
    };
    if normalized != segment.file.path {
        return Err(format!(
            "candidate file '{}' is outside segment file",
            raw.file
        ));
    }
    let lines: Vec<&str> = file.text.lines().collect();
    if raw.start_line == 0 || raw.end_line < raw.start_line || raw.end_line > lines.len() {
        return Err(format!(
            "line range {}:{} is outside {} ({} lines)",
            raw.start_line,
            raw.end_line,
            file.path,
            lines.len()
        ));
    }
    if raw.start_line < segment.start_line || raw.end_line > segment.end_line {
        return Err(format!(
            "line range {}:{} is outside bounded segment {}:{}-{}",
            raw.start_line, raw.end_line, segment.file.path, segment.start_line, segment.end_line
        ));
    }
    let expected = lines[raw.start_line - 1..raw.end_line].join("\n");
    if raw.snippet != expected {
        return Err(
            "quoted snippet does not match exact snapshot file bytes and line range".to_string(),
        );
    }
    Ok(AuditCandidate {
        file: normalized,
        start_line: raw.start_line,
        end_line: raw.end_line,
        snippet: raw.snippet,
        vuln_class: parse_audit_class(&raw.class_raw),
        title: raw.title.trim().to_string(),
        rationale: raw.rationale.trim().to_string(),
    })
}

async fn council(
    root: &Path,
    options: &AuditOptions,
    candidate: &AuditCandidate,
    snapshot: &Snapshot,
    segment: &SegmentView<'_>,
) -> Result<Verdict, FeralError> {
    let candidate_context = format!(
        "Snapshot: {}\nFile: {}\nSymbol: {}\nLines: {}-{}\nClass: {}\nTitle: {}\nRationale: {}\n\nQuoted excerpt (secrets redacted before dispatch):\n{}",
        snapshot.id,
        candidate.file,
        segment.symbol.unwrap_or("file segment"),
        candidate.start_line,
        candidate.end_line,
        candidate.vuln_class.as_str(),
        sanitize_for_prompt(&candidate.title),
        sanitize_for_prompt(&candidate.rationale),
        sanitize_for_prompt(&candidate.snippet)
    );
    let advocate_request = LlmRequest {
        system: "You are the Advocate in FERAL's source-audit council. Argue why the candidate is a real, exploitable defect using only the cited evidence. If it is not supported, set supported=false. Return only the audit_advocate tool call.".to_string(),
        user: format!(
            "{candidate_context}\n\nPresent the strongest concrete case for this candidate."
        ),
        tool_name: ADVOCATE_TOOL.to_string(),
        tool_description: "State whether the audit candidate is supported by the cited source."
            .to_string(),
        tool_schema: json!({
            "type": "object",
            "properties": {
                "supported": { "type": "boolean" },
                "argument": { "type": "string" }
            },
            "required": ["supported", "argument"]
        }),
        max_tokens: 700,
        temperature: Some(0.0),
    };
    let advocate = options.fast.complete(advocate_request.redacted()).await?;
    let advocate_input = advocate.tool_input.unwrap_or_else(|| json!({}));
    let advocate_supported = advocate_input
        .get("supported")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let advocate_argument = advocate_input
        .get("argument")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();

    let skeptic_request = LlmRequest {
        system: "You are the Skeptic in FERAL's source-audit council. Try to refute the candidate: look for sanitization, authorization checks, unreachable paths, missing dataflow or weak assumptions. Set refuted=true when the cited evidence does not prove the defect. Return only the audit_skeptic tool call.".to_string(),
        user: format!(
            "{candidate_context}\n\nAdvocate supported: {advocate_supported}\nAdvocate argument (redacted):\n{}\n\nChallenge the candidate.",
            sanitize_for_prompt(&advocate_argument)
        ),
        tool_name: SKEPTIC_TOOL.to_string(),
        tool_description: "State whether the audit candidate is refuted by the cited source."
            .to_string(),
        tool_schema: json!({
            "type": "object",
            "properties": {
                "refuted": { "type": "boolean" },
                "argument": { "type": "string" }
            },
            "required": ["refuted", "argument"]
        }),
        max_tokens: 700,
        temperature: Some(0.0),
    };
    let skeptic = options.fast.complete(skeptic_request.redacted()).await?;
    let skeptic_input = skeptic.tool_input.unwrap_or_else(|| json!({}));
    let skeptic_refuted = skeptic_input
        .get("refuted")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let skeptic_argument = skeptic_input
        .get("argument")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();

    let judge_request = LlmRequest {
        system: "You are the Judge in FERAL's source-audit council. Decide the final text verdict from the cited evidence and the Advocate/Skeptic arguments. A text-only audit cannot prove live exploitation; deterministic reproduction is required before FERAL confirms a finding. Return only the audit_judge tool call.".to_string(),
        user: format!(
            "{candidate_context}\n\nAdvocate supported: {advocate_supported}\nAdvocate argument (redacted):\n{}\n\nSkeptic refuted: {skeptic_refuted}\nSkeptic argument (redacted):\n{}\n\nJudge the surviving candidate.",
            sanitize_for_prompt(&advocate_argument),
            sanitize_for_prompt(&skeptic_argument)
        ),
        tool_name: JUDGE_TOOL.to_string(),
        tool_description: "Return the council decision for the audit candidate."
            .to_string(),
        tool_schema: json!({
            "type": "object",
            "properties": {
                "decision": {
                    "type": "string",
                    "enum": ["confirmed", "likely", "rejected", "inconclusive"]
                },
                "reason": { "type": "string" }
            },
            "required": ["decision", "reason"]
        }),
        max_tokens: 900,
        temperature: Some(0.0),
    };
    let judge = options.deep.complete(judge_request.redacted()).await?;
    let judge_input = judge.tool_input.unwrap_or_else(|| json!({}));
    let decision = judge_input
        .get("decision")
        .and_then(Value::as_str)
        .unwrap_or("likely")
        .to_ascii_lowercase();
    let judge_reason = judge_input
        .get("reason")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .trim()
        .to_string();

    if decision == "rejected" {
        return Ok(Verdict::rejected(if judge_reason.is_empty() {
            "judge rejected the candidate".to_string()
        } else {
            judge_reason
        }));
    }
    if decision == "inconclusive" {
        return Ok(Verdict::inconclusive(if judge_reason.is_empty() {
            "judge found the candidate inconclusive".to_string()
        } else {
            judge_reason
        }));
    }
    if !advocate_supported {
        return Ok(Verdict::rejected(if advocate_argument.trim().is_empty() {
            "advocate did not support the candidate".to_string()
        } else {
            format!("advocate did not support the candidate: {advocate_argument}")
        }));
    }

    let deterministic = match &options.reproducer {
        Some(reproducer) if !skeptic_refuted => reproducer
            .reproduce(root, candidate)
            .await
            .map_err(|err| FeralError::Planner(format!("audit reproduction failed: {err}")))?,
        _ => None,
    };
    if let Some(artifact) = deterministic {
        return Ok(Verdict::Confirmed(artifact));
    }
    if skeptic_refuted {
        let reason = if skeptic_argument.trim().is_empty() {
            judge_reason
        } else {
            skeptic_argument
        };
        return Ok(Verdict::likely(format!(
            "skeptic refuted the candidate; downgraded without deterministic reproduction: {}",
            if reason.is_empty() {
                "refuted"
            } else {
                reason.as_str()
            }
        )));
    }
    if decision == "confirmed" {
        return Ok(Verdict::likely(format!(
            "text-only council survivor capped at likely; deterministic reproduction is required: {}",
            if judge_reason.is_empty() { "no proof artifact" } else { judge_reason.as_str() }
        )));
    }
    Ok(Verdict::likely(if judge_reason.is_empty() {
        if candidate.rationale.is_empty() {
            "council accepted the candidate as likely".to_string()
        } else {
            candidate.rationale.clone()
        }
    } else {
        judge_reason
    }))
}

async fn persist_finding(
    ledger: &Ledger,
    snapshot_id: &str,
    segment_id: &str,
    result: &CandidateResult,
) -> Result<(), FeralError> {
    let (verdict_label, proof_kind, reason, result_state) = match &result.verdict {
        Verdict::Confirmed(artifact) => (
            "confirmed",
            Some(artifact.kind.as_str().to_string()),
            artifact.evidence.clone(),
            AttemptResult::Confirmed,
        ),
        Verdict::Likely { reason } => (
            "likely",
            Some("audit".to_string()),
            reason.clone(),
            AttemptResult::Likely,
        ),
        Verdict::Rejected { reason } => ("rejected", None, reason.clone(), AttemptResult::Rejected),
        Verdict::Inconclusive { reason } => (
            "inconclusive",
            None,
            reason.clone(),
            AttemptResult::Inconclusive,
        ),
    };
    if !matches!(
        result_state,
        AttemptResult::Confirmed | AttemptResult::Likely
    ) {
        return Ok(());
    }
    let record = AuditFindingRecord {
        id: Uuid::new_v4(),
        snapshot_id: snapshot_id.to_string(),
        segment_id: segment_id.to_string(),
        file: result.candidate.file.clone(),
        start_line: result.candidate.start_line,
        end_line: result.candidate.end_line,
        snippet: redact_secrets(&result.candidate.snippet),
        vuln_class: result.candidate.vuln_class.as_str().to_string(),
        title: redact_secrets(&result.candidate.title),
        rationale: redact_secrets(&reason),
        verdict: verdict_label.to_string(),
        proof_kind,
        ledger_id: None,
        proof_id: None,
        timestamp: time::OffsetDateTime::now_utc(),
    };
    let stored = ledger.record_audit_finding(&record).await?;
    if stored.ledger_id.is_some() && stored.proof_id.is_some() {
        return Ok(());
    }
    let location = format!("{}:{}", result.candidate.file, result.candidate.start_line);
    let entry = LedgerEntry::new(
        location,
        result.candidate.vuln_class,
        format!("audit: {}", redact_secrets(&result.candidate.title)),
        "audit",
        result_state,
        0,
    );
    ledger.record(&entry).await?;
    let proof = match &result.verdict {
        Verdict::Confirmed(artifact) => {
            let steps = artifact
                .reproducible_steps
                .iter()
                .map(|step| redact_secrets(step))
                .collect::<Vec<_>>();
            let mut proof = ProofRecord::new(
                entry.id,
                AttemptResult::Confirmed,
                Some(artifact.kind.as_str().to_string()),
                redact_secrets(&artifact.evidence),
                steps,
            );
            if let Some(curl) = &artifact.curl {
                proof = proof.with_curl(redact_secrets(curl));
            }
            proof
        }
        Verdict::Likely { reason } => ProofRecord::new(
            entry.id,
            AttemptResult::Likely,
            Some("audit".to_string()),
            redact_secrets(reason),
            vec![
                format!(
                    "White-box audit verified excerpt {}:{}-{} against snapshot {}",
                    result.candidate.file, result.candidate.start_line, result.candidate.end_line, snapshot_id
                ),
                "Council: Advocate -> Skeptic -> Judge; deterministic reproduction is required for confirmation".to_string(),
            ],
        ),
        Verdict::Rejected { .. } | Verdict::Inconclusive { .. } => return Ok(()),
    };
    ledger.record_proof(&proof).await?;
    ledger
        .link_audit_finding(stored.id, entry.id, proof.id)
        .await?;
    Ok(())
}

async fn load_finding(
    ledger: &Ledger,
    record: AuditFindingRecord,
) -> Result<AuditFinding, FeralError> {
    let vuln_class = VulnClass::from_str(&record.vuln_class).unwrap_or(VulnClass::Other);
    let verdict = if record.verdict == "confirmed" {
        let proof = match record.proof_id {
            Some(proof_id) => ledger.proof(proof_id).await?,
            None => None,
        };
        let (kind, evidence, steps, curl) = match proof {
            Some(proof) => (
                proof
                    .kind
                    .as_deref()
                    .map(proof_kind_from_str)
                    .unwrap_or(ProofKind::CodeVuln),
                proof.evidence,
                proof.steps,
                proof.curl,
            ),
            None => (
                ProofKind::CodeVuln,
                record.rationale.clone(),
                vec!["confirmed audit reproduction".to_string()],
                None,
            ),
        };
        let artifact = ProofArtifact {
            kind,
            evidence,
            reproducible_steps: if steps.is_empty() {
                vec!["confirmed audit reproduction".to_string()]
            } else {
                steps
            },
            curl,
            warnings: Vec::new(),
        };
        Verdict::Confirmed(artifact)
    } else {
        Verdict::likely(record.rationale.clone())
    };
    Ok(AuditFinding {
        id: record.id,
        file: record.file,
        start_line: record.start_line,
        end_line: record.end_line,
        snippet: record.snippet,
        vuln_class,
        title: record.title,
        rationale: record.rationale,
        verdict,
        ledger_id: record.ledger_id,
        proof_id: record.proof_id,
    })
}

fn proof_kind_from_str(value: &str) -> ProofKind {
    match value {
        "data_leak" => ProofKind::DataLeak,
        "auth_bypass" => ProofKind::AuthBypass,
        "callback" => ProofKind::Callback,
        "code_exec" => ProofKind::CodeExec,
        "code_vuln" => ProofKind::CodeVuln,
        "browser_xss" => ProofKind::BrowserXss,
        "browser_spa_auth" => ProofKind::BrowserSpaAuth,
        _ => ProofKind::CodeVuln,
    }
}

fn is_budget_error(err: &FeralError) -> bool {
    matches!(
        err,
        FeralError::BudgetExhausted(_) | FeralError::UnpricedModel(_)
    )
}

fn parse_audit_class(raw: &str) -> VulnClass {
    let lower = raw.trim().to_ascii_lowercase();
    match lower.as_str() {
        "sql_injection" | "sqli" | "command_injection" | "os_command_injection" => VulnClass::Rce,
        "hardcoded_secret" | "secret_leak" | "secrets" => VulnClass::InfoDisclosure,
        "insecure_deserialization" | "deserialization" => VulnClass::Deserialization,
        "path_traversal" | "broken_access_control" => VulnClass::AuthBypass,
        _ => VulnClass::from_str(&lower).unwrap_or(VulnClass::Other),
    }
}

fn value_to_usize(value: &Value) -> Option<usize> {
    value
        .as_u64()
        .map(|value| value as usize)
        .or_else(|| value.as_str()?.trim().parse::<usize>().ok())
}

fn sanitize_for_prompt(text: &str) -> String {
    static ASSIGNMENT: OnceLock<Regex> = OnceLock::new();
    let redacted = redact_secrets(text);
    let pattern = ASSIGNMENT.get_or_init(|| {
        Regex::new(
            r"(?i)\b([A-Z0-9_]*(?:API[_-]?KEY|APIKEY|SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE[_-]?KEY|ACCESS[_-]?KEY)[A-Z0-9_]*)\s*[:=]\s*(.+)$",
        )
        .expect("audit secret assignment regex")
    });
    pattern.replace_all(&redacted, "$1=<redacted>").into_owned()
}

#[derive(Debug, Clone)]
struct ExpectedSegment {
    segment_id: String,
    file: String,
    symbol: Option<String>,
    start_line: usize,
    end_line: usize,
    status: String,
    detail: String,
}

fn expected_segments(snapshot: &Snapshot, segment_lines: usize) -> Vec<ExpectedSegment> {
    let mut out = Vec::new();
    for file in snapshot.files.values() {
        let lines: Vec<&str> = file.text.lines().collect();
        if lines.is_empty() {
            out.push(ExpectedSegment {
                segment_id: format!("{}:skipped", file.path),
                file: file.path.clone(),
                symbol: None,
                start_line: 0,
                end_line: 0,
                status: "skipped".to_string(),
                detail: "empty file".to_string(),
            });
            continue;
        }
        let symbols = symbol_starts(&lines);
        if symbols.is_empty() {
            push_segment_chunks(
                &mut out,
                &file.path,
                None,
                1,
                lines.len(),
                &lines,
                segment_lines,
            );
            continue;
        }
        let first = symbols[0].0;
        if first > 1 {
            push_segment_chunks(
                &mut out,
                &file.path,
                None,
                1,
                first - 1,
                &lines,
                segment_lines,
            );
        }
        for (index, (start, name)) in symbols.iter().enumerate() {
            let end = symbols
                .get(index + 1)
                .map(|(next, _)| next.saturating_sub(1))
                .unwrap_or(lines.len());
            if *start <= end {
                push_segment_chunks(
                    &mut out,
                    &file.path,
                    Some(name.as_str()),
                    *start,
                    end,
                    &lines,
                    segment_lines,
                );
            }
        }
    }
    for skipped in &snapshot.skipped {
        out.push(ExpectedSegment {
            segment_id: format!("{}:skipped", skipped.path),
            file: skipped.path.clone(),
            symbol: None,
            start_line: 0,
            end_line: 0,
            status: "skipped".to_string(),
            detail: skipped.reason.clone(),
        });
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn push_segment_chunks(
    out: &mut Vec<ExpectedSegment>,
    file: &str,
    symbol: Option<&str>,
    start: usize,
    end: usize,
    lines: &[&str],
    segment_lines: usize,
) {
    let mut cursor = start;
    let mut part = 1usize;
    while cursor <= end {
        let mut last = cursor;
        let mut bytes = 0usize;
        while last <= end && last - cursor < segment_lines {
            let line_bytes = lines[last - 1].len() + 1;
            if last > cursor && bytes + line_bytes > MAX_SEGMENT_BYTES {
                break;
            }
            bytes += line_bytes;
            last += 1;
        }
        let chunk_end = last - 1;
        let label = match symbol {
            Some(name) if part == 1 => Some(name.to_string()),
            Some(name) => Some(format!("{name}:part{part}")),
            None => None,
        };
        let segment_id = format!("{}:{}-{}", file, cursor, chunk_end);
        out.push(ExpectedSegment {
            segment_id,
            file: file.to_string(),
            symbol: label,
            start_line: cursor,
            end_line: chunk_end,
            status: "pending".to_string(),
            detail: String::new(),
        });
        cursor = last;
        part += 1;
    }
}

fn symbol_starts(lines: &[&str]) -> Vec<(usize, String)> {
    static PATTERNS: OnceLock<Vec<Regex>> = OnceLock::new();
    let patterns = PATTERNS.get_or_init(|| {
        vec![
            Regex::new(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)")
                .expect("fn regex"),
            Regex::new(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:struct|enum|trait|impl)\s+([A-Za-z_][A-Za-z0-9_]*)")
                .expect("rust type regex"),
            Regex::new(r"^\s*(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)")
                .expect("python def regex"),
            Regex::new(r"^\s*class\s+([A-Za-z_][A-Za-z0-9_]*)")
                .expect("class regex"),
            Regex::new(r"^\s*(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)")
                .expect("function regex"),
            Regex::new(r"^\s*(?:export\s+)?class\s+([A-Za-z_$][A-Za-z0-9_$]*)")
                .expect("js class regex"),
            Regex::new(r"^\s*func\s+(?:\([^)]*\)\s*)?([A-Za-z_][A-Za-z0-9_]*)")
                .expect("go func regex"),
        ]
    });
    let mut out = Vec::new();
    for (index, line) in lines.iter().enumerate() {
        for pattern in patterns {
            if let Some(captures) = pattern.captures(line) {
                if let Some(name) = captures.get(1) {
                    out.push((index + 1, name.as_str().to_string()));
                    break;
                }
            }
        }
    }
    out
}

fn normalize_path(raw: &str) -> String {
    let mut value = raw.trim().replace('\\', "/");
    while let Some(rest) = value.strip_prefix("./") {
        value = rest.to_string();
    }
    value
}

fn build_snapshot(root: &Path) -> Result<Snapshot, FeralError> {
    let canonical = std::fs::canonicalize(root)?;
    let target = canonical.to_string_lossy().to_string();
    let mut files = BTreeMap::new();
    let mut skipped = Vec::new();
    let mut ignore_stack: Vec<(PathBuf, Vec<IgnoreRule>)> = Vec::new();
    let mut raw_manifest = Vec::new();
    walk(
        &canonical,
        &canonical,
        &mut ignore_stack,
        &mut files,
        &mut skipped,
        &mut raw_manifest,
    )?;
    let manifest_value = json!({
        "target": target,
        "files": raw_manifest
    });
    let serialized = serde_json::to_string(&manifest_value)
        .map_err(|err| FeralError::Config(format!("audit manifest json: {err}")))?;
    let id = hex_digest(serialized.as_bytes());
    Ok(Snapshot {
        id,
        target,
        files,
        skipped,
    })
}

fn manifest_json(snapshot: &Snapshot) -> String {
    let entries: Vec<Value> = snapshot
        .files
        .values()
        .map(|file| {
            json!({
                "path": file.path,
                "sha256": file.sha256,
                "bytes": file.bytes
            })
        })
        .collect();
    let value = json!({
        "target": snapshot.target,
        "files": entries
    });
    serde_json::to_string(&value).unwrap_or_else(|_| "{}".to_string())
}

fn walk(
    root: &Path,
    dir: &Path,
    ignore_stack: &mut Vec<(PathBuf, Vec<IgnoreRule>)>,
    files: &mut BTreeMap<String, SnapshotFile>,
    skipped: &mut Vec<SkippedFile>,
    manifest: &mut Vec<Value>,
) -> Result<(), FeralError> {
    let relative_dir = dir
        .strip_prefix(root)
        .unwrap_or_else(|_| Path::new(""))
        .to_path_buf();
    let mut local_rules = Vec::new();
    if let Some(ignore_path) = read_gitignore(dir) {
        for pattern in ignore_path.lines() {
            if let Some(rule) = parse_ignore_rule(&relative_dir, pattern) {
                local_rules.push(rule);
            }
        }
    }
    ignore_stack.push((relative_dir.clone(), local_rules));
    let mut entries: Vec<_> = std::fs::read_dir(dir)?.collect::<Result<Vec<_>, _>>()?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let path = entry.path();
        let relative = path.strip_prefix(root).unwrap_or(&path).to_path_buf();
        let relative_string = normalize_path(&relative.to_string_lossy());
        let file_type = entry.file_type()?;
        let name = entry.file_name();
        let name = name.to_string_lossy().to_string();
        if file_type.is_dir() {
            if SKIPPED_DIRS.contains(&name.as_str()) {
                continue;
            }
            if is_ignored(&relative, true, ignore_stack) {
                continue;
            }
            walk(root, &path, ignore_stack, files, skipped, manifest)?;
            continue;
        }
        if !file_type.is_file() {
            continue;
        }
        if name == ".gitignore" || is_ignored(&relative, false, ignore_stack) {
            continue;
        }
        if is_secret_file(&name) {
            skipped.push(SkippedFile {
                path: relative_string,
                reason: "secret".to_string(),
            });
            continue;
        }
        if !is_supported_source(&name) {
            skipped.push(SkippedFile {
                path: relative_string,
                reason: "unsupported".to_string(),
            });
            continue;
        }
        let metadata = entry.metadata()?;
        if metadata.len() > MAX_FILE_BYTES {
            skipped.push(SkippedFile {
                path: relative_string,
                reason: "too_large".to_string(),
            });
            continue;
        }
        let bytes = std::fs::read(&path)?;
        if bytes.contains(&0) {
            skipped.push(SkippedFile {
                path: relative_string,
                reason: "binary".to_string(),
            });
            continue;
        }
        let Ok(text) = String::from_utf8(bytes.clone()) else {
            skipped.push(SkippedFile {
                path: relative_string,
                reason: "binary".to_string(),
            });
            continue;
        };
        let sha256 = hex_digest(&bytes);
        manifest.push(json!({
            "path": relative_string,
            "sha256": sha256,
            "bytes": bytes.len()
        }));
        files.insert(
            relative_string.clone(),
            SnapshotFile {
                path: relative_string,
                sha256,
                bytes: bytes.len(),
                text,
            },
        );
    }
    ignore_stack.pop();
    Ok(())
}

fn read_gitignore(dir: &Path) -> Option<String> {
    let path = dir.join(".gitignore");
    std::fs::read_to_string(path).ok()
}

fn parse_ignore_rule(_base: &Path, raw: &str) -> Option<IgnoreRule> {
    let mut line = raw.trim_end_matches(['\r', '\n']).trim().to_string();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let mut negated = false;
    if let Some(rest) = line.strip_prefix('!') {
        negated = true;
        line = rest.to_string();
    }
    if let Some(rest) = line.strip_prefix('\\') {
        line = rest.to_string();
    }
    if line.is_empty() {
        return None;
    }
    let mut dir_only = false;
    if line.ends_with('/') {
        dir_only = true;
        line.pop();
    }
    if line.is_empty() {
        return None;
    }
    let anchored = line.starts_with('/');
    if anchored {
        line.remove(0);
    }
    let has_slash = line.contains('/');
    let glob = glob_to_regex(&line);
    let pattern = if anchored || has_slash {
        format!("^{glob}$")
    } else {
        format!("(^|/){glob}$")
    };
    let regex = Regex::new(&pattern).ok()?;
    Some(IgnoreRule {
        regex,
        dir_only,
        negated,
    })
}

fn glob_to_regex(pattern: &str) -> String {
    let mut out = String::new();
    let chars: Vec<char> = pattern.chars().collect();
    let mut index = 0usize;
    while index < chars.len() {
        let ch = chars[index];
        match ch {
            '*' => {
                if chars.get(index + 1) == Some(&'*') {
                    index += 2;
                    if chars.get(index) == Some(&'/') {
                        out.push_str("(?:.*/)?");
                        index += 1;
                    } else {
                        out.push_str(".*");
                    }
                    continue;
                }
                out.push_str("[^/]*");
            }
            '?' => out.push_str("[^/]"),
            '[' => {
                let mut class = String::from("[");
                index += 1;
                if chars.get(index) == Some(&'!') {
                    class.push('^');
                    index += 1;
                }
                while index < chars.len() && chars[index] != ']' {
                    let item = chars[index];
                    if item == '\\' {
                        class.push_str("\\\\");
                    } else {
                        class.push(item);
                    }
                    index += 1;
                }
                class.push(']');
                out.push_str(&class);
            }
            other => {
                if regex_special(other) {
                    out.push('\\');
                }
                out.push(other);
            }
        }
        index += 1;
    }
    out
}

fn regex_special(ch: char) -> bool {
    matches!(
        ch,
        '.' | '+' | '(' | ')' | '|' | '^' | '$' | '{' | '}' | '\\'
    )
}

fn is_ignored(relative: &Path, is_dir: bool, stack: &[(PathBuf, Vec<IgnoreRule>)]) -> bool {
    let mut ignored = false;
    for (base, rules) in stack {
        let rel = if base.as_os_str().is_empty() {
            relative.to_path_buf()
        } else {
            match relative.strip_prefix(base) {
                Ok(rel) => rel.to_path_buf(),
                Err(_) => continue,
            }
        };
        let rel_string = normalize_path(&rel.to_string_lossy());
        if rel_string.is_empty() {
            continue;
        }
        for rule in rules {
            if rule.dir_only && !is_dir {
                if !rel_string.split('/').any(|part| rule.regex.is_match(part)) {
                    continue;
                }
                if !rel_string.contains('/') {
                    continue;
                }
            }
            if rule.regex.is_match(&rel_string) {
                ignored = !rule.negated;
            }
        }
    }
    ignored
}

fn is_secret_file(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == ".env"
        || lower.starts_with(".env.")
        || lower == ".npmrc"
        || lower == ".netrc"
        || lower.contains("credentials")
        || lower.contains("secret")
        || lower.ends_with(".pem")
        || lower.ends_with(".key")
        || lower.ends_with(".p12")
        || lower.ends_with(".pfx")
        || lower.starts_with("id_rsa")
        || lower.starts_with("id_ed25519")
}

fn is_supported_source(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".min.js") || lower.ends_with(".bundle.js") {
        return false;
    }
    Path::new(&lower)
        .extension()
        .and_then(|extension| extension.to_str())
        .map(|extension| SOURCE_EXTENSIONS.contains(&extension))
        .unwrap_or(false)
}

fn hex_digest(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}
