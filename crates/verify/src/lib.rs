#![forbid(unsafe_code)]

pub use harness_auth::{auth, http, session_import};

pub mod auth_bypass;
pub mod callback;
pub mod chain;
pub mod code_exec;
pub mod code_vuln;
pub mod decoy;
pub mod diff;
pub mod engine;
pub mod error;
pub mod graphql;
pub mod idor;
pub mod matrix;
pub mod oracle;
pub mod proof;
pub mod sandbox;
pub mod state_diff;

pub use auth_bypass::AuthBypassVerifier;
pub use callback::CallbackVerifier;
pub use chain::{
    deterministic_chains, ChainVerifier, DeterministicChain, DeterministicChainKind, ObjectBucket,
};
pub use code_exec::CodeExecVerifier;
pub use code_vuln::CodeVulnVerifier;
pub use diff::{diff_json, identity_hits, JsonDiff};
pub use engine::{Candidate, TargetContext, VerificationEngine, Verifier};
pub use error::VerifyError;
pub use harness_auth::auth::{AuthContext, RequestTemplate, Role};
pub use harness_auth::extract::Extractor;
pub use harness_auth::session_import::{
    load_role_session, parse_header_block, parse_netscape_cookies, parse_playwright_state,
    ImportedSession,
};
pub use idor::IdorVerifier;
pub use matrix::{
    assess_response, score_response, LlmSensitivityTriage, MatrixSweep, SensitivityAssessment,
    SensitivityScore, SensitivityTriage,
};
pub use proof::{ProofArtifact, ProofKind, Verdict};
pub use sandbox::{Sandbox, SandboxGuard, SandboxedTarget};
