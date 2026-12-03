//! Independent verification: every candidate is replayed against a fresh,
//! disposable container before it can be marked confirmed. The proof artifact
//! is produced by this crate, never by the agent that reported the finding.
//!
//! The verifiers are target-agnostic: authentication comes from named roles in
//! `engagement.toml`, and every check is a differential with negative controls.

#![forbid(unsafe_code)]

pub mod auth;
pub mod auth_bypass;
pub mod callback;
pub mod code_exec;
pub mod code_vuln;
pub mod diff;
pub mod engine;
pub mod error;
pub mod http;
pub mod idor;
pub mod proof;
pub mod sandbox;

pub use auth::{
    load_role_session, parse_header_block, parse_netscape_cookies, parse_playwright_state,
    AuthContext, ImportedSession, RequestTemplate, Role,
};
pub use auth_bypass::AuthBypassVerifier;
pub use callback::CallbackVerifier;
pub use code_exec::CodeExecVerifier;
pub use code_vuln::CodeVulnVerifier;
pub use diff::{diff_json, identity_hits, JsonDiff};
pub use engine::{Candidate, TargetContext, VerificationEngine, Verifier};
pub use error::VerifyError;
pub use idor::IdorVerifier;
pub use proof::{ProofArtifact, ProofKind, Verdict};
pub use sandbox::{Sandbox, SandboxedTarget};
