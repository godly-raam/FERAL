//! Independent verification: every candidate is replayed against a fresh,
//! disposable container before it can be marked confirmed. The proof artifact
//! is produced by this crate, never by the agent that reported the finding.

#![forbid(unsafe_code)]

pub mod callback;
pub mod engine;
pub mod error;
pub mod idor;
pub(crate) mod juice;
pub mod proof;
pub mod sandbox;

pub use callback::CallbackVerifier;
pub use engine::{Candidate, TargetContext, VerificationEngine, Verifier};
pub use error::VerifyError;
pub use idor::IdorVerifier;
pub use proof::{ProofArtifact, ProofKind, Verdict};
pub use sandbox::{Sandbox, SandboxedTarget};
