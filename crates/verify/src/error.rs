use thiserror::Error;

/// Errors that mean "the verifier could not reach a verdict", as opposed to a
/// genuine negative result (which is a `Verdict::Discarded`).
#[derive(Debug, Error)]
pub enum VerifyError {
    #[error("docker error: {0}")]
    Docker(#[from] bollard::errors::Error),

    #[error("http error: {0}")]
    Http(#[from] reqwest::Error),

    #[error("sandbox at {1} was not ready within {0}s")]
    NotReady(u64, String),

    #[error("unexpected response: {0}")]
    Response(String),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}
