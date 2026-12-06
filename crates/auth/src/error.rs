use thiserror::Error;

#[derive(Debug, Error)]
pub enum AuthError {
    #[error("unexpected response: {0}")]
    Response(String),
}
