use thiserror::Error;

#[derive(Debug, Error)]
pub enum AuthError {
    #[error("unexpected response: {0}")]
    Response(String),

    #[error("tarpit_or_timeout: {0}")]
    Tarpit(String),
}

impl AuthError {
    pub fn tarpit_reason(&self) -> Option<&str> {
        match self {
            AuthError::Tarpit(reason) => Some(reason.as_str()),
            _ => None,
        }
    }
}
