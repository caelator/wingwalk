#![forbid(unsafe_code)]

use thiserror::Error;

/// Errors returned by `wingwalk-auth`.
#[derive(Debug, Error)]
pub enum AuthError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("configuration error: {0}")]
    Config(String),

    #[error("cryptographic error: {0}")]
    Crypto(String),

    #[error("attestation verification failed: {0}")]
    AttestationFailed(String),

    #[error("policy violation: {0}")]
    PolicyViolation(String),

    #[error("authentication error: {0}")]
    Auth(String),

    #[error("credential or challenge expired: {0}")]
    Expired(String),

    #[error("invalid input: {0}")]
    InvalidInput(String),

    #[error("git signed-HEAD verification failed: {0}")]
    GitVerifyFailed(String),
}

pub type Result<T> = std::result::Result<T, AuthError>;
