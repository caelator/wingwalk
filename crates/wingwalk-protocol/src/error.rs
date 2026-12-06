#![forbid(unsafe_code)]

use thiserror::Error;

/// Protocol validation and schema errors.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum ProtocolError {
    #[error("invalid loopback origin: {0}")]
    InvalidOrigin(String),

    #[error("invalid relative repository path: {0}")]
    InvalidRepoPath(String),

    #[error("invalid session identifier: {0}")]
    InvalidSessionId(String),

    #[error("invalid SSH parameter ({field}): {reason}")]
    InvalidSshParam { field: &'static str, reason: String },

    #[error("unsupported protocol version: expected {expected}, got {got}")]
    UnsupportedProtocolVersion { expected: u32, got: u32 },

    #[error("invalid protocol payload: {0}")]
    InvalidPayload(String),
}

/// Crate result alias for protocol operations.
pub type Result<T> = std::result::Result<T, ProtocolError>;
