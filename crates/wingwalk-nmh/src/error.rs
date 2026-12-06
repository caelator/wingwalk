#![forbid(unsafe_code)]

use thiserror::Error;

/// Errors produced by `wingwalk-nmh`.
#[derive(Debug, Error)]
pub enum NmhError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("framing error: {0}")]
    Framing(String),

    #[error("invalid manifest or extension ID: {0}")]
    InvalidManifest(String),

    #[error("transport policy error: {0}")]
    Transport(String),
}

pub type Result<T> = std::result::Result<T, NmhError>;
