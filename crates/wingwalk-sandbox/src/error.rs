#![forbid(unsafe_code)]

use thiserror::Error;

/// Errors produced by OS sandboxing, private staging, egress proxying, and process watchdogs.
#[derive(Debug, Error)]
pub enum SandboxError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("unable to start sandboxed command: {0}")]
    Spawn(std::io::Error),

    #[error("sandbox policy violation: {0}")]
    PolicyViolation(String),

    #[error("sandbox configuration error: {0}")]
    Config(String),

    #[error("egress proxy error: {0}")]
    Proxy(String),

    #[error("sandboxed command timed out after {0}s")]
    Timeout(u64),

    #[error("sandboxed command canceled")]
    Canceled,
}

/// Convenience result alias for [`SandboxError`].
pub type Result<T> = std::result::Result<T, SandboxError>;
