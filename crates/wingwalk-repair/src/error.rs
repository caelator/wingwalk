#![forbid(unsafe_code)]

use thiserror::Error;

/// Errors produced by the Wingwalk repair, diff, Merkle snapshot, journal, GC, and hygiene engine.
#[derive(Debug, Error)]
pub enum RepairError {
    #[error("policy violation: {0}")]
    PolicyViolation(String),

    #[error("TOCTOU integrity violation: {0}")]
    ToctouViolation(String),

    #[error("stale generation: expected {expected}, active is {actual}")]
    StaleGeneration { expected: u64, actual: u64 },

    #[error("invalid state transition for session `{session_id}`: {detail}")]
    InvalidTransition { session_id: String, detail: String },

    #[error("session `{0}` not found")]
    SessionNotFound(String),

    #[error("backup `{0}` not found")]
    BackupNotFound(String),

    #[error("undo conflict on modified files: {0}")]
    UndoConflict(String),

    #[error("operation canceled")]
    Canceled,

    #[error("command `{cmd}` failed (exit {code}): {stderr}")]
    CommandFailed {
        cmd: String,
        code: i32,
        stderr: String,
    },

    #[error("auth error: {0}")]
    Auth(#[from] wingwalk_auth::AuthError),

    #[error("sandbox error: {0}")]
    Sandbox(#[from] wingwalk_sandbox::SandboxError),

    #[error("protocol error: {0}")]
    Protocol(#[from] wingwalk_protocol::ProtocolError),

    #[error("core error: {0}")]
    Core(#[from] wingwalk_core::CoreError),

    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
}

/// Convenience result alias for `wingwalk-repair`.
pub type Result<T> = std::result::Result<T, RepairError>;
