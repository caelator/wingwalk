#![forbid(unsafe_code)]

use thiserror::Error;

/// Crate-local result alias for `wingwalk-council`.
pub type Result<T> = std::result::Result<T, CouncilError>;

/// Typed orchestration, backend transport, schema validation, and circuit-breaker errors.
#[derive(Debug, Error)]
pub enum CouncilError {
    #[error("no available AI seats (all disabled, missing, or circuit-open)")]
    NoAvailableSeats,

    #[error("council policy violation: {0}")]
    PolicyViolation(String),

    #[error("seat `{seat_id}` authentication expired or missing: {detail}")]
    AuthExpired { seat_id: String, detail: String },

    #[error("seat `{seat_id}` rate-limited (retry after {retry_after_ms}ms): {detail}")]
    RateLimited {
        seat_id: String,
        retry_after_ms: u64,
        detail: String,
    },

    #[error("seat `{seat_id}` circuit breaker open ({remaining_ms}ms remaining)")]
    CircuitOpen { seat_id: String, remaining_ms: u64 },

    #[error("seat `{seat_id}` violated structured output schema: {detail}")]
    SchemaViolation { seat_id: String, detail: String },

    #[error("seat `{seat_id}` command failed (exit {code}): {stderr}")]
    CommandFailed {
        seat_id: String,
        code: i32,
        stderr: String,
    },

    #[error("seat `{seat_id}` timed out after {elapsed_secs}s")]
    Timeout { seat_id: String, elapsed_secs: u64 },

    #[error("deliberation canceled by user")]
    Canceled,

    #[error("sandbox error: {0}")]
    Sandbox(#[from] wingwalk_sandbox::SandboxError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

impl CouncilError {
    /// Returns `(should_trip_breaker, cooldown_ms)` when this error indicates a rate-limit or auth fault.
    #[must_use]
    pub const fn circuit_breaker_cooldown_ms(&self) -> Option<u64> {
        match self {
            Self::RateLimited { retry_after_ms, .. } => Some(*retry_after_ms),
            Self::AuthExpired { .. } => Some(300_000),
            _ => None,
        }
    }
}
