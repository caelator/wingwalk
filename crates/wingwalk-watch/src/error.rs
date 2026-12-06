#![forbid(unsafe_code)]

use thiserror::Error;

/// Crate-local result alias for `wingwalk-watch`.
pub type Result<T> = std::result::Result<T, WatchError>;

/// Typed errors returned by Watch Me causal graph, keyframe budgeting, and canonicalization.
#[derive(Debug, Error)]
pub enum WatchError {
    #[error("invalid watch session identifier: {0}")]
    InvalidSessionId(String),

    #[error("invalid causal span: start_ms ({start_ms}) > end_ms ({end_ms})")]
    InvalidSpan { start_ms: u64, end_ms: u64 },

    #[error("invalid frame timing sample: {0}")]
    InvalidFrameTiming(f32),

    #[error("protocol error: {0}")]
    Protocol(#[from] wingwalk_protocol::ProtocolError),
}
