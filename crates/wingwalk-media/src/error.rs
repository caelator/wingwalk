#![forbid(unsafe_code)]

use thiserror::Error;

/// Errors emitted by `wingwalk-media` surface, audio, and replay pipelines.
#[derive(Debug, Error)]
pub enum MediaError {
    #[error(
        "invalid frame dimensions: {width}x{height} (expected {expected_bytes} bytes, got {actual_bytes})"
    )]
    InvalidFrameBuffer {
        width: u32,
        height: u32,
        expected_bytes: usize,
        actual_bytes: usize,
    },
    #[error("frame payload exceeds maximum limit ({actual} > {limit} bytes)")]
    FrameTooLarge { actual: usize, limit: usize },
    #[error("invalid audio configuration: {0}")]
    InvalidAudioConfig(String),
    #[error("surface unavailable: {0}")]
    SurfaceUnavailable(String),
    #[error("policy violation: {0}")]
    PolicyViolation(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("image error: {0}")]
    Image(#[from] image::ImageError),
}

pub type Result<T> = std::result::Result<T, MediaError>;
