#![forbid(unsafe_code)]

use thiserror::Error;

/// Errors emitted by `wingwalk-platform` IPC, subprocess supervision, and OS host probes.
#[derive(Debug, Error)]
pub enum PlatformError {
    #[error("WWP2 truncated header ({actual} < 28 bytes)")]
    TruncatedHeader { actual: usize },
    #[error("WWP2 invalid magic: 0x{0:08X}")]
    InvalidMagic(u32),
    #[error("WWP2 unsupported version: {0}")]
    UnsupportedVersion(u16),
    #[error("WWP2 unknown opcode: 0x{0:04X}")]
    UnknownOpcode(u16),
    #[error("WWP2 header CRC32 mismatch (expected 0x{expected:08X}, got 0x{actual:08X})")]
    HeaderCrcMismatch { expected: u32, actual: u32 },
    #[error("WWP2 payload length {actual} exceeds limit {limit}")]
    PayloadTooLarge { actual: usize, limit: usize },
    #[error("WWP2 truncated payload ({actual} < {expected} bytes)")]
    TruncatedPayload { expected: usize, actual: usize },
    #[error("WWP2 payload CRC32 mismatch (expected 0x{expected:08X}, got 0x{actual:08X})")]
    PayloadCrcMismatch { expected: u32, actual: u32 },
    #[error("wingwalk-helper binary not found")]
    HelperNotFound,
    #[error("helper command timed out after {0}s")]
    Timeout(u64),
    #[error("helper command failed (exit {code}): {stderr}")]
    CommandFailed { code: i32, stderr: String },
    #[error("unsupported on this platform: {0}")]
    Unsupported(String),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, PlatformError>;
