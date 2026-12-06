#![forbid(unsafe_code)]

use thiserror::Error;

/// Errors emitted by `wingwalk-transports`.
#[derive(Debug, Error)]
pub enum TransportError {
    #[error("SSH policy violation: {0}")]
    SshPolicy(String),
    #[error("SSH host key pin mismatch for {host}: expected `{expected}`, observed `{observed}`")]
    HostKeyPinMismatch {
        host: String,
        expected: String,
        observed: String,
    },
    #[error("invalid tmux target: {0}")]
    InvalidTmuxTarget(String),
    #[error("invalid HTTP endpoint URL: {0}")]
    InvalidUrl(String),
    #[error("protocol validation error: {0}")]
    Protocol(#[from] wingwalk_protocol::ProtocolError),
    #[error("media error: {0}")]
    Media(#[from] wingwalk_media::MediaError),
    #[error("platform error: {0}")]
    Platform(#[from] wingwalk_platform::PlatformError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, TransportError>;
