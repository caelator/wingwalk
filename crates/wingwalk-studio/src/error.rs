#![forbid(unsafe_code)]

use thiserror::Error;

/// Errors produced by `wingwalk-studio`.
#[derive(Debug, Error)]
pub enum StudioError {
    #[error("actor channel closed")]
    ActorClosed,

    #[error("invalid profile or configuration: {0}")]
    InvalidProfile(String),

    #[error("forbidden studio operation: {0}")]
    Forbidden(String),

    #[error("repair error: {0}")]
    Repair(#[from] wingwalk_repair::RepairError),

    #[error("bridge error: {0}")]
    Bridge(#[from] wingwalk_bridge::BridgeError),

    #[error("watch error: {0}")]
    Watch(#[from] wingwalk_watch::WatchError),

    #[error("platform error: {0}")]
    Platform(#[from] wingwalk_platform::PlatformError),

    #[error("transport error: {0}")]
    Transport(#[from] wingwalk_transports::TransportError),

    #[error("protocol error: {0}")]
    Protocol(#[from] wingwalk_protocol::ProtocolError),

    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
}

/// Convenience result alias for `wingwalk-studio`.
pub type Result<T> = std::result::Result<T, StudioError>;
