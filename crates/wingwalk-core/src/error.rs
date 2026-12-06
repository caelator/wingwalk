#![forbid(unsafe_code)]

use thiserror::Error;

/// Core domain, crypto, configuration, and migration errors.
#[derive(Debug, Error)]
pub enum CoreError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("configuration error: {0}")]
    Config(String),

    #[error("migration error: {0}")]
    Migration(String),

    #[error("cryptographic error: {0}")]
    Crypto(String),

    #[error("protocol validation error: {0}")]
    Protocol(#[from] wingwalk_protocol::ProtocolError),

    #[error("TOML serialization error: {0}")]
    TomlSer(#[from] toml::ser::Error),

    #[error("TOML deserialization error: {0}")]
    TomlDe(#[from] toml::de::Error),
}

/// Crate result alias for `wingwalk-core`.
pub type Result<T> = std::result::Result<T, CoreError>;
