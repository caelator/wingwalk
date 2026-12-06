#![forbid(unsafe_code)]

//! Core foundation crate (`L0`) for Wingwalk.
//!
//! Provides:
//! - Audited cryptography (`sha2`, `hmac`, `hkdf`, `subtle`, `zeroize`, `OsRng`) in [`crypto`].
//! - Wall & monotonic session clocks ([`clock::Clock`], [`clock::SystemClock`], [`clock::MockClock`],
//!   [`clock::SessionClock`]).
//! - Pure declarative configuration DTOs ([`config::WingwalkConfig`]) with ZERO dependency on
//!   `webauthn`, `council`, `repair`, or UI crates.
//! - Lossless v1 → v2 configuration and key-store migration ([`migrate`]).

pub mod clock;
pub mod config;
pub mod crypto;
pub mod error;
pub mod migrate;

pub use clock::{Clock, MockClock, SessionClock, SystemClock, now_ms};
pub use config::{
    BridgeConfig, BubbleConfig, CONFIG_SCHEMA_VERSION, CliAdapterKind, CoreConfig, CouncilConfig,
    DockCorner, RemoteShortcut, RepairConfig, SandboxTargetConfig, SeatConfigEntry, SiteTarget,
    SshTargetConfig, StackPreset, StreamedTargetConfig, TargetKind, UserVerificationPolicy,
    VoiceConfig, WatchConfig, WebAuthnConfig, WebAuthnMode, WingwalkConfig, detect_stack,
    stack_defaults,
};
pub use crypto::{
    SecretBytes, ct_eq, hkdf_sha256, hmac_sha256, hmac_sha256_hex, random_bytes, random_hex,
    sha256, sha256_hex, to_hex,
};
pub use error::{CoreError, Result};
pub use migrate::{
    MigrationReport, migrate_v1_config_dir, migrate_v1_keys_toml, migrate_v1_wingwalk_toml,
};
