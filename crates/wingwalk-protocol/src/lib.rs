#![forbid(unsafe_code)]

//! Leaf protocol crate (`L0`) for Wingwalk.
//!
//! Zero filesystem I/O, zero networking, zero async runtime, and zero UI dependencies.
//! Defines the versioned wire contract (`PROTOCOL_VERSION = 2`), deterministic risk-tier
//! classification (`T0`–`T3`), approval view models, council/watch schemas, and pure validators.

pub mod council;
pub mod error;
pub mod risk;
pub mod surface;
pub mod validate;
pub mod watch;

/// Wire protocol version negotiated via [`PROTOCOL_HEADER`].
pub const PROTOCOL_VERSION: u32 = 2;

/// HTTP/IPC header carrying the Wingwalk wire protocol version.
pub const PROTOCOL_HEADER: &str = "X-Wingwalk-Protocol";

pub use council::{
    CanonicalProblemId, CouncilProgress, DeliberationMode, MurderboardObjection,
    MurderboardVerdict, RoutingMode, SeatProgressEntry, SeatRunState, SeatStance, Severity,
};
pub use error::{ProtocolError, Result};
pub use risk::{
    ApprovalGateKind, ApprovalViewModel, AuthChallengeInfo, AuthTier, DiffFileSummary,
    RiskClassificationInput, RiskFlag, RiskFlagKind, RiskTier, classify_risk_tier,
};
pub use surface::{SelectionRegion, SurfaceKind, VisualAttachment};
pub use validate::{
    sanitize_effort_override, sanitize_model_override, validate_chrome_extension_origin,
    validate_loopback_origin, validate_rel_repo_path, validate_session_id, validate_ssh_host,
    validate_ssh_user, validate_web_origin,
};
pub use watch::{AnomalyKind, DetectedAnomaly, WatchEvent, WatchEventKind};
