#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::fmt;

/// Typed diagnostic/objection/event severity.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    #[default]
    Info,
    Warn,
    Critical,
}

impl Severity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Critical => "critical",
        }
    }
}

/// Validated canonical problem / session identifier.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct CanonicalProblemId(String);

impl<'de> Deserialize<'de> for CanonicalProblemId {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

impl CanonicalProblemId {
    pub(crate) fn new_unchecked(raw: String) -> Self {
        Self(raw)
    }

    /// Parses and validates a canonical problem ID via [`crate::validate::validate_session_id`].
    pub fn parse(raw: &str) -> crate::Result<Self> {
        crate::validate::validate_session_id(raw)
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub fn into_string(self) -> String {
        self.0
    }
}

impl AsRef<str> for CanonicalProblemId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for CanonicalProblemId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Controls how callout explanations and repair plans are routed across AI seats.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoutingMode {
    #[default]
    AutoTiered,
    SingleRandomNoRepeat,
    CouncilAll,
    PinnedSeat(String),
}

/// Multi-agent deliberation protocol selectable in config or live in the UI.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliberationMode {
    #[default]
    Parallel,
    Collaborate,
    Murderboard,
}

impl DeliberationMode {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Parallel => "Parallel",
            Self::Collaborate => "Collaborate",
            Self::Murderboard => "Murderboard",
        }
    }

    #[must_use]
    pub const fn min_seats(self) -> usize {
        match self {
            Self::Parallel => 1,
            Self::Collaborate => 2,
            Self::Murderboard => 3,
        }
    }
}

/// Panelist verdict emitted during Round 2 of a Murderboard cross-examination.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MurderboardVerdict {
    Approve,
    Amend,
    #[default]
    Kill,
}

/// Explicit per-seat stance surfaced by Dissent-First Council UIs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SeatStance {
    #[default]
    Support,
    Amend,
    Block,
    Abstain,
}

/// Typed live liveness state for one seat during a deliberation round.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SeatRunState {
    #[default]
    Queued,
    Running,
    IdleWarn,
    Completed,
    Failed,
    Canceled,
}

/// Structured adversarial finding returned by a Murderboard panelist.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MurderboardObjection {
    pub office: String,
    pub seat_id: String,
    pub severity: Severity,
    pub summary: String,
    #[serde(default)]
    pub counterexample: String,
    #[serde(default)]
    pub verdict: MurderboardVerdict,
}

/// Live streaming status entry for one AI seat in a deliberation round.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SeatProgressEntry {
    pub seat_id: String,
    pub office: String,
    pub adapter: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    pub round: u8,
    pub state: SeatRunState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stance: Option<SeatStance>,
    pub started_at_ms: u64,
    pub last_activity_ms: u64,
    pub bytes_received: usize,
    pub last_note: String,
}

/// Live council deliberation progress broadcast over SSE/WS and rendered in Studio/UI.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CouncilProgress {
    pub session_id: CanonicalProblemId,
    pub deliberation: DeliberationMode,
    pub round: u8,
    pub total_rounds: u8,
    pub seats: Vec<SeatProgressEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_warning: Option<String>,
    pub checkpoint_ready: bool,
}
