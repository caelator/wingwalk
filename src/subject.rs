use crate::vision::VisualAttachment;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Describes the UI widget, metric, alert, or boxed screen region the user clicked inside the app.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CalloutSubject {
    /// Stable identifier for this UI surface (before canonical problem deduplication).
    pub element_id: String,
    /// Short human-readable title shown in the callout header.
    pub title: String,
    /// Subsystem or panel category (e.g. `"Telemetry"`, `"Navigation"`, `"Visual Selection"`).
    pub category: String,
    /// Current rendered value or alert summary visible on screen.
    pub current_value: String,
    /// Optional developer/source hint (e.g. file/module or invariant description).
    pub ui_hint: String,
    /// Marks warnings/errors so `AutoTiered` routing escalates to the full multi-AI council.
    pub is_warning_or_error: bool,
    /// Optional 2x Retina visual capture (`crop_png_path` + `annotated_full_png_path`) from Select Area.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub visual: Option<VisualAttachment>,
}

impl CalloutSubject {
    /// Creates an informational callout subject (normal `?` badge).
    #[must_use]
    pub fn info(
        element_id: impl Into<String>,
        title: impl Into<String>,
        category: impl Into<String>,
        current_value: impl Into<String>,
        ui_hint: impl Into<String>,
    ) -> Self {
        Self {
            element_id: element_id.into(),
            title: title.into(),
            category: category.into(),
            current_value: current_value.into(),
            ui_hint: ui_hint.into(),
            is_warning_or_error: false,
            visual: None,
        }
    }

    /// Creates a warning/error callout subject (`Explain & Fix` action).
    #[must_use]
    pub fn alert(
        element_id: impl Into<String>,
        title: impl Into<String>,
        category: impl Into<String>,
        current_value: impl Into<String>,
        ui_hint: impl Into<String>,
    ) -> Self {
        Self {
            element_id: element_id.into(),
            title: title.into(),
            category: category.into(),
            current_value: current_value.into(),
            ui_hint: ui_hint.into(),
            is_warning_or_error: true,
            visual: None,
        }
    }

    /// Creates a visual region callout from a Select-Area box capture (`crop` + annotated full PNG).
    ///
    /// Automatically marks `is_warning_or_error = true` so `AutoTiered` convenes the full council.
    #[must_use]
    pub fn visual_region(
        element_id: impl Into<String>,
        title: impl Into<String>,
        user_description: impl Into<String>,
        attachment: VisualAttachment,
    ) -> Self {
        let desc = user_description.into();
        let region_summary = attachment.region_summary.clone();
        Self {
            element_id: element_id.into(),
            title: title.into(),
            category: "Visual Selection".to_owned(),
            current_value: region_summary,
            ui_hint: desc,
            is_warning_or_error: true,
            visual: Some(attachment),
        }
    }
}

/// Maps multiple UI surfaces pointing at the same underlying issue onto one canonical problem ID.
///
/// This prevents spawning duplicate council deliberations or conflicting self-repair jobs when a
/// user clicks both a header alert banner and a detail-panel card for the same incident.
pub trait ProblemCanonicalizer: Send + Sync {
    /// Returns a canonical [`CalloutSubject`] whose `element_id` uniquely keys the shared session.
    fn canonicalize(&self, subject: CalloutSubject) -> CalloutSubject;
}

/// Default canonicalizer that preserves `element_id` as-is.
#[derive(Clone, Debug, Default)]
pub struct DefaultCanonicalizer;

impl ProblemCanonicalizer for DefaultCanonicalizer {
    fn canonicalize(&self, subject: CalloutSubject) -> CalloutSubject {
        subject
    }
}

/// Rule-based canonicalizer mapping matching substrings in `element_id`, `title`, or `current_value`
/// onto shared canonical problem keys.
#[derive(Clone, Debug, Default)]
pub struct RuleCanonicalizer {
    rules: Vec<(Vec<String>, String)>,
}

impl RuleCanonicalizer {
    /// Creates an empty [`RuleCanonicalizer`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a canonical problem ID for any alert matching any of `needles` (case-insensitive).
    #[must_use]
    pub fn with_rule<I, S>(mut self, needles: I, canonical_id: impl Into<String>) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.rules.push((
            needles
                .into_iter()
                .map(|s| s.into().to_ascii_lowercase())
                .collect(),
            canonical_id.into(),
        ));
        self
    }
}

impl ProblemCanonicalizer for RuleCanonicalizer {
    fn canonicalize(&self, mut subject: CalloutSubject) -> CalloutSubject {
        if !subject.is_warning_or_error {
            return subject;
        }
        let id_lc = subject.element_id.to_ascii_lowercase();
        let title_lc = subject.title.to_ascii_lowercase();
        let val_lc = subject.current_value.to_ascii_lowercase();

        for (needles, canonical_id) in &self.rules {
            if needles
                .iter()
                .any(|n| id_lc.contains(n) || title_lc.contains(n) || val_lc.contains(n))
            {
                subject.element_id = canonical_id.clone();
                return subject;
            }
        }
        subject
    }
}

/// Controls how callout explanations and repair plans are routed across AI seats.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoutingMode {
    /// Normal `?` queries go to 1 random non-repeating seat; warnings, errors, and repairs convene
    /// all available council seats in parallel.
    #[default]
    AutoTiered,
    /// Always routes to 1 random seat, strictly excluding the previously used seat.
    SingleRandomNoRepeat,
    /// Always convenes all available seats in parallel using `D_n` office derangement rotation.
    CouncilAll,
    /// Pins execution to a specific seat ID (with fallback only if that seat is unavailable).
    PinnedSeat(String),
}

impl RoutingMode {
    /// Human-readable label suitable for UI selectors.
    #[must_use]
    pub fn label(&self) -> String {
        match self {
            Self::AutoTiered => "Auto · 1 Seat (?) / Full Council (Alerts & Fixes)".to_owned(),
            Self::SingleRandomNoRepeat => "Pool · 1 Random Seat (No-Repeat)".to_owned(),
            Self::CouncilAll => "Council · All Seats in Parallel (D_n Rotation)".to_owned(),
            Self::PinnedSeat(id) => format!("Pinned · {id}"),
        }
    }
}

/// Individual seat contribution inside a multi-seat council deliberation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SeatOpinion {
    /// Chartered office (`"Physicist"`, `"Jurist"`, `"Verifier"`, or `"Single"`).
    pub office: String,
    /// Canonical seat identifier.
    pub seat_id: String,
    /// Adapter name (`"claude"`, `"codex"`, `"gemini"`, `"agy"`, or `"sim"`).
    pub adapter: String,
    /// Concise summary contributed by this seat.
    pub summary: String,
    /// Wall-clock latency for this seat in milliseconds.
    pub elapsed_ms: u64,
}

/// Structured diagnosis produced by an explain request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Diagnosis {
    /// Crisp one-line summary of the finding.
    pub headline: String,
    /// Plain-English explanation of what is happening and why.
    pub what_happened: String,
    /// Severity assessment (`"info"`, `"warn"`, `"critical"`).
    pub severity: String,
    /// Whether this finding has an actionable source-code fix.
    pub can_fix: bool,
    /// Short title of the proposed fix.
    pub fix_title: String,
    /// Step-by-step description of the proposed patch & verification plan.
    pub fix_plan: String,
    /// Whether applying the fix requires rebuilding and relaunching the app binary.
    pub requires_relaunch: bool,
    /// Optional clarifying question for the user before repairing.
    pub question_for_user: String,
    /// Human-readable summary of which seats/offices deliberated.
    pub seat_summary: String,
    /// Exact model/seat identifiers that participated.
    pub models_used: Vec<String>,
    /// Individual opinions when multiple seats deliberated.
    pub seat_notes: Vec<SeatOpinion>,
}

/// Request sent to a [`crate::council::CouncilBackend`] to explain a [`CalloutSubject`].
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExplainRequest {
    pub subject: CalloutSubject,
    pub routing: RoutingMode,
    pub user_prompt: Option<String>,
    pub prior_turns: Vec<(String, String)>,
    pub app_context: Value,
    pub exclude_seat_id: Option<String>,
}

/// Lifecycle phase of an in-app self-repair job.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RepairPhase {
    #[default]
    Idle,
    DeliberatingFixPlan,
    PatchingSource,
    TestingAndBuilding,
    SigningAndInstalling,
    Relaunching,
    Completed,
    Failed,
}

impl RepairPhase {
    /// Whether this phase represents an active, still-running job.
    #[must_use]
    pub const fn is_active(self) -> bool {
        matches!(
            self,
            Self::DeliberatingFixPlan
                | Self::PatchingSource
                | Self::TestingAndBuilding
                | Self::SigningAndInstalling
                | Self::Relaunching
        )
    }
}

/// Live status snapshot of an in-flight or completed self-repair job.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RepairProgress {
    pub phase: RepairPhase,
    pub status_line: String,
    pub models_used: Vec<String>,
    pub started_at_ms: u64,
    pub summary: Option<String>,
    pub files_modified: Vec<String>,
    pub verification_note: Option<String>,
    pub relaunch_scheduled: bool,
    pub error: Option<String>,
}
