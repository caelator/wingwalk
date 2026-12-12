//! Immutable view-model snapshot types, emitted UI commands, and pure safety-gate predicates.

use wingwalk_protocol::council::{
    CanonicalProblemId, CouncilProgress, DeliberationMode, MurderboardObjection, SeatStance,
};
use wingwalk_protocol::risk::{ApprovalGateKind, ApprovalViewModel, RiskTier};
use wingwalk_protocol::surface::{SelectionRegion, SurfaceKind};
use wingwalk_tokens::ThemeKind;

/// Execution isolation mode surfaced in the always-visible Safety Bar.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum ExecutionMode {
    Sim,
    #[default]
    ReadOnly,
    Worktree,
    Live,
}

impl ExecutionMode {
    #[must_use]
    pub const fn badge_label(self) -> &'static str {
        match self {
            Self::Sim => "SIM",
            Self::ReadOnly => "READ-ONLY",
            Self::Worktree => "WORKTREE",
            Self::Live => "LIVE",
        }
    }
}

/// Active target and isolation metadata shown in the 4-slot Safety Bar.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SafetyChromeState {
    pub target_label: String,
    pub surface_kind: SurfaceKind,
    pub execution_mode: ExecutionMode,
    pub remote_host: Option<String>,
}

impl Default for SafetyChromeState {
    fn default() -> Self {
        Self {
            target_label: "Local Workspace".to_owned(),
            surface_kind: SurfaceKind::LocalDesktop,
            execution_mode: ExecutionMode::ReadOnly,
            remote_host: None,
        }
    }
}

/// Live Watch Me & microphone sensor telemetry rendered in Slot 4 of the Safety Bar.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WatchSensorState {
    pub mic_live: bool,
    pub mic_muted: bool,
    pub watch_live: bool,
    pub elapsed_secs: u32,
    pub frames_captured: u32,
}

impl WatchSensorState {
    #[must_use]
    pub const fn any_active(&self) -> bool {
        self.mic_live || self.watch_live
    }
}

/// Concise per-seat deliberation note rendered inside the Dissent-First Council drawer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeatNoteView {
    pub seat_id: String,
    pub office: String,
    pub stance: SeatStance,
    pub summary: String,
}

/// Immutable view model for the Dissent-First Council callout/drawer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CouncilViewState {
    pub canonical_id: CanonicalProblemId,
    pub headline: String,
    pub deliberation: DeliberationMode,
    pub progress: Option<CouncilProgress>,
    pub synthesis_summary: String,
    pub seat_notes: Vec<SeatNoteView>,
    pub murderboard_blocked: bool,
    pub murderboard_objections: Vec<MurderboardObjection>,
    pub questions_for_user: Vec<String>,
    pub can_stage_fix: bool,
    pub murderboard_override_ack: bool,
    pub question_reply_draft: String,
    pub seat_notes_expanded: bool,
}

/// User-entered friction-gate state bound cryptographically to a single `ApprovalViewModel::patch_sha256`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ApprovalGateInput {
    pub bound_patch_sha256: String,
    pub t2_warning_ack: bool,
    pub t3_typed_phrase: String,
    pub murderboard_override_ack: bool,
}

impl ApprovalGateInput {
    /// Creates a fresh [`ApprovalGateInput`] bound to `patch_sha256`.
    #[must_use]
    pub fn for_patch(patch_sha256: impl Into<String>) -> Self {
        Self {
            bound_patch_sha256: patch_sha256.into(),
            ..Default::default()
        }
    }
}

/// Immutable Select-Area marquee interaction state.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct MarqueeState {
    pub active: bool,
    pub drag_origin_pt: Option<[f32; 2]>,
    pub drag_current_pt: Option<[f32; 2]>,
}

/// Complete immutable snapshot consumed by [`crate::render`].
#[derive(Clone, Debug, Default, PartialEq)]
pub struct WingwalkUiState {
    pub theme: ThemeKind,
    pub reduced_motion: bool,
    pub safety: SafetyChromeState,
    pub watch: WatchSensorState,
    pub council: Option<CouncilViewState>,
    pub approval: Option<ApprovalViewModel>,
    pub approval_gate: ApprovalGateInput,
    pub marquee: MarqueeState,
}

/// Pure commands emitted by [`crate::render`] for host/core dispatch.
#[derive(Clone, Debug, PartialEq)]
pub enum WingwalkUiCommand {
    ToggleSelectArea,
    CancelSelection,
    ToggleMicMute,
    StopAndReviewWatch,
    PanicDiscardWatch,
    MarqueeDragStarted([f32; 2]),
    MarqueeDragMoved([f32; 2]),
    CompleteSelection(SelectionRegion),
    SetCouncilSeatNotesExpanded(bool),
    SetCouncilMurderboardOverrideAck(bool),
    SetQuestionReplyDraft(String),
    SubmitUserQuestionReply {
        canonical_id: CanonicalProblemId,
        answer: String,
    },
    ExtendCouncilWait(CanonicalProblemId),
    ProceedWithoutStalled(CanonicalProblemId),
    CancelCouncil(CanonicalProblemId),
    StageFix {
        canonical_id: CanonicalProblemId,
        murderboard_override_ack: bool,
    },
    SetApprovalT2WarningAck(bool),
    SetApprovalT3Phrase(String),
    SetApprovalMurderboardOverrideAck(bool),
    ApproveDiff {
        canonical_id: CanonicalProblemId,
        patch_sha256: String,
        risk_tier: RiskTier,
        typed_confirmation: Option<String>,
    },
    RejectDiff(CanonicalProblemId),
    RevertPatch(CanonicalProblemId),
    SetTheme(ThemeKind),
}

/// Returns `true` when approving requires an explicit typed confirmation phrase (`T3` or Murderboard block).
#[must_use]
pub const fn requires_typed_phrase(vm: &ApprovalViewModel) -> bool {
    vm.risk_tier.requires_typed_confirmation() || vm.murderboard_blocked
}

/// Deterministic confirmation phrase required to unlock `T3` or Murderboard-blocked approval.
#[must_use]
pub fn required_t3_phrase(vm: &ApprovalViewModel) -> String {
    if vm.murderboard_blocked {
        format!("OVERRIDE {}", vm.canonical_id.as_str())
    } else {
        format!("APPLY {}", vm.canonical_id.as_str())
    }
}

/// Returns `true` iff the Council `Stage Fix` CTA is permitted to unlock.
#[must_use]
pub const fn can_stage_council_fix(council: &CouncilViewState) -> bool {
    council.can_stage_fix && (!council.murderboard_blocked || council.murderboard_override_ack)
}

/// Returns `true` iff the Approval card `Approve` / `Revert` CTA is permitted to unlock under
/// `T0`–`T3`, Murderboard, and `patch_sha256` binding safety invariants.
#[must_use]
pub fn can_approve_patch(vm: &ApprovalViewModel, gate: &ApprovalGateInput) -> bool {
    if vm.risk_tier == RiskTier::T0ReadOnly || vm.required_gate == ApprovalGateKind::None {
        return false;
    }
    // Fail closed if the active patch changed out from under previously entered acks/phrases!
    if vm.patch_sha256.is_empty() || gate.bound_patch_sha256 != vm.patch_sha256 {
        return false;
    }
    if vm.murderboard_blocked && !gate.murderboard_override_ack {
        return false;
    }
    if requires_typed_phrase(vm) && gate.t3_typed_phrase.trim() != required_t3_phrase(vm) {
        return false;
    }
    match vm.risk_tier {
        RiskTier::T0ReadOnly => false,
        RiskTier::T1LocalSource => true,
        RiskTier::T2HighImpact | RiskTier::T3CriticalBlastRadius => gate.t2_warning_ack,
    }
}

impl WingwalkUiState {
    /// Applies UI-local draft/marquee state transitions, returning `true` if handled locally.
    pub fn apply_local_command(&mut self, cmd: &WingwalkUiCommand) -> bool {
        match cmd {
            WingwalkUiCommand::ToggleSelectArea => {
                self.marquee = MarqueeState {
                    active: !self.marquee.active,
                    ..Default::default()
                };
            }
            WingwalkUiCommand::CancelSelection => self.marquee = MarqueeState::default(),
            WingwalkUiCommand::MarqueeDragStarted(pt) => {
                self.marquee.drag_origin_pt = Some(*pt);
                self.marquee.drag_current_pt = Some(*pt);
            }
            WingwalkUiCommand::MarqueeDragMoved(pt) => self.marquee.drag_current_pt = Some(*pt),
            WingwalkUiCommand::CompleteSelection(_) => {
                self.marquee = MarqueeState::default();
                return false;
            }
            WingwalkUiCommand::SetCouncilSeatNotesExpanded(v) => {
                if let Some(c) = &mut self.council {
                    c.seat_notes_expanded = *v;
                }
            }
            WingwalkUiCommand::SetCouncilMurderboardOverrideAck(v) => {
                if let Some(c) = &mut self.council {
                    c.murderboard_override_ack = *v;
                }
            }
            WingwalkUiCommand::SetQuestionReplyDraft(s) => {
                if let Some(c) = &mut self.council {
                    c.question_reply_draft.clone_from(s);
                }
            }
            WingwalkUiCommand::SetApprovalT2WarningAck(v) => {
                self.rebind_approval_gate_to_active();
                self.approval_gate.t2_warning_ack = *v;
            }
            WingwalkUiCommand::SetApprovalT3Phrase(s) => {
                self.rebind_approval_gate_to_active();
                self.approval_gate.t3_typed_phrase.clone_from(s);
            }
            WingwalkUiCommand::SetApprovalMurderboardOverrideAck(v) => {
                self.rebind_approval_gate_to_active();
                self.approval_gate.murderboard_override_ack = *v;
            }
            WingwalkUiCommand::SetTheme(theme) => self.theme = *theme,
            _ => return false,
        }
        true
    }

    fn rebind_approval_gate_to_active(&mut self) {
        let active_sha = self
            .approval
            .as_ref()
            .map(|vm| vm.patch_sha256.as_str())
            .unwrap_or("");
        if self.approval_gate.bound_patch_sha256 != active_sha {
            self.approval_gate = ApprovalGateInput::for_patch(active_sha);
        }
    }
}
