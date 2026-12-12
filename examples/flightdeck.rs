#![forbid(unsafe_code)]

//! Interactive FlightDeck Telemetry demo wired directly to the lean v2 [`wingwalk::WingwalkPlugin`].
//!
//! Showcases:
//! - The planted Barometric Altitude unit-mismatch bug (`33,000 ft * 3.28 = 108,240 ft`)
//! - Always-visible 4-slot Safety/Mode/Target/Sensor bar (`Watch Me` / `Mic` / `Stop & Review` / `Panic Discard`)
//! - Interactive `Select Area` marquee (`Cmd/Ctrl+Shift+S`, `Esc` cancel)
//! - Dissent-First Council drawer (`seat_notes`, `murderboard_objections` + counterexample, `questions_for_user`)
//! - Risk-Tiered `T0`–`T3` Approval cockpit powered by the real Myers unified diff engine (`wingwalk::repair::compute_patch_bundle`)

use eframe::egui;
use wingwalk::WingwalkPlugin;
use wingwalk::core::crypto::sha256_hex;
use wingwalk::egui::theme::{apply_theme, card_frame, draw_badge, styled_button, text};
use wingwalk::egui::{
    ApprovalGateInput, CouncilViewState, ExecutionMode, SafetyChromeState, SeatNoteView,
    WatchSensorState, WingwalkUiCommand, WingwalkUiState,
};
use wingwalk::protocol::PROTOCOL_VERSION;
use wingwalk::protocol::council::{
    CanonicalProblemId, CouncilProgress, DeliberationMode, MurderboardObjection,
    MurderboardVerdict, SeatProgressEntry, SeatRunState, SeatStance, Severity,
};
use wingwalk::protocol::risk::{ApprovalGateKind, ApprovalViewModel, AuthTier, RiskTier};
use wingwalk::protocol::surface::SurfaceKind;
use wingwalk::repair::{DiffClassificationContext, FileDiffInput, compute_patch_bundle};
use wingwalk::tokens::{BadgeTokens, RADII, SPACING, TYPOGRAPHY, ThemeKind};

const BUGGY_BARO_SOURCE: &str = "\
/// Converts incoming ARINC-429 barometric bus altitude for display.
pub fn convert_baro_altitude_ft(sensor_bus_altitude_ft: f64) -> f64 {
    // BUG: bus already delivers calibrated feet; multiplying by 3.28 inflates FL330 -> 108,240 ft.
    sensor_bus_altitude_ft * 3.28
}
";

const FIXED_BARO_SOURCE: &str = "\
/// Converts incoming ARINC-429 barometric bus altitude for display.
pub fn convert_baro_altitude_ft(sensor_bus_altitude_ft: f64) -> f64 {
    // ARINC-429 Label 204 already arrives in calibrated feet.
    sensor_bus_altitude_ft
}
";

/// Planted unit-conversion bug: `sensor_bus_altitude_ft` already arrives in calibrated feet.
#[must_use]
fn convert_baro_altitude_ft(sensor_bus_altitude_ft: f64, fix_applied: bool) -> f64 {
    if fix_applied {
        sensor_bus_altitude_ft
    } else {
        sensor_bus_altitude_ft * 3.28
    }
}

#[must_use]
fn format_feet(ft: f64) -> String {
    let rounded = if ft.is_finite() {
        ft.round().clamp(i64::MIN as f64, i64::MAX as f64) as i64
    } else {
        0
    };
    let sign = if rounded < 0 { "-" } else { "" };
    let digits = rounded.unsigned_abs().to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3 + 4);
    for (idx, ch) in digits.chars().enumerate() {
        let rem = digits.len() - idx;
        if idx > 0 && rem.is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    format!("{sign}{out} ft")
}

fn demo_problem_id() -> CanonicalProblemId {
    CanonicalProblemId::parse("flightdeck-baro-unit-mismatch").expect("valid problem id")
}

fn build_demo_council(murderboard_blocked: bool) -> CouncilViewState {
    let cid = demo_problem_id();
    CouncilViewState {
        canonical_id: cid.clone(),
        headline: "Barometric Altitude inflated 3.28x (FL330 reads 108,240 ft)".to_owned(),
        deliberation: DeliberationMode::Murderboard,
        progress: Some(CouncilProgress {
            session_id: cid,
            deliberation: DeliberationMode::Murderboard,
            round: 2,
            total_rounds: 2,
            seats: vec![
                SeatProgressEntry {
                    seat_id: "seat-physicist".to_owned(),
                    office: "Physicist".to_owned(),
                    adapter: "sim-council".to_owned(),
                    model: Some("flightdeck-sim".to_owned()),
                    round: 2,
                    state: SeatRunState::Completed,
                    stance: Some(SeatStance::Support),
                    started_at_ms: 0,
                    last_activity_ms: 420,
                    bytes_received: 512,
                    last_note: "ARINC-429 bus emits feet; remove * 3.28 factor.".to_owned(),
                },
                SeatProgressEntry {
                    seat_id: "seat-jurist".to_owned(),
                    office: "Jurist".to_owned(),
                    adapter: "sim-council".to_owned(),
                    model: Some("flightdeck-sim".to_owned()),
                    round: 2,
                    state: SeatRunState::Completed,
                    stance: Some(SeatStance::Amend),
                    started_at_ms: 0,
                    last_activity_ms: 510,
                    bytes_received: 384,
                    last_note: "Require regression assertion at FL330 (33,000 ft).".to_owned(),
                },
                SeatProgressEntry {
                    seat_id: "seat-verifier".to_owned(),
                    office: "Verifier".to_owned(),
                    adapter: "sim-council".to_owned(),
                    model: Some("flightdeck-sim".to_owned()),
                    round: 2,
                    state: SeatRunState::Completed,
                    stance: Some(if murderboard_blocked {
                        SeatStance::Block
                    } else {
                        SeatStance::Support
                    }),
                    started_at_ms: 0,
                    last_activity_ms: 615,
                    bytes_received: 640,
                    last_note: "Confirm metric-altimeter fallback is not used on Label 204."
                        .to_owned(),
                },
            ],
            idle_warning: None,
            checkpoint_ready: true,
        }),
        synthesis_summary:
            "All three seats agree `convert_baro_altitude_ft` double-converts calibrated feet by 3.28."
                .to_owned(),
        seat_notes: vec![
            SeatNoteView {
                seat_id: "seat-physicist".to_owned(),
                office: "Physicist".to_owned(),
                stance: SeatStance::Support,
                summary: "108,240 / 33,000 = 3.2800 exact m->ft factor applied to feet.".to_owned(),
            },
            SeatNoteView {
                seat_id: "seat-jurist".to_owned(),
                office: "Jurist".to_owned(),
                stance: SeatStance::Amend,
                summary: "Pin unit invariants in doc comment and keep worktree-isolated diff."
                    .to_owned(),
            },
            SeatNoteView {
                seat_id: "seat-verifier".to_owned(),
                office: "Verifier".to_owned(),
                stance: if murderboard_blocked {
                    SeatStance::Block
                } else {
                    SeatStance::Support
                },
                summary: "Check whether metric legacy airframes ever emit meters on Label 204."
                    .to_owned(),
            },
        ],
        murderboard_blocked,
        murderboard_objections: vec![MurderboardObjection {
            office: "Verifier".to_owned(),
            seat_id: "seat-verifier".to_owned(),
            severity: Severity::Critical,
            summary: "Removing * 3.28 without confirming bus units would under-read metric sensors."
                .to_owned(),
            counterexample: "Metric bus 10,058 m -> 10,058 ft instead of FL330 (33,000 ft)"
                .to_owned(),
            verdict: if murderboard_blocked {
                MurderboardVerdict::Kill
            } else {
                MurderboardVerdict::Amend
            },
        }],
        questions_for_user: vec![
            "Confirm ARINC-429 Label 204 bus input is always calibrated feet?".to_owned(),
        ],
        can_stage_fix: true,
        murderboard_override_ack: false,
        question_reply_draft: String::new(),
        seat_notes_expanded: true,
    }
}

fn build_demo_approval(
    risk_tier: RiskTier,
    gate_kind: ApprovalGateKind,
    murderboard_blocked: bool,
) -> ApprovalViewModel {
    let diff_ctx = DiffClassificationContext {
        gate_kind,
        murderboard_blocked,
        will_execute_commands: matches!(
            risk_tier,
            RiskTier::T2HighImpact | RiskTier::T3CriticalBlastRadius
        ),
        worktree_verify_passed: Some(true),
        isolated_worktree: true,
        ..Default::default()
    };
    let bundle = compute_patch_bundle(
        &[FileDiffInput {
            path: "examples/flightdeck.rs",
            old_text: Some(BUGGY_BARO_SOURCE),
            new_text: Some(FIXED_BARO_SOURCE),
        }],
        &diff_ctx,
    );
    let cid = demo_problem_id();
    let effective_tier = risk_tier.max(bundle.risk_tier);
    let auth_tier = if effective_tier.requires_hardware_key() {
        AuthTier::HardwareKeyStrict
    } else {
        AuthTier::PlatformPasskey
    };
    let objections = if murderboard_blocked {
        build_demo_council(true).murderboard_objections
    } else {
        Vec::new()
    };
    let questions = if murderboard_blocked {
        build_demo_council(true).questions_for_user
    } else {
        Vec::new()
    };

    let patch_sha256 = sha256_hex(bundle.preview_diff.as_bytes());
    ApprovalViewModel {
        protocol_version: PROTOCOL_VERSION,
        session_id: cid.clone(),
        canonical_id: cid,
        required_gate: gate_kind,
        risk_tier: effective_tier,
        auth_tier,
        patch_sha256,
        headline: "Fix Barometric Altitude 3.28x unit-conversion bug".to_owned(),
        summary:
            "Removes redundant meter-to-foot multiplication on ARINC-429 Label 204 feet input."
                .to_owned(),
        workspace_path: "examples/flightdeck.rs (isolated worktree)".to_owned(),
        files: bundle.files,
        risk_flags: bundle.risk_flags,
        murderboard_blocked,
        murderboard_objections: objections,
        questions_for_user: questions,
        commands_to_run: vec!["cargo check --example flightdeck --all-features".to_owned()],
        diff_text: Some(bundle.preview_diff),
        diff_truncated: bundle.diff_truncated,
        worktree_verify_passed: Some(true),
        isolated_worktree: true,
    }
}

struct FlightDeckApp {
    plugin: WingwalkPlugin,
    fix_applied: bool,
    status_log: String,
    last_theme: Option<(ThemeKind, bool)>,
}

impl FlightDeckApp {
    fn new() -> Self {
        let state = WingwalkUiState {
            theme: ThemeKind::Dark,
            reduced_motion: false,
            safety: SafetyChromeState {
                target_label: "FlightDeck Telemetry".to_owned(),
                surface_kind: SurfaceKind::LocalDesktop,
                execution_mode: ExecutionMode::Worktree,
                remote_host: None,
            },
            watch: WatchSensorState::default(),
            council: Some(build_demo_council(true)),
            approval: None,
            approval_gate: ApprovalGateInput::default(),
            marquee: Default::default(),
        };
        Self {
            plugin: WingwalkPlugin::with_state(state),
            fix_applied: false,
            status_log: "Planted bug active: Baro Alt reads 108,240 ft instead of 33,000 ft. Inspect or Select Area (Cmd/Ctrl+Shift+S).".to_owned(),
            last_theme: None,
        }
    }

    fn dispatch_commands(&mut self, cmds: Vec<WingwalkUiCommand>) {
        for cmd in cmds {
            match cmd {
                WingwalkUiCommand::CompleteSelection(region) => {
                    self.plugin.state_mut().council = Some(build_demo_council(true));
                    self.plugin.state_mut().approval = None;
                    self.status_log = format!(
                        "Captured region {:.0}x{:.0} pt @ {:.1}x -> opened Dissent-First Council.",
                        region.width_pt, region.height_pt, region.scale_factor
                    );
                }
                WingwalkUiCommand::SubmitUserQuestionReply { answer, .. } => {
                    if let Some(c) = self.plugin.state_mut().council.as_mut() {
                        c.murderboard_blocked = false;
                        c.questions_for_user.clear();
                        c.question_reply_draft.clear();
                    }
                    self.status_log = format!(
                        "Operator confirmed \"{answer}\" -> Murderboard block cleared; ready to Stage Fix."
                    );
                }
                WingwalkUiCommand::StageFix {
                    murderboard_override_ack,
                    ..
                } => {
                    let blocked = self
                        .plugin
                        .state()
                        .council
                        .as_ref()
                        .is_some_and(|c| c.murderboard_blocked);
                    let tier = if blocked {
                        RiskTier::T3CriticalBlastRadius
                    } else {
                        RiskTier::T2HighImpact
                    };
                    self.plugin.state_mut().council = None;
                    let vm = build_demo_approval(tier, ApprovalGateKind::LivePromote, blocked);
                    let bound_sha = vm.patch_sha256.clone();
                    self.plugin.state_mut().approval = Some(vm);
                    self.plugin.state_mut().approval_gate = ApprovalGateInput {
                        bound_patch_sha256: bound_sha,
                        murderboard_override_ack,
                        ..Default::default()
                    };
                    self.status_log =
                        "Staged Myers diff in isolated worktree -> review Approval Cockpit."
                            .to_owned();
                }
                WingwalkUiCommand::ApproveDiff { risk_tier, .. } => {
                    self.fix_applied = true;
                    self.plugin.state_mut().approval = None;
                    self.plugin.state_mut().approval_gate = ApprovalGateInput::default();
                    self.status_log = format!(
                        "Approved ({}) -> Barometric Altitude corrected to 33,000 ft.",
                        risk_tier.label()
                    );
                }
                WingwalkUiCommand::RejectDiff(_) => {
                    self.plugin.state_mut().approval = None;
                    self.plugin.state_mut().approval_gate = ApprovalGateInput::default();
                    self.status_log = "Rejected staged diff; worktree discarded.".to_owned();
                }
                WingwalkUiCommand::RevertPatch(_) => {
                    self.fix_applied = false;
                    self.plugin.state_mut().approval = None;
                    self.plugin.state_mut().approval_gate = ApprovalGateInput::default();
                    self.status_log = "Reverted patch -> planted 3.28x bug restored.".to_owned();
                }
                WingwalkUiCommand::ToggleMicMute => {
                    let w = &mut self.plugin.state_mut().watch;
                    w.mic_muted = !w.mic_muted;
                    self.status_log = if w.mic_muted {
                        "Microphone muted."
                    } else {
                        "Microphone live."
                    }
                    .to_owned();
                }
                WingwalkUiCommand::StopAndReviewWatch => {
                    self.plugin.state_mut().watch = WatchSensorState::default();
                    self.plugin.state_mut().council = Some(build_demo_council(false));
                    self.status_log =
                        "Watch Me stopped -> keyframes forwarded to Dissent-First Council."
                            .to_owned();
                }
                WingwalkUiCommand::PanicDiscardWatch => {
                    self.plugin.state_mut().watch = WatchSensorState::default();
                    self.status_log =
                        "Panic Discard executed -> all Watch Me frames & audio purged.".to_owned();
                }
                WingwalkUiCommand::CancelCouncil(_) => {
                    self.plugin.state_mut().council = None;
                    self.status_log = "Council deliberation canceled.".to_owned();
                }
                WingwalkUiCommand::ExtendCouncilWait(_) => {
                    self.status_log = "Extended council wait window (+3m).".to_owned();
                }
                WingwalkUiCommand::ProceedWithoutStalled(_) => {
                    self.status_log = "Proceeding with completed council seats.".to_owned();
                }
                _ => {}
            }
        }
    }
}

impl eframe::App for FlightDeckApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let theme = self.plugin.state().theme;
        let reduced = self.plugin.state().reduced_motion;
        if self.last_theme != Some((theme, reduced)) {
            apply_theme(ctx, theme, reduced);
            self.last_theme = Some((theme, reduced));
        }

        // 1. Render lean v2 Wingwalk overlay plugin (Safety Bar, Council, Approval, Marquee)
        let cmds = self.plugin.ui(ctx);
        self.dispatch_commands(cmds);

        // 2. Render FlightDeck host surface using shared wingwalk-tokens palette
        let t = self.plugin.state().theme.tokens();
        let baro_ft = convert_baro_altitude_ft(33_000.0, self.fix_applied);

        egui::CentralPanel::default().show(ctx, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    text(
                        "FlightDeck Telemetry",
                        TYPOGRAPHY.scale.heading.size_px,
                        t.text_primary,
                    )
                    .strong(),
                );
                for (lbl, kind) in [
                    ("Dark", ThemeKind::Dark),
                    ("Light", ThemeKind::Light),
                    ("High Contrast", ThemeKind::HighContrast),
                ] {
                    let active = self.plugin.state().theme == kind;
                    let (bg, fg, bd) = if active {
                        (t.accent, t.accent_fg, t.focus_ring)
                    } else {
                        (t.bg_input, t.text_primary, t.border_strong)
                    };
                    if ui.add(styled_button(lbl, bg, fg, bd)).clicked() {
                        self.plugin.state_mut().theme = kind;
                    }
                }
                let watch_on = self.plugin.state().watch.any_active();
                let watch_lbl = if watch_on {
                    "Watch Me: ON"
                } else {
                    "Start Watch Me"
                };
                if ui
                    .add(styled_button(
                        watch_lbl,
                        t.accent_soft,
                        t.accent_soft_fg,
                        t.accent,
                    ))
                    .clicked()
                {
                    let w = &mut self.plugin.state_mut().watch;
                    w.watch_live = !watch_on;
                    w.mic_live = !watch_on;
                    w.elapsed_secs = if !watch_on { 14 } else { 0 };
                    w.frames_captured = if !watch_on { 42 } else { 0 };
                }
            });

            ui.add_space(f32::from(SPACING.s3));
            ui.horizontal_wrapped(|ui| {
                // Planted Barometric Altitude telemetry card
                let (card_bg, card_bd, card_fg, status_txt) = if self.fix_applied {
                    (
                        t.success_soft,
                        t.success,
                        t.success_soft_fg,
                        "NOMINAL FL330",
                    )
                } else {
                    (
                        t.danger_soft,
                        t.danger,
                        t.danger_soft_fg,
                        "UNIT MISMATCH (3.28x)",
                    )
                };
                card_frame(card_bg, card_bd, RADII.md).show(ui, |ui| {
                    ui.label(
                        text(
                            "Barometric Altitude (ARINC-429 L204)",
                            TYPOGRAPHY.scale.label.size_px,
                            card_fg,
                        )
                        .strong(),
                    );
                    ui.label(
                        text(
                            format_feet(baro_ft),
                            TYPOGRAPHY.scale.display.size_px,
                            card_fg,
                        )
                        .strong(),
                    );
                    draw_badge(
                        ui,
                        status_txt,
                        BadgeTokens {
                            bg: t.bg_elevated,
                            fg: card_fg,
                            border: card_bd,
                        },
                    );
                });

                for (title, value) in [
                    ("Indicated Airspeed", "284 kt"),
                    ("Heading", "270° W"),
                    ("Cabin Altitude", "6,800 ft"),
                    ("Vertical Speed", "+0 fpm"),
                ] {
                    card_frame(t.bg_panel, t.border_subtle, RADII.md).show(ui, |ui| {
                        ui.label(text(title, TYPOGRAPHY.scale.label.size_px, t.text_muted));
                        ui.label(
                            text(value, TYPOGRAPHY.scale.heading.size_px, t.text_primary).strong(),
                        );
                    });
                }
            });

            ui.add_space(f32::from(SPACING.s3));
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add(styled_button(
                        "Open Dissent-First Council",
                        t.accent,
                        t.accent_fg,
                        t.focus_ring,
                    ))
                    .clicked()
                {
                    self.plugin.state_mut().council = Some(build_demo_council(true));
                    self.plugin.state_mut().approval = None;
                }
                for (lbl, tier, gate, blocked) in [
                    (
                        "Approval T1",
                        RiskTier::T1LocalSource,
                        ApprovalGateKind::WorktreeApply,
                        false,
                    ),
                    (
                        "Approval T2",
                        RiskTier::T2HighImpact,
                        ApprovalGateKind::LivePromote,
                        false,
                    ),
                    (
                        "Approval T3 + Block",
                        RiskTier::T3CriticalBlastRadius,
                        ApprovalGateKind::LivePromote,
                        true,
                    ),
                    (
                        "Revert Gate",
                        RiskTier::T2HighImpact,
                        ApprovalGateKind::Revert,
                        false,
                    ),
                ] {
                    if ui
                        .add(styled_button(
                            lbl,
                            t.bg_input,
                            t.text_primary,
                            t.border_strong,
                        ))
                        .clicked()
                    {
                        self.plugin.state_mut().council = None;
                        let vm = build_demo_approval(tier, gate, blocked);
                        let bound_sha = vm.patch_sha256.clone();
                        self.plugin.state_mut().approval = Some(vm);
                        self.plugin.state_mut().approval_gate =
                            ApprovalGateInput::for_patch(bound_sha);
                    }
                }
            });

            ui.add_space(f32::from(SPACING.s3));
            card_frame(t.bg_panel, t.border_subtle, RADII.sm).show(ui, |ui| {
                ui.label(text(
                    &self.status_log,
                    TYPOGRAPHY.scale.body.size_px,
                    t.text_secondary,
                ));
            });
        });
    }
}

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default().with_inner_size([1280.0, 820.0]),
        ..Default::default()
    };
    eframe::run_native(
        "FlightDeck Telemetry · Wingwalk v2",
        options,
        Box::new(|_cc| Ok(Box::new(FlightDeckApp::new()))),
    )
}
