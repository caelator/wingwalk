//! Risk-Tiered `T0`–`T3` Approval cockpit card with pinned risk flags, commands, diff, and gates.

use crate::clamp_f32_safe;
use crate::model::{
    ApprovalGateInput, WingwalkUiCommand, can_approve_patch, required_t3_phrase,
    requires_typed_phrase,
};
use crate::theme::{card_frame, draw_badge, rgb, risk_badge, styled_button, text, window_frame};
use wingwalk_protocol::council::{MurderboardVerdict, Severity};
use wingwalk_protocol::risk::{ApprovalGateKind, ApprovalViewModel, AuthTier, RiskTier};
use wingwalk_tokens::{BadgeTokens, RADII, Rgb, SPACING, TYPOGRAPHY, ThemeTokens};

const fn b(bg: Rgb, fg: Rgb, border: Rgb) -> BadgeTokens {
    BadgeTokens { bg, fg, border }
}

const fn gate_label(gate: ApprovalGateKind) -> &'static str {
    match gate {
        ApprovalGateKind::None => "NONE",
        ApprovalGateKind::WorktreeApply => "WORKTREE APPLY",
        ApprovalGateKind::LivePromote => "LIVE PROMOTE",
        ApprovalGateKind::Deploy => "DEPLOY",
        ApprovalGateKind::RemoteApply => "REMOTE APPLY",
        ApprovalGateKind::ContainerApply => "CONTAINER APPLY",
        ApprovalGateKind::Revert => "REVERT",
    }
}

fn render_body(ui: &mut egui::Ui, vm: &ApprovalViewModel, t: &ThemeTokens, diff_h: f32) {
    let (lbl, cap, code) = (
        TYPOGRAPHY.scale.label.size_px,
        TYPOGRAPHY.scale.caption.size_px,
        TYPOGRAPHY.scale.code.size_px,
    );
    let auth = match vm.auth_tier {
        AuthTier::HardwareKeyStrict => "Hardware Key",
        AuthTier::PlatformPasskey => "Platform Passkey",
    };

    ui.horizontal_wrapped(|ui| {
        draw_badge(ui, vm.risk_tier.label(), risk_badge(t, vm.risk_tier));
        draw_badge(
            ui,
            gate_label(vm.required_gate),
            b(t.accent_soft, t.accent_soft_fg, t.accent),
        );
        draw_badge(ui, auth, b(t.info_soft, t.info_soft_fg, t.info));
        if let Some(ok) = vm.worktree_verify_passed {
            let (l, bdg) = if ok {
                (
                    "VERIFY PASS",
                    b(t.success_soft, t.success_soft_fg, t.success),
                )
            } else {
                ("VERIFY FAIL", b(t.danger_soft, t.danger_soft_fg, t.danger))
            };
            draw_badge(ui, l, bdg);
        }
    });

    ui.label(text(&vm.headline, TYPOGRAPHY.scale.title.size_px, t.text_primary).strong());
    if !vm.summary.is_empty() {
        ui.label(text(
            &vm.summary,
            TYPOGRAPHY.scale.body.size_px,
            t.text_secondary,
        ));
    }
    let sha: String = vm.patch_sha256.chars().take(12).collect();
    ui.label(
        text(
            format!("Workspace: {} · SHA {sha}", vm.workspace_path),
            cap,
            t.text_muted,
        )
        .monospace(),
    );

    if !vm.files.is_empty() {
        ui.add_space(f32::from(SPACING.s2));
        let add: usize = vm
            .files
            .iter()
            .fold(0usize, |acc, f| acc.saturating_add(f.added_lines));
        let rem: usize = vm
            .files
            .iter()
            .fold(0usize, |acc, f| acc.saturating_add(f.removed_lines));
        card_frame(t.bg_panel, t.border_subtle, RADII.sm).show(ui, |ui| {
            ui.label(
                text(
                    format!("Files Impact ({} · +{add}/-{rem})", vm.files.len()),
                    lbl,
                    t.text_primary,
                )
                .strong(),
            );
            for f in &vm.files {
                ui.horizontal_wrapped(|ui| {
                    ui.label(text(&f.path, code, t.text_primary).monospace());
                    ui.label(
                        text(format!("+{}", f.added_lines), cap, t.success_soft_fg).monospace(),
                    );
                    ui.label(
                        text(format!("-{}", f.removed_lines), cap, t.danger_soft_fg).monospace(),
                    );
                    if f.touches_sensitive_surface {
                        draw_badge(ui, "SENSITIVE", t.risk_tiers.t3_critical);
                    }
                    if f.is_test_file {
                        draw_badge(ui, "TEST", b(t.info_soft, t.info_soft_fg, t.info));
                    }
                    if f.is_new_file {
                        draw_badge(ui, "NEW", t.risk_tiers.t1_local);
                    } else if f.is_deleted {
                        draw_badge(ui, "DEL", t.risk_tiers.t2_high_impact);
                    }
                });
            }
        });
    }

    if !vm.risk_flags.is_empty() {
        ui.add_space(f32::from(SPACING.s2));
        ui.label(text("Risk Flags", lbl, t.warning_soft_fg).strong());
        for flag in &vm.risk_flags {
            let (bg, fg, bd) = match flag.severity {
                Severity::Critical => (t.danger_soft, t.danger_soft_fg, t.danger),
                Severity::Warn => (t.warning_soft, t.warning_soft_fg, t.warning),
                Severity::Info => (t.info_soft, t.info_soft_fg, t.info),
            };
            card_frame(bg, bd, RADII.xs).show(ui, |ui| {
                let loc = flag
                    .path
                    .as_deref()
                    .map(|p| format!(" [{p}]"))
                    .unwrap_or_default();
                ui.label(text(
                    format!("[{}] {}{loc}", flag.severity.as_str(), flag.summary),
                    cap,
                    fg,
                ));
            });
        }
    }

    if !vm.questions_for_user.is_empty() {
        ui.add_space(f32::from(SPACING.s2));
        card_frame(t.info_soft, t.info, RADII.sm).show(ui, |ui| {
            ui.label(text("Open Questions", lbl, t.info_soft_fg).strong());
            for q in &vm.questions_for_user {
                ui.label(text(format!("• {q}"), cap, t.info_soft_fg));
            }
        });
    }

    if !vm.murderboard_objections.is_empty() {
        ui.add_space(f32::from(SPACING.s2));
        ui.label(text("Murderboard Objections", lbl, t.danger_soft_fg).strong());
        for obj in &vm.murderboard_objections {
            let (bg, fg, bd) = match obj.severity {
                Severity::Critical => (t.danger_soft, t.danger_soft_fg, t.danger),
                Severity::Warn => (t.warning_soft, t.warning_soft_fg, t.warning),
                Severity::Info => (t.info_soft, t.info_soft_fg, t.info),
            };
            let v_lbl = match obj.verdict {
                MurderboardVerdict::Approve => "APPROVE",
                MurderboardVerdict::Amend => "AMEND",
                MurderboardVerdict::Kill => "KILL",
            };
            card_frame(bg, bd, RADII.xs).show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    draw_badge(ui, obj.severity.as_str(), b(bg, fg, bd));
                    draw_badge(ui, v_lbl, b(t.bg_elevated, t.text_primary, bd));
                    ui.label(text(format!("{} ({})", obj.office, obj.seat_id), cap, fg).strong());
                });
                ui.label(text(&obj.summary, cap, fg));
                if !obj.counterexample.is_empty() {
                    card_frame(t.bg_input, t.border_subtle, RADII.xs).show(ui, |ui| {
                        ui.label(
                            text(
                                format!("Counterexample: {}", obj.counterexample),
                                code,
                                t.text_primary,
                            )
                            .monospace(),
                        );
                    });
                }
            });
        }
    }

    if !vm.commands_to_run.is_empty() {
        ui.add_space(f32::from(SPACING.s2));
        card_frame(t.bg_input, t.border_strong, RADII.sm).show(ui, |ui| {
            ui.label(text("Commands to run", lbl, t.text_primary).strong());
            for cmd in &vm.commands_to_run {
                ui.label(text(format!("$ {cmd}"), code, t.accent_soft_fg).monospace());
            }
        });
    }

    ui.add_space(f32::from(SPACING.s2));
    if vm.diff_truncated {
        ui.label(text(
            "Diff truncated — inspect full patch before approving.",
            cap,
            t.warning_soft_fg,
        ));
    }
    card_frame(t.bg_input, t.border_subtle, RADII.sm).show(ui, |ui| {
        let lines: Vec<&str> = vm
            .diff_text
            .as_deref()
            .unwrap_or("(no diff)")
            .lines()
            .collect();
        let row_h = ui
            .text_style_height(&egui::TextStyle::Monospace)
            .max(code + 2.0);
        egui::ScrollArea::both()
            .id_salt("wingwalk_approval_diff")
            .max_height(diff_h)
            .show_rows(ui, row_h, lines.len(), |ui, row_range| {
                let end = row_range.end.min(lines.len());
                let start = row_range.start.min(end);
                for &line in &lines[start..end] {
                    let (fg, bg) = if line.starts_with('+') && !line.starts_with("+++") {
                        (t.success_soft_fg, Some(t.success_soft))
                    } else if line.starts_with('-') && !line.starts_with("---") {
                        (t.danger_soft_fg, Some(t.danger_soft))
                    } else if line.starts_with("@@") {
                        (t.info_soft_fg, Some(t.info_soft))
                    } else {
                        (t.text_secondary, None)
                    };
                    let mut rt = text(line, code, fg).monospace();
                    if let Some(bg_c) = bg {
                        rt = rt.background_color(rgb(bg_c));
                    }
                    ui.label(rt);
                }
            });
    });
}

pub(crate) fn render_approval_card(
    ctx: &egui::Context,
    vm: &ApprovalViewModel,
    gate: &ApprovalGateInput,
    t: &ThemeTokens,
    style: &std::sync::Arc<egui::Style>,
    cmds: &mut Vec<WingwalkUiCommand>,
) {
    let bounds = ctx.available_rect();
    let max_w = (bounds.width() - f32::from(SPACING.s4)).max(1.0);
    let max_h = (bounds.height() - f32::from(SPACING.s4)).max(1.0);
    let win_h = clamp_f32_safe(680.0, 1.0, max_h);
    let diff_h = clamp_f32_safe(win_h * 0.28, 32.0, 200.0);
    let cap = TYPOGRAPHY.scale.caption.size_px;

    egui::Window::new(format!(
        "Approval · {} ({})",
        vm.canonical_id,
        vm.risk_tier.label()
    ))
    .id(egui::Id::new("wingwalk_approval_card"))
    .frame(window_frame(t))
    .constrain_to(bounds)
    .default_width(clamp_f32_safe(540.0, 1.0, max_w))
    .default_height(win_h)
    .max_width(max_w)
    .max_height(max_h)
    .resizable(true)
    .collapsible(false)
    .show(ctx, |ui| {
        ui.set_style(style.clone());
        let mut reserved = 64.0_f32;
        if vm.murderboard_blocked {
            reserved += 36.0;
        }
        if matches!(
            vm.risk_tier,
            RiskTier::T2HighImpact | RiskTier::T3CriticalBlastRadius
        ) {
            reserved += 36.0;
        }
        if requires_typed_phrase(vm) {
            reserved += 64.0;
        }
        let body_h = (ui.available_height() - reserved).max(24.0);
        egui::ScrollArea::vertical()
            .max_height(body_h)
            .show(ui, |ui| {
                render_body(ui, vm, t, diff_h);
            });

        let same_patch = !vm.patch_sha256.is_empty() && gate.bound_patch_sha256 == vm.patch_sha256;
        ui.add_space(f32::from(SPACING.s2));
        if vm.murderboard_blocked {
            let mut ack = same_patch && gate.murderboard_override_ack;
            if ui
                .checkbox(
                    &mut ack,
                    text(
                        "Acknowledge Murderboard block and override objections",
                        cap,
                        t.danger_soft_fg,
                    ),
                )
                .changed()
            {
                cmds.push(WingwalkUiCommand::SetApprovalMurderboardOverrideAck(ack));
            }
        }
        if matches!(
            vm.risk_tier,
            RiskTier::T2HighImpact | RiskTier::T3CriticalBlastRadius
        ) {
            let mut ack = same_patch && gate.t2_warning_ack;
            if ui
                .checkbox(
                    &mut ack,
                    text(
                        "I reviewed files impact, risk flags, and commands to run.",
                        cap,
                        t.warning_soft_fg,
                    ),
                )
                .changed()
            {
                cmds.push(WingwalkUiCommand::SetApprovalT2WarningAck(ack));
            }
        }
        if requires_typed_phrase(vm) {
            let expected = required_t3_phrase(vm);
            ui.label(
                text(
                    format!("Type exact confirmation phrase: {expected}"),
                    cap,
                    t.danger_soft_fg,
                )
                .monospace(),
            );
            let mut typed = if same_patch {
                gate.t3_typed_phrase.clone()
            } else {
                String::new()
            };
            if ui
                .add(
                    egui::TextEdit::singleline(&mut typed)
                        .id_salt("wingwalk_t3_phrase_input")
                        .hint_text(&expected),
                )
                .changed()
            {
                cmds.push(WingwalkUiCommand::SetApprovalT3Phrase(typed));
            }
        }

        // >= 16px (SPACING.s4) motor-safety separation between Reject and Approve/Revert
        ui.add_space(f32::from(SPACING.s2));
        ui.horizontal(|ui| {
            if ui
                .add(styled_button(
                    "Reject",
                    t.danger_soft,
                    t.danger_soft_fg,
                    t.danger,
                ))
                .clicked()
            {
                cmds.push(WingwalkUiCommand::RejectDiff(vm.canonical_id.clone()));
            }
            ui.add_space(f32::from(SPACING.s4));
            if vm.required_gate == ApprovalGateKind::Revert {
                if ui
                    .add_enabled(
                        can_approve_patch(vm, gate),
                        styled_button("Revert", t.warning, t.warning_fg, t.focus_ring),
                    )
                    .clicked()
                {
                    cmds.push(WingwalkUiCommand::RevertPatch(vm.canonical_id.clone()));
                }
            } else if ui
                .add_enabled(
                    can_approve_patch(vm, gate),
                    styled_button("Approve", t.success, t.success_fg, t.focus_ring),
                )
                .clicked()
            {
                let typed_confirmation =
                    requires_typed_phrase(vm).then(|| gate.t3_typed_phrase.trim().to_owned());
                cmds.push(WingwalkUiCommand::ApproveDiff {
                    canonical_id: vm.canonical_id.clone(),
                    patch_sha256: vm.patch_sha256.clone(),
                    risk_tier: vm.risk_tier,
                    typed_confirmation,
                });
            }
        });
    });
}
