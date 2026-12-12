//! Dissent-First Council callout/drawer pinning questions & Murderboard objections above fix CTAs.

use crate::clamp_f32_safe;
use crate::model::{CouncilViewState, WingwalkUiCommand, can_stage_council_fix};
use crate::theme::{card_frame, draw_badge, styled_button, text, window_frame};
use wingwalk_protocol::council::{MurderboardVerdict, SeatRunState, SeatStance, Severity};
use wingwalk_tokens::{BadgeTokens, RADII, SPACING, TYPOGRAPHY, ThemeTokens};

fn badge(
    bg: wingwalk_tokens::Rgb,
    fg: wingwalk_tokens::Rgb,
    border: wingwalk_tokens::Rgb,
) -> BadgeTokens {
    BadgeTokens { bg, fg, border }
}

fn severity_badge(t: &ThemeTokens, severity: Severity) -> BadgeTokens {
    match severity {
        Severity::Info => badge(t.info_soft, t.info_soft_fg, t.info),
        Severity::Warn => badge(t.warning_soft, t.warning_soft_fg, t.warning),
        Severity::Critical => badge(t.danger_soft, t.danger_soft_fg, t.danger),
    }
}

fn stance_meta(t: &ThemeTokens, stance: SeatStance) -> (&'static str, BadgeTokens) {
    match stance {
        SeatStance::Support => (
            "SUPPORT",
            badge(t.success_soft, t.success_soft_fg, t.success),
        ),
        SeatStance::Amend => ("AMEND", badge(t.warning_soft, t.warning_soft_fg, t.warning)),
        SeatStance::Block => ("BLOCK", badge(t.danger_soft, t.danger_soft_fg, t.danger)),
        SeatStance::Abstain => ("ABSTAIN", badge(t.info_soft, t.info_soft_fg, t.info)),
    }
}

fn verdict_label(v: MurderboardVerdict) -> &'static str {
    match v {
        MurderboardVerdict::Approve => "APPROVE",
        MurderboardVerdict::Amend => "AMEND",
        MurderboardVerdict::Kill => "KILL",
    }
}

fn run_state_label(s: SeatRunState) -> &'static str {
    match s {
        SeatRunState::Queued => "queued",
        SeatRunState::Running => "running",
        SeatRunState::IdleWarn => "stalled",
        SeatRunState::Completed => "done",
        SeatRunState::Failed => "failed",
        SeatRunState::Canceled => "canceled",
    }
}

pub(crate) fn render_council_drawer(
    ctx: &egui::Context,
    council: &CouncilViewState,
    t: &ThemeTokens,
    style: &std::sync::Arc<egui::Style>,
    cmds: &mut Vec<WingwalkUiCommand>,
) {
    let bounds = ctx.available_rect();
    let max_w = (bounds.width() - f32::from(SPACING.s4)).max(1.0);
    let max_h = (bounds.height() - f32::from(SPACING.s4)).max(1.0);
    let (cap, lbl, body) = (
        TYPOGRAPHY.scale.caption.size_px,
        TYPOGRAPHY.scale.label.size_px,
        TYPOGRAPHY.scale.body.size_px,
    );

    let win_h = clamp_f32_safe(520.0, 1.0, max_h);
    egui::Window::new(format!("Council · {}", council.canonical_id))
        .id(egui::Id::new("wingwalk_council_drawer"))
        .frame(window_frame(t))
        .constrain_to(bounds)
        .default_width(clamp_f32_safe(420.0, 1.0, max_w))
        .default_height(win_h)
        .max_width(max_w)
        .max_height(max_h)
        .resizable(true)
        .collapsible(false)
        .show(ctx, |ui| {
            ui.set_style(style.clone());
            let reserved = if council.murderboard_blocked {
                110.0
            } else {
                56.0
            };
            let body_h = (ui.available_height() - reserved).max(24.0);
            egui::ScrollArea::vertical().max_height(body_h).show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    draw_badge(ui, council.deliberation.label(), badge(t.accent_soft, t.accent_soft_fg, t.accent));
                    if council.murderboard_blocked {
                        draw_badge(ui, "MURDERBOARD BLOCKED", t.risk_tiers.t3_critical);
                    }
                });
                if !council.headline.is_empty() {
                    ui.label(text(&council.headline, TYPOGRAPHY.scale.title.size_px, t.text_primary).strong());
                }

                // Live progress panel during active deliberation
                if let Some(p) = &council.progress {
                    ui.add_space(f32::from(SPACING.s2));
                    card_frame(t.bg_panel, t.border_subtle, RADII.sm).show(ui, |ui| {
                        ui.label(
                            text(format!("Round {}/{} · {}", p.round, p.total_rounds, p.deliberation.label()), lbl, t.text_primary)
                                .strong(),
                        );
                        for s in &p.seats {
                            ui.horizontal_wrapped(|ui| {
                                ui.label(text(format!("{} ({}) [{}]", s.office, s.seat_id, run_state_label(s.state)), cap, t.text_secondary));
                                if let Some(st) = s.stance {
                                    let (sl, sb) = stance_meta(t, st);
                                    draw_badge(ui, sl, sb);
                                }
                            });
                        }
                        if let Some(warn) = &p.idle_warning {
                            ui.label(text(warn, cap, t.warning_soft_fg));
                        }
                        ui.horizontal_wrapped(|ui| {
                            if ui.add(styled_button("Keep Waiting", t.bg_input, t.text_primary, t.border_strong)).clicked() {
                                cmds.push(WingwalkUiCommand::ExtendCouncilWait(council.canonical_id.clone()));
                            }
                            if p.checkpoint_ready
                                && ui.add(styled_button("Proceed Now", t.accent_soft, t.accent_soft_fg, t.accent)).clicked()
                            {
                                cmds.push(WingwalkUiCommand::ProceedWithoutStalled(council.canonical_id.clone()));
                            }
                            if ui.add(styled_button("Cancel", t.danger_soft, t.danger_soft_fg, t.danger)).clicked() {
                                cmds.push(WingwalkUiCommand::CancelCouncil(council.canonical_id.clone()));
                            }
                        });
                    });
                }

                // 1. Pinned Questions for User (above synthesis & CTA)
                if !council.questions_for_user.is_empty() {
                    ui.add_space(f32::from(SPACING.s2));
                    card_frame(t.info_soft, t.info, RADII.sm).show(ui, |ui| {
                        ui.label(text("Questions for you", lbl, t.info_soft_fg).strong());
                        for q in &council.questions_for_user {
                            ui.label(text(format!("• {q}"), body, t.info_soft_fg));
                        }
                        let mut draft = council.question_reply_draft.clone();
                        if ui.add(egui::TextEdit::singleline(&mut draft).hint_text("Clarify before staging a fix…")).changed() {
                            cmds.push(WingwalkUiCommand::SetQuestionReplyDraft(draft.clone()));
                        }
                        if ui.add_enabled(!draft.trim().is_empty(), styled_button("Send Answer", t.info, t.info_fg, t.focus_ring)).clicked() {
                            cmds.push(WingwalkUiCommand::SubmitUserQuestionReply {
                                canonical_id: council.canonical_id.clone(),
                                answer: draft.trim().to_owned(),
                            });
                        }
                    });
                }

                // 2. Dissent-First: Murderboard Objections + Counterexamples ABOVE synthesis/CTA
                if !council.murderboard_objections.is_empty() {
                    ui.add_space(f32::from(SPACING.s2));
                    ui.label(text("Murderboard Objections", lbl, t.danger_soft_fg).strong());
                    for obj in &council.murderboard_objections {
                        let sev_b = severity_badge(t, obj.severity);
                        card_frame(sev_b.bg, sev_b.border, RADII.sm).show(ui, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                draw_badge(ui, obj.severity.as_str(), sev_b);
                                draw_badge(ui, verdict_label(obj.verdict), badge(t.bg_elevated, t.text_primary, sev_b.border));
                                ui.label(text(format!("{} ({})", obj.office, obj.seat_id), lbl, sev_b.fg).strong());
                            });
                            ui.label(text(&obj.summary, body, sev_b.fg));
                            if !obj.counterexample.is_empty() {
                                card_frame(t.bg_input, t.border_subtle, RADII.xs).show(ui, |ui| {
                                    ui.label(
                                        text(format!("Counterexample: {}", obj.counterexample), TYPOGRAPHY.scale.code.size_px, t.text_primary)
                                            .monospace(),
                                    );
                                });
                            }
                        });
                    }
                }

                // 3. Synthesis & Seat Notes
                if !council.synthesis_summary.is_empty() {
                    ui.add_space(f32::from(SPACING.s2));
                    ui.label(text(&council.synthesis_summary, body, t.text_secondary));
                }
                if !council.seat_notes.is_empty() {
                    ui.add_space(f32::from(SPACING.s2));
                    let verb = if council.seat_notes_expanded { "Hide" } else { "Show" };
                    if ui
                        .add(styled_button(&format!("{verb} Seat Notes ({})", council.seat_notes.len()), t.bg_input, t.text_primary, t.border_strong))
                        .clicked()
                    {
                        cmds.push(WingwalkUiCommand::SetCouncilSeatNotesExpanded(!council.seat_notes_expanded));
                    }
                    if council.seat_notes_expanded {
                        for note in &council.seat_notes {
                            ui.horizontal_wrapped(|ui| {
                                let (sl, sb) = stance_meta(t, note.stance);
                                draw_badge(ui, sl, sb);
                                ui.label(text(format!("{} ({}): {}", note.office, note.seat_id, note.summary), cap, t.text_secondary));
                            });
                        }
                    }
                }

                // 4. Pinned Murderboard Override Ack Gate + Stage Fix CTA
            });
            ui.add_space(f32::from(SPACING.s2));
            if council.murderboard_blocked {
                let mut ack = council.murderboard_override_ack;
                if ui
                    .checkbox(
                        &mut ack,
                        text(
                            "I reviewed all Murderboard objections and counterexamples and accept override responsibility.",
                            cap,
                            t.danger_soft_fg,
                        ),
                    )
                    .changed()
                {
                    cmds.push(WingwalkUiCommand::SetCouncilMurderboardOverrideAck(ack));
                }
            }
            if ui
                .add_enabled(
                    can_stage_council_fix(council),
                    styled_button("Stage Fix", t.accent, t.accent_fg, t.focus_ring),
                )
                .clicked()
            {
                cmds.push(WingwalkUiCommand::StageFix {
                    canonical_id: council.canonical_id.clone(),
                    murderboard_override_ack: council.murderboard_override_ack,
                });
            }
        });
}
