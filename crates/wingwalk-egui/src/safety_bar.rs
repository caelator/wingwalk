//! Always-visible 4-slot Safety, Mode, Target, and Sensor chrome bar (`36px` min height).

use crate::model::{ExecutionMode, WingwalkUiCommand, WingwalkUiState};
use crate::theme::{draw_badge, draw_sensor_pill, rgb, styled_button, text};
use egui::{Margin, Stroke};
use wingwalk_tokens::{SPACING, TARGETS, TYPOGRAPHY, ThemeTokens};

pub(crate) fn render_safety_bar(
    ctx: &egui::Context,
    state: &WingwalkUiState,
    t: &ThemeTokens,
    style: &std::sync::Arc<egui::Style>,
    cmds: &mut Vec<WingwalkUiCommand>,
) {
    let frame = egui::Frame::NONE
        .fill(rgb(t.bg_panel))
        .stroke(Stroke::new(1.0, rgb(t.border_strong)))
        .inner_margin(Margin::symmetric(SPACING.s3 as i8, SPACING.s1 as i8));

    egui::TopBottomPanel::top("wingwalk_safety_bar")
        .frame(frame)
        .min_height(f32::from(TARGETS.safety_bar_height_px))
        .show(ctx, |ui| {
            ui.set_style(style.clone());
            ui.horizontal_wrapped(|ui| {
                // Slot 1: Target + surface kind + optional remote badge
                let lbl = TYPOGRAPHY.scale.label.size_px;
                ui.label(text(&state.safety.target_label, lbl, t.text_primary).strong());
                ui.label(text(
                    format!("[{}]", state.safety.surface_kind.as_str()),
                    TYPOGRAPHY.scale.caption.size_px,
                    t.text_muted,
                ));
                if let Some(host) = &state.safety.remote_host {
                    draw_sensor_pill(ui, &format!("REMOTE {host}"), t.sensors.remote_target);
                }

                ui.separator();

                // Slot 2: Isolation / execution mode badge (SIM / READ-ONLY / WORKTREE / LIVE)
                let mode = state.safety.execution_mode;
                match mode {
                    ExecutionMode::Sim => {
                        draw_sensor_pill(ui, mode.badge_label(), t.sensors.sim_badge)
                    }
                    ExecutionMode::ReadOnly => {
                        draw_badge(ui, mode.badge_label(), t.risk_tiers.t0_read_only)
                    }
                    ExecutionMode::Worktree => {
                        draw_sensor_pill(ui, mode.badge_label(), t.sensors.worktree_badge)
                    }
                    ExecutionMode::Live => {
                        draw_badge(ui, mode.badge_label(), t.risk_tiers.t3_critical)
                    }
                }

                ui.separator();

                // Slot 3: Select-Area capture toggle
                let (sel_lbl, sel_bg, sel_fg, sel_bd, sel_cmd) = if state.marquee.active {
                    (
                        "Cancel Select (Esc)",
                        t.warning_soft,
                        t.warning_soft_fg,
                        t.warning,
                        WingwalkUiCommand::CancelSelection,
                    )
                } else {
                    (
                        "Select Area",
                        t.accent_soft,
                        t.accent_soft_fg,
                        t.accent,
                        WingwalkUiCommand::ToggleSelectArea,
                    )
                };
                if ui
                    .add(styled_button(sel_lbl, sel_bg, sel_fg, sel_bd))
                    .clicked()
                {
                    cmds.push(sel_cmd);
                }

                // Slot 4: Active mic/watch sensor pills + Stop & Review + Panic Discard
                if state.watch.any_active() {
                    ui.separator();
                    if state.watch.mic_live {
                        if state.watch.mic_muted {
                            draw_badge(
                                ui,
                                "MIC MUTED",
                                wingwalk_tokens::BadgeTokens {
                                    bg: t.bg_input,
                                    fg: t.text_muted,
                                    border: t.border_strong,
                                },
                            );
                        } else {
                            draw_sensor_pill(ui, "MIC LIVE", t.sensors.mic_live);
                        }
                        let mute_lbl = if state.watch.mic_muted {
                            "Unmute"
                        } else {
                            "Mute"
                        };
                        if ui
                            .add(styled_button(
                                mute_lbl,
                                t.bg_input,
                                t.text_primary,
                                t.border_strong,
                            ))
                            .clicked()
                        {
                            cmds.push(WingwalkUiCommand::ToggleMicMute);
                        }
                    }
                    if state.watch.watch_live {
                        let w = format!(
                            "WATCH LIVE {}s · {}f",
                            state.watch.elapsed_secs, state.watch.frames_captured
                        );
                        draw_sensor_pill(ui, &w, t.sensors.watch_live);
                    }
                    if ui
                        .add(styled_button(
                            "Stop & Review",
                            t.accent,
                            t.accent_fg,
                            t.focus_ring,
                        ))
                        .clicked()
                    {
                        cmds.push(WingwalkUiCommand::StopAndReviewWatch);
                    }
                    ui.add_space(f32::from(SPACING.s2));
                    if ui
                        .add(styled_button(
                            "Panic Discard",
                            t.danger,
                            t.danger_fg,
                            t.danger_fg,
                        ))
                        .clicked()
                    {
                        cmds.push(WingwalkUiCommand::PanicDiscardWatch);
                    }
                }
            });
        });
}
