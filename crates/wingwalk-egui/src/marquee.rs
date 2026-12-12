//! Select-Area marquee overlay with keyboard-input guard, `Esc` cancel, and clamp-safe geometry.

use crate::model::{WingwalkUiCommand, WingwalkUiState};
use crate::theme::{rgb, scrim_color};
use crate::{clamp_f32_safe, clamp_rect_safe};
use egui::{Align2, FontId, Key, Order, Pos2, Rect, Sense, Stroke, StrokeKind, Vec2};
use wingwalk_protocol::surface::SelectionRegion;
use wingwalk_tokens::{RADII, SPACING, TARGETS, TYPOGRAPHY, ThemeTokens};

const MIN_SELECTION_PT: f32 = 4.0;

pub(crate) fn render_marquee(
    ctx: &egui::Context,
    state: &WingwalkUiState,
    t: &ThemeTokens,
    cmds: &mut Vec<WingwalkUiCommand>,
) {
    if state.marquee.active && ctx.input(|i| i.key_pressed(Key::Escape)) {
        cmds.push(WingwalkUiCommand::CancelSelection);
        return;
    }

    if !ctx.wants_keyboard_input()
        && ctx.input(|i| {
            (i.modifiers.command || i.modifiers.ctrl)
                && i.modifiers.shift
                && !i.modifiers.alt
                && i.key_pressed(Key::S)
        })
    {
        cmds.push(WingwalkUiCommand::ToggleSelectArea);
        return;
    }

    // Start the marquee overlay strictly below the Safety Bar (`available_rect()`) so
    // the Safety Bar's "Cancel Select (Esc)" and "Panic Discard" controls stay clickable!
    let screen = ctx.available_rect();
    if !state.marquee.active || screen.width() <= 0.0 || screen.height() <= 0.0 {
        return;
    }

    egui::Area::new(egui::Id::new("wingwalk_select_area_overlay"))
        .order(Order::Foreground)
        .fixed_pos(screen.min)
        .show(ctx, |ui| {
            let (rect, resp) = ui.allocate_exact_size(screen.size(), Sense::click_and_drag());
            let painter = ui.painter_at(rect);
            let scrim = scrim_color(state.theme, t);

            if resp.drag_started() {
                if let Some(p) = resp.interact_pointer_pos() {
                    let c = clamp_pos_safe(p, screen);
                    cmds.push(WingwalkUiCommand::MarqueeDragStarted([c.x, c.y]));
                }
            } else if resp.dragged() {
                if let Some(p) = resp.interact_pointer_pos() {
                    let c = clamp_pos_safe(p, screen);
                    cmds.push(WingwalkUiCommand::MarqueeDragMoved([c.x, c.y]));
                }
            } else if resp.drag_stopped() {
                if let (Some(a), Some(b)) =
                    (state.marquee.drag_origin_pt, state.marquee.drag_current_pt)
                {
                    let sel = clamp_rect_safe(
                        Rect::from_two_pos(Pos2::new(a[0], a[1]), Pos2::new(b[0], b[1])),
                        screen,
                    );
                    if sel.width() >= MIN_SELECTION_PT && sel.height() >= MIN_SELECTION_PT {
                        cmds.push(WingwalkUiCommand::CompleteSelection(SelectionRegion::new(
                            sel.min.x,
                            sel.min.y,
                            sel.width(),
                            sel.height(),
                            ctx.pixels_per_point(),
                        )));
                    } else {
                        cmds.push(WingwalkUiCommand::CancelSelection);
                    }
                }
            }

            if let (Some(a), Some(b)) =
                (state.marquee.drag_origin_pt, state.marquee.drag_current_pt)
            {
                let sel = clamp_rect_safe(
                    Rect::from_two_pos(Pos2::new(a[0], a[1]), Pos2::new(b[0], b[1])),
                    screen,
                );
                let quads = [
                    Rect::from_min_max(screen.min, Pos2::new(screen.max.x, sel.min.y)),
                    Rect::from_min_max(Pos2::new(screen.min.x, sel.max.y), screen.max),
                    Rect::from_min_max(
                        Pos2::new(screen.min.x, sel.min.y),
                        Pos2::new(sel.min.x, sel.max.y),
                    ),
                    Rect::from_min_max(
                        Pos2::new(sel.max.x, sel.min.y),
                        Pos2::new(screen.max.x, sel.max.y),
                    ),
                ];
                for q in quads {
                    painter.rect_filled(q, 0.0, scrim);
                }
                painter.rect_stroke(
                    sel,
                    f32::from(RADII.xs),
                    Stroke::new(f32::from(TARGETS.focus_ring_width_px), rgb(t.focus_ring)),
                    StrokeKind::Outside,
                );

                // Clamp-safe dimensions pill (zero panic on tiny viewports)
                let pad = f32::from(SPACING.s2);
                let pill_w = clamp_f32_safe(88.0, 1.0, (screen.width() - pad * 2.0).max(1.0));
                let pill_h = clamp_f32_safe(22.0, 1.0, (screen.height() - pad * 2.0).max(1.0));
                let pill_x =
                    clamp_f32_safe(sel.min.x, screen.min.x + pad, screen.max.x - pill_w - pad);
                let pill_y = clamp_f32_safe(
                    sel.min.y - pill_h - f32::from(SPACING.s1),
                    screen.min.y + pad,
                    screen.max.y - pill_h - pad,
                );
                let pill =
                    Rect::from_min_size(Pos2::new(pill_x, pill_y), Vec2::new(pill_w, pill_h));
                painter.rect_filled(pill, f32::from(RADII.xs), rgb(t.bg_elevated));
                painter.rect_stroke(
                    pill,
                    f32::from(RADII.xs),
                    Stroke::new(1.0, rgb(t.focus_ring)),
                    StrokeKind::Inside,
                );
                painter.text(
                    pill.center(),
                    Align2::CENTER_CENTER,
                    format!("{:.0}×{:.0} pt", sel.width(), sel.height()),
                    FontId::monospace(TYPOGRAPHY.scale.caption.size_px),
                    rgb(t.text_primary),
                );
            } else {
                painter.rect_filled(screen, 0.0, scrim);
                let hint_y =
                    clamp_f32_safe(screen.min.y + 24.0, screen.min.y + 8.0, screen.max.y - 8.0);
                painter.text(
                    Pos2::new(screen.center().x, hint_y),
                    Align2::CENTER_CENTER,
                    "Drag to select area · Esc to cancel",
                    FontId::proportional(TYPOGRAPHY.scale.label.size_px),
                    rgb(t.text_primary),
                );
            }
        });
}

fn clamp_pos_safe(pos: Pos2, bounds: Rect) -> Pos2 {
    Pos2::new(
        clamp_f32_safe(pos.x, bounds.min.x, bounds.max.x),
        clamp_f32_safe(pos.y, bounds.min.y, bounds.max.y),
    )
}
