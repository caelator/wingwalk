use crate::repair::{BackgroundTaskSummary, WingwalkRuntime, now_ms, relaunch_current_app};
use crate::subject::{CalloutSubject, RepairPhase, RoutingMode};
use crate::vision::{CapturedFrame, SelectionRegion};
use egui::{
    Align, Align2, Color32, CornerRadius, Frame, Id, Key, Layout, Margin, Modifiers, Order, Pos2,
    Rect, Response, Sense, Stroke, StrokeKind, Ui, Vec2, ViewportCommand,
};
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

static CAPTURE_NONCE: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Default)]
struct FrameQueue {
    clicked: Option<(Rect, CalloutSubject)>,
    active_id: Option<String>,
    running_explain: BTreeMap<String, u64>,
    repairs: BTreeMap<String, (RepairPhase, u64)>,
    anchors: BTreeMap<String, Rect>,
}

fn frame_queue_id() -> Id {
    Id::new("wingwalk_frame_queue")
}

/// Persistent UI state for the `wingwalk` speech-bubble overlay, floating activity pill, and
/// interactive **Select Area** marquee box tool.
#[derive(Clone, Debug, Default)]
pub struct CalloutUiState {
    pub active_subject: Option<CalloutSubject>,
    pub anchor_rect: Option<Rect>,
    pub routing: RoutingMode,
    pub follow_up_draft: String,
    pub repair_note_draft: String,
    pub show_council_notes: bool,
    pub app_bundle_path: Option<std::path::PathBuf>,
    /// True while the user is drawing a marquee box on screen (`Select Area` tool active).
    pub selecting_area: bool,
    pub drag_origin: Option<Pos2>,
    pub drag_current: Option<Pos2>,
    /// Region waiting for the next `egui::Event::Screenshot` frame (captured clean without scrim).
    pub pending_capture_region: Option<Rect>,
    /// Optional fixed selection rectangle for deterministic headless doc/preview renders.
    pub preview_selection_rect: Option<Rect>,
    /// User's description of what they see inside the selected box.
    pub area_prompt_draft: String,
    /// True right after capturing a boxed region so the user can describe what to change first.
    pub awaiting_user_description: bool,
}

impl CalloutUiState {
    /// Opens or focuses a callout bubble programmatically (useful for tours, shortcuts, or doc renders).
    pub fn open_subject(&mut self, subject: CalloutSubject, anchor: Option<Rect>) {
        self.active_subject = Some(subject);
        self.anchor_rect = anchor;
        self.awaiting_user_description = false;
    }

    /// Toggles the interactive **Select Area** box-drawing mode.
    pub fn toggle_select_area(&mut self) {
        self.selecting_area = !self.selecting_area;
        self.drag_origin = None;
        self.drag_current = None;
        if self.selecting_area {
            self.active_subject = None;
        }
    }

    /// Dismisses the open speech bubble while letting any running council/repair continue in background.
    pub fn close(&mut self) {
        self.active_subject = None;
        self.awaiting_user_description = false;
    }
}

/// Palette derived automatically from the host `egui::Context` visuals (Dark or Light).
#[derive(Clone, Copy)]
struct OverlayPalette {
    surface: Color32,
    surface_alt: Color32,
    border: Color32,
    text: Color32,
    muted: Color32,
    accent: Color32,
    accent_soft: Color32,
    green: Color32,
    green_soft: Color32,
    amber: Color32,
    amber_soft: Color32,
    red: Color32,
    red_soft: Color32,
}

impl OverlayPalette {
    fn from_ctx(ctx: &egui::Context) -> Self {
        if ctx.style().visuals.dark_mode {
            Self {
                surface: Color32::from_rgb(19, 23, 33),
                surface_alt: Color32::from_rgb(26, 32, 46),
                border: Color32::from_rgb(50, 61, 84),
                text: Color32::from_rgb(238, 242, 250),
                muted: Color32::from_rgb(148, 161, 184),
                accent: Color32::from_rgb(96, 165, 250),
                accent_soft: Color32::from_rgb(24, 41, 74),
                green: Color32::from_rgb(52, 211, 153),
                green_soft: Color32::from_rgb(17, 48, 43),
                amber: Color32::from_rgb(251, 191, 36),
                amber_soft: Color32::from_rgb(54, 40, 18),
                red: Color32::from_rgb(248, 113, 113),
                red_soft: Color32::from_rgb(58, 25, 31),
            }
        } else {
            Self {
                surface: Color32::from_rgb(255, 255, 255),
                surface_alt: Color32::from_rgb(244, 247, 252),
                border: Color32::from_rgb(209, 217, 230),
                text: Color32::from_rgb(15, 23, 42),
                muted: Color32::from_rgb(94, 107, 130),
                accent: Color32::from_rgb(37, 99, 235),
                accent_soft: Color32::from_rgb(232, 240, 254),
                green: Color32::from_rgb(5, 150, 105),
                green_soft: Color32::from_rgb(228, 247, 239),
                amber: Color32::from_rgb(217, 119, 6),
                amber_soft: Color32::from_rgb(254, 243, 224),
                red: Color32::from_rgb(220, 38, 38),
                red_soft: Color32::from_rgb(254, 235, 235),
            }
        }
    }
}

/// Seeds frame-scoped active/running/cached callout metadata at the start of each UI frame.
pub fn begin_frame(ctx: &egui::Context, runtime: &WingwalkRuntime, ui_state: &CalloutUiState) {
    let bg_tasks = runtime.background_tasks();
    let mut running_explain = BTreeMap::new();
    let mut repairs = BTreeMap::new();

    for task in &bg_tasks {
        if task.is_repair {
            if let Some(rep) = runtime.repair_progress(&task.canonical_id) {
                repairs.insert(task.canonical_id.clone(), (rep.phase, rep.started_at_ms));
            }
        } else if task.is_running {
            running_explain.insert(task.canonical_id.clone(), task.started_at_ms);
        }
    }

    let queue = FrameQueue {
        clicked: None,
        active_id: ui_state
            .active_subject
            .as_ref()
            .map(|s| runtime.canonicalize(s.clone()).element_id),
        running_explain,
        repairs,
        anchors: BTreeMap::new(),
    };
    ctx.data_mut(|d| d.insert_temp(frame_queue_id(), queue));
}

/// Toolbar button to toggle Wingwalk's **Select Area** marquee box capture (`Cmd/Ctrl + Shift + S`).
pub fn select_area_button(ui: &mut Ui, ui_state: &mut CalloutUiState) -> Response {
    let pal = OverlayPalette::from_ctx(ui.ctx());
    let active = ui_state.selecting_area || ui_state.preview_selection_rect.is_some();
    let (label, fg, bg, border) = if active {
        (
            "Selecting Area… (Esc)",
            pal.amber,
            pal.amber_soft,
            pal.amber,
        )
    } else {
        (
            "Select Area",
            pal.accent,
            pal.accent_soft,
            pal.accent.gamma_multiply(0.55),
        )
    };

    let resp = ui.add(
        egui::Button::new(egui::RichText::new(label).size(12.0).strong().color(fg))
            .fill(bg)
            .stroke(Stroke::new(1.1, border))
            .corner_radius(CornerRadius::same(8)),
    );
    if resp.clicked() {
        ui_state.toggle_select_area();
    }
    resp.on_hover_text(
        "Draw a box around any UI bug to send a 2x Retina crop to Wingwalk (Cmd/Ctrl+Shift+S)",
    )
}

/// Renders a compact `?` badge next to any metric, header, or panel.
///
/// Pulses with live elapsed seconds if a council deliberation or self-repair for this subject is
/// currently running in the background.
pub fn help_badge(ui: &mut Ui, runtime: &WingwalkRuntime, subject: CalloutSubject) -> Response {
    let canon = runtime.canonicalize(subject);
    let pal = OverlayPalette::from_ctx(ui.ctx());
    let (is_active, explain_started, repair_state) = ui.ctx().data(|d| {
        let q = d
            .get_temp::<FrameQueue>(frame_queue_id())
            .unwrap_or_default();
        (
            q.active_id.as_deref() == Some(canon.element_id.as_str()),
            q.running_explain.get(&canon.element_id).copied(),
            q.repairs.get(&canon.element_id).cloned(),
        )
    });

    let now = now_ms();
    let label = if let Some((phase, started)) = &repair_state {
        let secs = now.saturating_sub(*started) / 1000;
        match phase {
            RepairPhase::Completed => "Fixed".to_owned(),
            RepairPhase::Failed => "Err".to_owned(),
            _ => format!("Fix {secs}s"),
        }
    } else if let Some(started) = explain_started {
        format!("{}s", now.saturating_sub(started) / 1000)
    } else {
        "?".to_owned()
    };

    let (fg, bg, border) = if let Some((phase, _)) = &repair_state {
        match phase {
            RepairPhase::Completed => (pal.green, pal.green_soft, pal.green),
            RepairPhase::Failed => (pal.red, pal.red_soft, pal.red),
            _ => (pal.amber, pal.amber_soft, pal.amber),
        }
    } else if explain_started.is_some() || is_active {
        (pal.accent, pal.accent_soft, pal.accent)
    } else {
        (pal.muted, pal.surface_alt, pal.border)
    };

    let btn_size = Vec2::new(if label.len() > 2 { 52.0 } else { 22.0 }, 22.0);
    let (rect, resp) = ui.allocate_exact_size(btn_size, Sense::click());
    let p = ui.painter();
    p.rect_filled(rect, CornerRadius::same(11), bg);
    p.rect_stroke(
        rect,
        CornerRadius::same(11),
        Stroke::new(
            if resp.hovered() || is_active {
                1.4
            } else {
                1.0
            },
            border,
        ),
        StrokeKind::Inside,
    );
    p.text(
        rect.center(),
        Align2::CENTER_CENTER,
        label,
        egui::FontId::proportional(11.5),
        fg,
    );

    if explain_started.is_some() || repair_state.as_ref().is_some_and(|(ph, _)| ph.is_active()) {
        ui.ctx()
            .request_repaint_after(std::time::Duration::from_millis(250));
    }

    let id = canon.element_id.clone();
    ui.ctx().data_mut(|d| {
        let mut q = d
            .get_temp::<FrameQueue>(frame_queue_id())
            .unwrap_or_default();
        q.anchors.insert(id, rect);
        if resp.clicked() {
            q.clicked = Some((rect, canon));
        }
        d.insert_temp(frame_queue_id(), q);
    });

    resp.on_hover_text("Click to explain or self-repair with Wingwalk")
}

/// Renders a high-contrast **"Explain & Fix"** button for warning banners, alerts, or error cards.
pub fn alert_action_button(
    ui: &mut Ui,
    runtime: &WingwalkRuntime,
    subject: CalloutSubject,
    label: &str,
) -> Response {
    let canon = runtime.canonicalize(subject);
    let pal = OverlayPalette::from_ctx(ui.ctx());
    let resp = ui.add(
        egui::Button::new(
            egui::RichText::new(label)
                .size(12.0)
                .strong()
                .color(pal.amber),
        )
        .fill(pal.amber_soft)
        .stroke(Stroke::new(1.1, pal.amber.gamma_multiply(0.65)))
        .corner_radius(CornerRadius::same(8)),
    );

    let rect = resp.rect;
    let id = canon.element_id.clone();
    ui.ctx().data_mut(|d| {
        let mut q = d
            .get_temp::<FrameQueue>(frame_queue_id())
            .unwrap_or_default();
        q.anchors.insert(id, rect);
        if resp.clicked() {
            q.clicked = Some((rect, canon));
        }
        d.insert_temp(frame_queue_id(), q);
    });
    resp
}

/// Renders the **Select Area** marquee overlay (if active), processes screenshot capture events,
/// draws the anchored **Speech-Bubble Callout**, and draws the **Floating Activity Pill**.
pub fn render_overlay(
    ctx: &egui::Context,
    runtime: &WingwalkRuntime,
    ui_state: &mut CalloutUiState,
    app_context: &Value,
) {
    // Keyboard shortcuts: Cmd/Ctrl+Shift+S toggles Select Area; Esc cancels.
    let (toggle_shortcut, esc_pressed) = ctx.input(|i| {
        let toggle = i.key_pressed(Key::S)
            && i.modifiers
                .matches_logically(Modifiers::COMMAND | Modifiers::SHIFT);
        let esc = i.key_pressed(Key::Escape);
        (toggle, esc)
    });
    if toggle_shortcut {
        ui_state.toggle_select_area();
    } else if esc_pressed && ui_state.selecting_area {
        ui_state.selecting_area = false;
        ui_state.drag_origin = None;
        ui_state.drag_current = None;
    }

    // Intercept viewport screenshot reply if a box capture was requested on the previous frame.
    if let Some(region_rect) = ui_state.pending_capture_region {
        let captured = ctx.input(|i| {
            i.events.iter().find_map(|ev| {
                if let egui::Event::Screenshot { image, .. } = ev {
                    let rgba: Vec<u8> = image.pixels.iter().flat_map(|c| c.to_array()).collect();
                    Some((image.width() as u32, image.height() as u32, rgba))
                } else {
                    None
                }
            })
        });
        if let Some((w, h, rgba)) = captured {
            ui_state.pending_capture_region = None;
            let scale = ctx.pixels_per_point();
            if let Ok(frame) = CapturedFrame::from_rgba(w, h, scale, rgba) {
                let region = SelectionRegion::new(
                    region_rect.min.x,
                    region_rect.min.y,
                    region_rect.width(),
                    region_rect.height(),
                    scale,
                );
                let out_dir = std::env::temp_dir().join("wingwalk-captures");
                let nonce = CAPTURE_NONCE.fetch_add(1, Ordering::Relaxed);
                let stem = format!("area-{}-{nonce}", std::process::id());
                if let Ok(att) = frame.crop_and_annotate(region, &out_dir, &stem) {
                    let elem_id = format!("visual:region:{nonce}");
                    let subject = CalloutSubject::visual_region(
                        elem_id,
                        "Selected Screen Area",
                        "User drew a marquee box around this UI region for inspection & repair.",
                        att,
                    );
                    ui_state.active_subject = Some(subject);
                    ui_state.anchor_rect = Some(region_rect);
                    ui_state.awaiting_user_description = true;
                    ui_state.area_prompt_draft.clear();
                }
            }
        }
    }

    if ui_state.selecting_area || ui_state.preview_selection_rect.is_some() {
        render_select_area_overlay(ctx, ui_state);
        return;
    }

    let clicked = ctx.data_mut(|d| {
        let mut q = d
            .get_temp::<FrameQueue>(frame_queue_id())
            .unwrap_or_default();
        let taken = q.clicked.take();
        if let Some(ref active) = ui_state.active_subject {
            let canon_id = runtime.canonicalize(active.clone()).element_id;
            if let Some(anchor) = q.anchors.get(&canon_id) {
                ui_state.anchor_rect = Some(*anchor);
            }
        }
        d.insert_temp(frame_queue_id(), q);
        taken
    });

    if let Some((rect, subject)) = clicked {
        let same_open = ui_state
            .active_subject
            .as_ref()
            .is_some_and(|s| s.element_id == subject.element_id);
        if same_open {
            ui_state.close();
        } else {
            ui_state.active_subject = Some(subject.clone());
            ui_state.anchor_rect = Some(rect);
            ui_state.awaiting_user_description = false;
            runtime.request_explain(
                subject,
                ui_state.routing.clone(),
                None,
                app_context.clone(),
                false,
            );
        }
    }

    let bg_tasks = runtime.background_tasks();
    if let Some(active) = ui_state.active_subject.clone() {
        render_callout_bubble(ctx, runtime, ui_state, &active, &bg_tasks, app_context);
    }
    render_background_pill(ctx, runtime, ui_state, &bg_tasks);
}

fn render_select_area_overlay(ctx: &egui::Context, ui_state: &mut CalloutUiState) {
    let pal = OverlayPalette::from_ctx(ctx);
    let screen = ctx.screen_rect();
    let scale = ctx.pixels_per_point();

    egui::Area::new(Id::new("wingwalk_select_area_layer"))
        .fixed_pos(screen.min)
        .order(Order::Foreground)
        .show(ctx, |ui| {
            let resp = ui.allocate_rect(screen, Sense::drag());

            if ui_state.preview_selection_rect.is_none() {
                if resp.drag_started() {
                    ui_state.drag_origin = resp.interact_pointer_pos();
                    ui_state.drag_current = ui_state.drag_origin;
                } else if resp.dragged() {
                    ui_state.drag_current = resp.interact_pointer_pos();
                } else if resp.drag_stopped() {
                    if let (Some(a), Some(b)) = (ui_state.drag_origin, ui_state.drag_current) {
                        let rect = Rect::from_two_pos(a, b).intersect(screen);
                        if rect.width() >= 12.0 && rect.height() >= 12.0 {
                            ui_state.pending_capture_region = Some(rect);
                            ui_state.selecting_area = false;
                            ui_state.drag_origin = None;
                            ui_state.drag_current = None;
                            ctx.send_viewport_cmd(ViewportCommand::Screenshot(
                                egui::UserData::default(),
                            ));
                            return;
                        }
                    }
                    ui_state.drag_origin = None;
                    ui_state.drag_current = None;
                }
            }

            let active_rect = ui_state.preview_selection_rect.or_else(|| {
                match (ui_state.drag_origin, ui_state.drag_current) {
                    (Some(a), Some(b)) => Some(Rect::from_two_pos(a, b).intersect(screen)),
                    _ => None,
                }
            });

            let p = ui.painter();
            let scrim = Color32::from_rgba_unmultiplied(8, 11, 18, 145);

            if let Some(sel) = active_rect {
                // Draw 4 surrounding scrim rects so the selected box itself remains 100% bright & crisp.
                let top = Rect::from_min_max(screen.min, Pos2::new(screen.max.x, sel.min.y));
                let bottom = Rect::from_min_max(Pos2::new(screen.min.x, sel.max.y), screen.max);
                let left = Rect::from_min_max(
                    Pos2::new(screen.min.x, sel.min.y),
                    Pos2::new(sel.min.x, sel.max.y),
                );
                let right = Rect::from_min_max(
                    Pos2::new(sel.max.x, sel.min.y),
                    Pos2::new(screen.max.x, sel.max.y),
                );
                for quad in [top, bottom, left, right] {
                    if quad.width() > 0.0 && quad.height() > 0.0 {
                        p.rect_filled(quad, CornerRadius::ZERO, scrim);
                    }
                }

                // Glowing amber box + corner handles
                p.rect_stroke(
                    sel,
                    CornerRadius::same(4),
                    Stroke::new(2.2, pal.amber),
                    StrokeKind::Outside,
                );
                for corner in [
                    sel.left_top(),
                    sel.right_top(),
                    sel.left_bottom(),
                    sel.right_bottom(),
                ] {
                    p.circle_filled(corner, 5.0, pal.amber);
                }

                let px_w = (sel.width() * scale).round() as u32;
                let px_h = (sel.height() * scale).round() as u32;
                let dim_text = format!(
                    "{}×{} pt · {px_w}×{px_h} px @ {scale:.1}x Retina",
                    sel.width().round() as u32,
                    sel.height().round() as u32
                );
                let badge_pos = Pos2::new(
                    sel.left()
                        .clamp(screen.left() + 12.0, screen.right() - 282.0),
                    (sel.bottom() + 10.0).min(screen.bottom() - 36.0),
                );
                let badge_rect = Rect::from_min_size(badge_pos, Vec2::new(268.0, 26.0));
                p.rect_filled(
                    badge_rect,
                    CornerRadius::same(8),
                    Color32::from_rgb(15, 20, 30),
                );
                p.rect_stroke(
                    badge_rect,
                    CornerRadius::same(8),
                    Stroke::new(1.1, pal.amber),
                    StrokeKind::Inside,
                );
                p.text(
                    badge_rect.center(),
                    Align2::CENTER_CENTER,
                    dim_text,
                    egui::FontId::monospace(11.0),
                    pal.amber,
                );
            } else {
                p.rect_filled(screen, CornerRadius::ZERO, scrim);
            }
        });

    // Top instruction banner
    egui::Area::new(Id::new("wingwalk_select_banner"))
        .anchor(Align2::CENTER_TOP, Vec2::new(0.0, 18.0))
        .order(Order::Tooltip)
        .show(ctx, |ui| {
            Frame::new()
                .fill(Color32::from_rgb(17, 22, 34))
                .stroke(Stroke::new(1.3, pal.amber))
                .corner_radius(CornerRadius::same(20))
                .inner_margin(Margin::symmetric(16, 8))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            egui::RichText::new("WINGWALK SELECT AREA")
                                .size(11.5)
                                .strong()
                                .color(pal.amber),
                        );
                        ui.label(
                            egui::RichText::new(
                                "Drag a box around what looks wrong · Release to attach 2x Retina crop · Esc to cancel",
                            )
                            .size(12.0)
                            .color(Color32::from_rgb(236, 241, 249)),
                        );
                    });
                });
        });
}

fn render_callout_bubble(
    ctx: &egui::Context,
    runtime: &WingwalkRuntime,
    ui_state: &mut CalloutUiState,
    subject: &CalloutSubject,
    bg_tasks: &[BackgroundTaskSummary],
    app_context: &Value,
) {
    let pal = OverlayPalette::from_ctx(ctx);
    let canon = runtime.canonicalize(subject.clone());
    let session = runtime.explain_session(&canon.element_id);
    let repair = runtime.repair_progress(&canon.element_id);

    let screen = ctx.screen_rect();
    let bubble_w = 472.0_f32.min(screen.width() - 32.0);
    let anchor = ui_state
        .anchor_rect
        .unwrap_or(Rect::from_center_size(screen.center(), Vec2::splat(24.0)));
    let pos_x = (anchor.center().x - bubble_w * 0.5)
        .clamp(screen.left() + 16.0, screen.right() - bubble_w - 16.0);
    let pos_y = if anchor.bottom() + 450.0 <= screen.bottom() - 16.0 {
        anchor.bottom() + 10.0
    } else {
        (anchor.top() - 430.0).max(screen.top() + 56.0)
    };

    let mut close_clicked = false;
    let mut trigger_repair: Option<crate::subject::Diagnosis> = None;
    let mut trigger_followup: Option<String> = None;
    let mut trigger_area_inspect: Option<String> = None;
    let mut switch_to: Option<CalloutSubject> = None;

    egui::Area::new(Id::new("wingwalk_callout_popover"))
        .fixed_pos(Pos2::new(pos_x, pos_y))
        .order(Order::Foreground)
        .show(ctx, |ui| {
            Frame::new()
                .fill(pal.surface)
                .stroke(Stroke::new(
                    1.3,
                    if canon.is_warning_or_error {
                        pal.amber.gamma_multiply(0.75)
                    } else {
                        pal.accent.gamma_multiply(0.65)
                    },
                ))
                .corner_radius(CornerRadius::same(14))
                .inner_margin(Margin::same(18))
                .shadow(egui::epaint::Shadow {
                    offset: [0, 12],
                    blur: 28,
                    spread: 0,
                    color: Color32::from_black_alpha(if ctx.style().visuals.dark_mode {
                        150
                    } else {
                        48
                    }),
                })
                .show(ui, |ui| {
                    ui.set_width(bubble_w - 36.0);

                    // Header row
                    ui.horizontal(|ui| {
                        let badge_fg = if canon.is_warning_or_error {
                            pal.amber
                        } else {
                            pal.accent
                        };
                        let badge_bg = if canon.is_warning_or_error {
                            pal.amber_soft
                        } else {
                            pal.accent_soft
                        };
                        Frame::new()
                            .fill(badge_bg)
                            .stroke(Stroke::new(1.0, badge_fg.gamma_multiply(0.45)))
                            .corner_radius(CornerRadius::same(10))
                            .inner_margin(Margin::symmetric(8, 3))
                            .show(ui, |ui| {
                                ui.label(
                                    egui::RichText::new(if canon.visual.is_some() {
                                        "WINGWALK · VISION"
                                    } else if canon.is_warning_or_error {
                                        "WINGWALK · ALERT"
                                    } else {
                                        "WINGWALK · ?"
                                    })
                                    .size(10.5)
                                    .strong()
                                    .color(badge_fg),
                                );
                            });
                        ui.add_space(6.0);
                        ui.label(
                            egui::RichText::new(&canon.category)
                                .size(11.5)
                                .color(pal.muted),
                        );

                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui
                                .add(
                                    egui::Button::new(
                                        egui::RichText::new("×").size(15.0).color(pal.muted),
                                    )
                                    .fill(Color32::TRANSPARENT)
                                    .stroke(Stroke::NONE),
                                )
                                .clicked()
                            {
                                close_clicked = true;
                            }
                            Frame::new()
                                .fill(pal.surface_alt)
                                .stroke(Stroke::new(1.0, pal.border))
                                .corner_radius(CornerRadius::same(8))
                                .inner_margin(Margin::symmetric(7, 2))
                                .show(ui, |ui| {
                                    ui.label(
                                        egui::RichText::new("Continues in BG")
                                            .size(10.0)
                                            .color(pal.muted),
                                    );
                                });
                        });
                    });

                    ui.add_space(8.0);
                    ui.label(
                        egui::RichText::new(&canon.title)
                            .size(16.0)
                            .strong()
                            .color(pal.text),
                    );
                    ui.label(
                        egui::RichText::new(&canon.current_value)
                            .monospace()
                            .size(11.5)
                            .color(pal.muted),
                    );

                    // Visual attachment badge when captured via Select Area
                    if let Some(ref vis) = canon.visual {
                        ui.add_space(8.0);
                        Frame::new()
                            .fill(pal.accent_soft)
                            .stroke(Stroke::new(1.0, pal.accent.gamma_multiply(0.45)))
                            .corner_radius(CornerRadius::same(8))
                            .inner_margin(Margin::symmetric(10, 6))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.label(
                                        egui::RichText::new("2x Retina Crop Attached")
                                            .size(11.5)
                                            .strong()
                                            .color(pal.accent),
                                    );
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        ui.label(
                                            egui::RichText::new(format!(
                                                "{}×{} px + Full Frame",
                                                vis.crop_width_px, vis.crop_height_px
                                            ))
                                            .monospace()
                                            .size(10.5)
                                            .color(pal.muted),
                                        );
                                    });
                                });
                            });
                    }

                    // Other active background jobs strip
                    let others: Vec<&BackgroundTaskSummary> = bg_tasks
                        .iter()
                        .filter(|t| t.canonical_id != canon.element_id && t.is_running)
                        .collect();
                    if !others.is_empty() {
                        ui.add_space(6.0);
                        ui.horizontal_wrapped(|ui| {
                            for other in others {
                                let secs = now_ms().saturating_sub(other.started_at_ms) / 1000;
                                if ui
                                    .small_button(format!("↻ {} ({secs}s)", other.subject.title))
                                    .clicked()
                                {
                                    switch_to = Some(other.subject.clone());
                                }
                            }
                        });
                    }

                    ui.add_space(10.0);
                    ui.separator();
                    ui.add_space(10.0);

                    if ui_state.awaiting_user_description && session.is_none() {
                        ui.label(
                            egui::RichText::new("Describe what you're seeing or want changed:")
                                .size(12.5)
                                .strong()
                                .color(pal.text),
                        );
                        ui.add_space(6.0);
                        ui.add(
                            egui::TextEdit::multiline(&mut ui_state.area_prompt_draft)
                                .hint_text("e.g. \"The altitude banner shows 108,240 ft instead of 33,000 ft — find why and fix it.\"")
                                .desired_rows(3)
                                .desired_width(ui.available_width()),
                        );
                        ui.add_space(8.0);
                        ui.horizontal(|ui| {
                            if ui
                                .add(
                                    egui::Button::new(
                                        egui::RichText::new("Inspect Box & Plan Fix")
                                            .size(12.5)
                                            .strong()
                                            .color(Color32::WHITE),
                                    )
                                    .fill(pal.accent)
                                    .corner_radius(CornerRadius::same(8))
                                    .min_size(Vec2::new(175.0, 32.0)),
                                )
                                .clicked()
                            {
                                let msg = if ui_state.area_prompt_draft.trim().is_empty() {
                                    "Inspect the boxed UI region and explain or fix any visual or data bug.".to_owned()
                                } else {
                                    ui_state.area_prompt_draft.trim().to_owned()
                                };
                                trigger_area_inspect = Some(msg);
                            }
                        });
                    } else if let Some(ref rep) = repair
                        && rep.phase != RepairPhase::Idle
                    {
                        render_repair_section(ui, pal, rep, ui_state.app_bundle_path.as_deref());
                    } else if let Some(ref sess) = session {
                        if sess.loading {
                            let secs = now_ms().saturating_sub(sess.started_at_ms) / 1000;
                            ui.horizontal(|ui| {
                                ui.spinner();
                                ui.label(
                                    egui::RichText::new(format!(
                                        "Convening council ({secs}s) — safe to close; keeps running in background…"
                                    ))
                                    .size(12.5)
                                    .color(pal.accent),
                                );
                            });
                            ctx.request_repaint_after(std::time::Duration::from_millis(200));
                        } else if let Some(ref err) = sess.error {
                            ui.label(
                                egui::RichText::new(format!("Council error: {err}"))
                                    .size(12.5)
                                    .color(pal.red),
                            );
                        } else if let Some(ref diag) = sess.diagnosis {
                            Frame::new()
                                .fill(pal.surface_alt)
                                .stroke(Stroke::new(1.0, pal.border))
                                .corner_radius(CornerRadius::same(10))
                                .inner_margin(Margin::same(12))
                                .show(ui, |ui| {
                                    ui.label(
                                        egui::RichText::new(&diag.seat_summary)
                                            .size(10.5)
                                            .strong()
                                            .color(pal.accent),
                                    );
                                    ui.add_space(3.0);
                                    ui.label(
                                        egui::RichText::new(&diag.headline)
                                            .size(13.5)
                                            .strong()
                                            .color(pal.text),
                                    );
                                    ui.add_space(5.0);
                                    ui.label(
                                        egui::RichText::new(&diag.what_happened)
                                            .size(12.0)
                                            .color(pal.muted),
                                    );
                                });

                            if !diag.seat_notes.is_empty() {
                                ui.add_space(8.0);
                                for note in &diag.seat_notes {
                                    ui.horizontal_wrapped(|ui| {
                                        ui.label(
                                            egui::RichText::new(format!(
                                                "{} ({})",
                                                note.office, note.adapter
                                            ))
                                            .monospace()
                                            .size(11.0)
                                            .strong()
                                            .color(pal.accent),
                                        );
                                        ui.label(
                                            egui::RichText::new(&note.summary)
                                                .size(11.5)
                                                .color(pal.muted),
                                        );
                                    });
                                }
                            }

                            if diag.can_fix {
                                ui.add_space(10.0);
                                Frame::new()
                                    .fill(pal.amber_soft)
                                    .stroke(Stroke::new(1.0, pal.amber.gamma_multiply(0.45)))
                                    .corner_radius(CornerRadius::same(10))
                                    .inner_margin(Margin::same(12))
                                    .show(ui, |ui| {
                                        ui.label(
                                            egui::RichText::new(format!(
                                                "Proposed Fix · {}",
                                                diag.fix_title
                                            ))
                                            .size(12.5)
                                            .strong()
                                            .color(pal.amber),
                                        );
                                        if !diag.fix_plan.is_empty() {
                                            ui.add_space(4.0);
                                            ui.label(
                                                egui::RichText::new(&diag.fix_plan)
                                                    .size(11.5)
                                                    .color(pal.text),
                                            );
                                        }
                                    });

                                ui.add_space(10.0);
                                ui.horizontal(|ui| {
                                    if ui
                                        .add(
                                            egui::Button::new(
                                                egui::RichText::new("Approve Fix & Wingwalk")
                                                    .size(13.0)
                                                    .strong()
                                                    .color(Color32::WHITE),
                                            )
                                            .fill(Color32::from_rgb(217, 119, 6))
                                            .corner_radius(CornerRadius::same(8))
                                            .min_size(Vec2::new(190.0, 34.0)),
                                        )
                                        .clicked()
                                    {
                                        trigger_repair = Some(diag.clone());
                                    }

                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        if diag.requires_relaunch {
                                            ui.label(
                                                egui::RichText::new("test · build · sign · relaunch")
                                                    .monospace()
                                                    .size(10.5)
                                                    .color(pal.muted),
                                            );
                                        }
                                    });
                                });
                            }

                            ui.add_space(8.0);
                            ui.horizontal(|ui| {
                                let edit = ui.add(
                                    egui::TextEdit::singleline(&mut ui_state.follow_up_draft)
                                        .hint_text("Ask a follow-up question…")
                                        .desired_width(ui.available_width() - 68.0),
                                );
                                let enter = edit.lost_focus()
                                    && ui.input(|i| i.key_pressed(egui::Key::Enter));
                                if (ui.button("Ask").clicked() || enter)
                                    && !ui_state.follow_up_draft.trim().is_empty()
                                {
                                    trigger_followup =
                                        Some(ui_state.follow_up_draft.trim().to_owned());
                                    ui_state.follow_up_draft.clear();
                                }
                            });
                        }
                    }
                });
        });

    if close_clicked {
        ui_state.close();
    } else if let Some(next) = switch_to {
        ui_state.active_subject = Some(next);
        ui_state.awaiting_user_description = false;
    } else if let Some(desc) = trigger_area_inspect {
        ui_state.awaiting_user_description = false;
        let mut updated = canon;
        updated.ui_hint = desc.clone();
        ui_state.active_subject = Some(updated.clone());
        runtime.request_explain(
            updated,
            ui_state.routing.clone(),
            Some(desc),
            app_context.clone(),
            true,
        );
    } else if let Some(diag) = trigger_repair {
        let note = (!ui_state.repair_note_draft.trim().is_empty())
            .then(|| ui_state.repair_note_draft.trim().to_owned());
        runtime.request_repair(canon, diag, ui_state.routing.clone(), note);
    } else if let Some(prompt) = trigger_followup {
        runtime.request_explain(
            canon,
            ui_state.routing.clone(),
            Some(prompt),
            app_context.clone(),
            true,
        );
    }
}

fn render_repair_section(
    ui: &mut Ui,
    pal: OverlayPalette,
    rep: &crate::subject::RepairProgress,
    bundle_path: Option<&std::path::Path>,
) {
    let frac = match rep.phase {
        RepairPhase::Idle => 0.0,
        RepairPhase::DeliberatingFixPlan => 0.2,
        RepairPhase::PatchingSource => 0.45,
        RepairPhase::TestingAndBuilding => 0.72,
        RepairPhase::SigningAndInstalling => 0.9,
        RepairPhase::Relaunching | RepairPhase::Completed => 1.0,
        RepairPhase::Failed => 1.0,
    };
    let bar_color = match rep.phase {
        RepairPhase::Failed => pal.red,
        RepairPhase::Completed | RepairPhase::Relaunching => pal.green,
        _ => pal.amber,
    };

    ui.horizontal(|ui| {
        if rep.phase.is_active() {
            ui.spinner();
        }
        ui.label(
            egui::RichText::new(&rep.status_line)
                .size(13.0)
                .strong()
                .color(bar_color),
        );
    });
    ui.add_space(8.0);

    let (bar_rect, _) =
        ui.allocate_exact_size(Vec2::new(ui.available_width(), 8.0), Sense::hover());
    let p = ui.painter_at(bar_rect);
    p.rect_filled(
        bar_rect,
        CornerRadius::same(4),
        pal.border.gamma_multiply(0.6),
    );
    let mut fill = bar_rect;
    fill.set_width(bar_rect.width() * frac);
    p.rect_filled(fill, CornerRadius::same(4), bar_color);

    if !rep.files_modified.is_empty() {
        ui.add_space(10.0);
        Frame::new()
            .fill(pal.surface_alt)
            .stroke(Stroke::new(1.0, pal.border))
            .corner_radius(CornerRadius::same(8))
            .inner_margin(Margin::same(10))
            .show(ui, |ui| {
                ui.label(
                    egui::RichText::new("Modified Files & Gate Status")
                        .size(11.5)
                        .strong()
                        .color(pal.text),
                );
                ui.add_space(4.0);
                for file in &rep.files_modified {
                    ui.label(
                        egui::RichText::new(format!("• {file}"))
                            .monospace()
                            .size(11.5)
                            .color(pal.green),
                    );
                }
                if let Some(ref note) = rep.verification_note {
                    ui.add_space(4.0);
                    ui.label(
                        egui::RichText::new(format!("PASS · {note}"))
                            .size(11.5)
                            .color(pal.green),
                    );
                }
            });
    }

    if let Some(ref summary) = rep.summary {
        ui.add_space(8.0);
        ui.label(egui::RichText::new(summary).size(12.0).color(pal.text));
    }

    if let Some(ref err) = rep.error {
        ui.add_space(8.0);
        ui.label(egui::RichText::new(err).size(12.0).color(pal.red));
    }

    if rep.phase == RepairPhase::Completed
        && ui.button("Relaunch Now").clicked()
        && relaunch_current_app(bundle_path).is_ok()
    {
        std::process::exit(0);
    }

    if rep.phase.is_active() {
        ui.ctx()
            .request_repaint_after(std::time::Duration::from_millis(200));
    }
}

fn render_background_pill(
    ctx: &egui::Context,
    runtime: &WingwalkRuntime,
    ui_state: &mut CalloutUiState,
    bg_tasks: &[BackgroundTaskSummary],
) {
    let active_id = ui_state
        .active_subject
        .as_ref()
        .map(|s| runtime.canonicalize(s.clone()).element_id);

    let visible: Vec<&BackgroundTaskSummary> = bg_tasks
        .iter()
        .filter(|t| active_id.as_deref() != Some(t.canonical_id.as_str()))
        .collect();
    if visible.is_empty() {
        return;
    }

    let pal = OverlayPalette::from_ctx(ctx);
    let first = visible[0];
    let secs = now_ms().saturating_sub(first.started_at_ms) / 1000;
    let running_count = visible.iter().filter(|t| t.is_running).count();

    let (fg, bg, border) = if first.is_error {
        (pal.red, pal.red_soft, pal.red)
    } else if running_count > 0 {
        (pal.amber, pal.surface, pal.amber.gamma_multiply(0.75))
    } else {
        (pal.green, pal.surface, pal.green.gamma_multiply(0.75))
    };

    let text = if running_count > 0 {
        format!(
            "{} · {} running ({secs}s) · Click to inspect",
            first.subject.title, running_count
        )
    } else {
        format!(
            "{} · Ready ({secs}s) · Click to inspect",
            first.subject.title
        )
    };

    egui::Area::new(Id::new("wingwalk_bg_pill"))
        .anchor(Align2::RIGHT_BOTTOM, Vec2::new(-20.0, -20.0))
        .order(Order::Foreground)
        .show(ctx, |ui| {
            let resp = ui.add(
                egui::Button::new(egui::RichText::new(text).size(12.0).strong().color(fg))
                    .fill(bg)
                    .stroke(Stroke::new(1.3, border))
                    .corner_radius(CornerRadius::same(18)),
            );
            if resp.clicked() {
                ui_state.active_subject = Some(first.subject.clone());
            }
        });

    if running_count > 0 {
        ctx.request_repaint_after(std::time::Duration::from_millis(250));
    }
}
