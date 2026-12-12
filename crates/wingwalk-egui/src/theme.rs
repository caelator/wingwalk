//! Token-driven `egui` theme adapter consuming `wingwalk-tokens` with zero hardcoded palettes.

use egui::{Color32, CornerRadius, Frame, Margin, RichText, Stroke, Vec2, Visuals};
use wingwalk_protocol::risk::RiskTier;
use wingwalk_tokens::{
    BadgeTokens, ELEVATION, MOTION, RADII, Rgb, SPACING, SensorBadgeTokens, TARGETS, TYPOGRAPHY,
    ThemeKind, ThemeTokens,
};

#[must_use]
pub const fn rgb(c: Rgb) -> Color32 {
    Color32::from_rgb(c.r, c.g, c.b)
}

#[must_use]
pub fn rgb_alpha(c: Rgb, alpha_0_to_1: f32) -> Color32 {
    let a = (alpha_0_to_1.clamp(0.0, 1.0) * 255.0).round() as u8;
    Color32::from_rgba_unmultiplied(c.r, c.g, c.b, a)
}

#[must_use]
pub fn min_hit_height() -> f32 {
    f32::from(TARGETS.min_hit_px)
}

#[must_use]
pub fn scrim_color(theme: ThemeKind, t: &ThemeTokens) -> Color32 {
    let alpha = match theme {
        ThemeKind::Light => ELEVATION.scrim_alpha_light,
        ThemeKind::Dark | ThemeKind::HighContrast => ELEVATION.scrim_alpha_dark,
    };
    rgb_alpha(t.bg_canvas, alpha)
}

#[must_use]
pub const fn risk_badge(t: &ThemeTokens, tier: RiskTier) -> BadgeTokens {
    match tier {
        RiskTier::T0ReadOnly => t.risk_tiers.t0_read_only,
        RiskTier::T1LocalSource => t.risk_tiers.t1_local,
        RiskTier::T2HighImpact => t.risk_tiers.t2_high_impact,
        RiskTier::T3CriticalBlastRadius => t.risk_tiers.t3_critical,
    }
}

pub fn card_frame(bg: Rgb, border: Rgb, radius: u16) -> Frame {
    Frame::NONE
        .fill(rgb(bg))
        .stroke(Stroke::new(1.0, rgb(border)))
        .corner_radius(CornerRadius::same(radius.min(255) as u8))
        .inner_margin(Margin::same(SPACING.s2 as i8))
}

#[must_use]
pub fn text(s: impl Into<String>, size_px: f32, fg: Rgb) -> RichText {
    RichText::new(s).size(size_px).color(rgb(fg))
}

fn style_widget(w: &mut egui::style::WidgetVisuals, bg: Rgb, fg: Rgb, border: Rgb, bw: f32) {
    w.bg_fill = rgb(bg);
    w.fg_stroke = Stroke::new(1.0, rgb(fg));
    w.bg_stroke = Stroke::new(bw, rgb(border));
}

#[derive(Clone)]
struct CachedScopedStyle {
    key: (ThemeKind, bool),
    base_ptr: usize,
    style: std::sync::Arc<egui::Style>,
}

/// Builds (and caches per-`Context`) a token-driven `egui::Style` scoped to Wingwalk panels
/// without mutating host globals or cloning `egui::Style` every frame.
#[must_use]
pub fn scoped_style(
    ctx: &egui::Context,
    theme: ThemeKind,
    reduced_motion: bool,
) -> std::sync::Arc<egui::Style> {
    let base = ctx.style();
    let base_ptr = std::sync::Arc::as_ptr(&base) as usize;
    let key = (theme, reduced_motion);
    let cache_id = egui::Id::new("wingwalk_cached_scoped_style");
    if let Some(cached) = ctx.data(|d| d.get_temp::<CachedScopedStyle>(cache_id))
        && cached.key == key
        && cached.base_ptr == base_ptr
    {
        return cached.style;
    }
    let mut style = (*base).clone();
    populate_style(&mut style, theme, reduced_motion);
    let arc = std::sync::Arc::new(style);
    ctx.data_mut(|d| {
        d.insert_temp(
            cache_id,
            CachedScopedStyle {
                key,
                base_ptr,
                style: std::sync::Arc::clone(&arc),
            },
        );
    });
    arc
}

/// Applies `wingwalk-tokens` visuals globally to an `egui::Context` (opt-in for standalone hosts).
pub fn apply_theme(
    ctx: &egui::Context,
    theme: ThemeKind,
    reduced_motion: bool,
) -> &'static ThemeTokens {
    ctx.style_mut(|s| populate_style(s, theme, reduced_motion));
    theme.tokens()
}

pub fn window_frame(t: &ThemeTokens) -> Frame {
    Frame::window(&egui::Style::default())
        .fill(rgb(t.bg_elevated))
        .stroke(Stroke::new(1.0, rgb(t.border_strong)))
        .corner_radius(CornerRadius::same(RADII.md as u8))
}

fn populate_style(s: &mut egui::Style, theme: ThemeKind, reduced_motion: bool) {
    let t = theme.tokens();
    let mut v = match theme {
        ThemeKind::Light => Visuals::light(),
        ThemeKind::Dark | ThemeKind::HighContrast => Visuals::dark(),
    };
    v.panel_fill = rgb(t.bg_panel);
    v.window_fill = rgb(t.bg_elevated);
    v.extreme_bg_color = rgb(t.bg_input);
    v.faint_bg_color = rgb(t.bg_canvas);
    v.override_text_color = Some(rgb(t.text_primary));
    v.window_corner_radius = CornerRadius::same(RADII.md as u8);
    v.window_stroke = Stroke::new(1.0, rgb(t.border_strong));
    v.selection.bg_fill = rgb(t.accent_soft);
    v.selection.stroke = Stroke::new(f32::from(TARGETS.focus_ring_width_px), rgb(t.focus_ring));
    style_widget(
        &mut v.widgets.noninteractive,
        t.bg_panel,
        t.text_primary,
        t.border_subtle,
        1.0,
    );
    style_widget(
        &mut v.widgets.inactive,
        t.bg_input,
        t.text_primary,
        t.border_strong,
        1.0,
    );
    style_widget(
        &mut v.widgets.hovered,
        t.accent_soft,
        t.accent_soft_fg,
        t.focus_ring,
        1.5,
    );
    style_widget(
        &mut v.widgets.active,
        t.accent,
        t.accent_fg,
        t.focus_ring,
        2.0,
    );
    s.visuals = v;
    s.spacing.item_spacing = Vec2::new(f32::from(SPACING.s2), f32::from(SPACING.s2));
    s.spacing.interact_size.y = min_hit_height();
    let ms = if reduced_motion {
        MOTION.reduced_motion.fast_ms
    } else {
        MOTION.fast_ms
    };
    s.animation_time = f32::from(ms) / 1000.0;
}

/// Renders a high-contrast semantic badge pill from `BadgeTokens`.
pub fn draw_badge(ui: &mut egui::Ui, label: &str, badge: BadgeTokens) {
    Frame::NONE
        .fill(rgb(badge.bg))
        .stroke(Stroke::new(1.0, rgb(badge.border)))
        .corner_radius(CornerRadius::same(RADII.sm as u8))
        .inner_margin(Margin::symmetric(SPACING.s2 as i8, SPACING.s1 as i8))
        .show(ui, |ui| {
            ui.label(text(label, TYPOGRAPHY.scale.label.size_px, badge.fg).strong());
        });
}

/// Renders a live sensor / mode pill with a contrasting status dot from `SensorBadgeTokens`.
pub fn draw_sensor_pill(ui: &mut egui::Ui, label: &str, sensor: SensorBadgeTokens) {
    Frame::NONE
        .fill(rgb(sensor.bg))
        .stroke(Stroke::new(1.0, rgb(sensor.border)))
        .corner_radius(CornerRadius::same(RADII.pill.min(255) as u8))
        .inner_margin(Margin::symmetric(SPACING.s2 as i8, SPACING.s1 as i8))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = f32::from(SPACING.s1);
                let (rect, _) = ui.allocate_exact_size(Vec2::splat(8.0), egui::Sense::hover());
                ui.painter()
                    .circle_filled(rect.center(), 3.5, rgb(sensor.dot));
                ui.label(text(label, TYPOGRAPHY.scale.label.size_px, sensor.fg).strong());
            });
        });
}

/// Builds a token-styled button honoring `TARGETS.min_hit_px`.
pub fn styled_button<'a>(label: &'a str, bg: Rgb, fg: Rgb, border: Rgb) -> egui::Button<'a> {
    egui::Button::new(text(label, TYPOGRAPHY.scale.label.size_px, fg).strong())
        .fill(rgb(bg))
        .stroke(Stroke::new(1.0, rgb(border)))
        .corner_radius(CornerRadius::same(RADII.sm as u8))
        .min_size(Vec2::new(min_hit_height(), min_hit_height()))
}
