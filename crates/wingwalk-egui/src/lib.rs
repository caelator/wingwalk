#![forbid(unsafe_code)]

//! Lean, stateless MVU `egui` embeddable plugin for Wingwalk.
//!
//! - Pure view function [`render`] takes an immutable [`WingwalkUiState`] snapshot and emits
//!   [`WingwalkUiCommand`] values with zero blocking I/O, zero subprocess calls, and zero WebView.
//! - Consumes `wingwalk-tokens` (`DARK_THEME`, `LIGHT_THEME`, `HIGH_CONTRAST_THEME`, `TARGETS`,
//!   `MOTION`) with zero hardcoded color palettes.
//! - Fails closed to a zero-op stub in release builds unless the `release-embed` feature is
//!   explicitly enabled.

#[cfg_attr(
    all(not(debug_assertions), not(feature = "release-embed")),
    allow(dead_code)
)]
mod approval;
#[cfg_attr(
    all(not(debug_assertions), not(feature = "release-embed")),
    allow(dead_code)
)]
mod council;
#[cfg_attr(
    all(not(debug_assertions), not(feature = "release-embed")),
    allow(dead_code)
)]
mod marquee;
pub mod model;
#[cfg_attr(
    all(not(debug_assertions), not(feature = "release-embed")),
    allow(dead_code)
)]
mod safety_bar;
#[cfg_attr(
    all(not(debug_assertions), not(feature = "release-embed")),
    allow(dead_code)
)]
pub mod theme;

pub use model::{
    ApprovalGateInput, CouncilViewState, ExecutionMode, MarqueeState, SafetyChromeState,
    SeatNoteView, WatchSensorState, WingwalkUiCommand, WingwalkUiState, can_approve_patch,
    can_stage_council_fix, required_t3_phrase, requires_typed_phrase,
};
pub use wingwalk_protocol::risk::ApprovalViewModel;
pub use wingwalk_tokens::ThemeKind;

/// Clamp `value` into `[lo, hi]` without panicking when `hi <= lo` (e.g. tiny viewports).
#[must_use]
pub fn clamp_f32_safe(value: f32, lo: f32, hi: f32) -> f32 {
    if !value.is_finite() || hi <= lo {
        lo
    } else {
        value.clamp(lo, hi)
    }
}

/// Clamp a rectangle inside `bounds` without panicking on degenerate or tiny viewports.
#[must_use]
pub fn clamp_rect_safe(rect: egui::Rect, bounds: egui::Rect) -> egui::Rect {
    let x0 = clamp_f32_safe(rect.min.x, bounds.min.x, bounds.max.x);
    let y0 = clamp_f32_safe(rect.min.y, bounds.min.y, bounds.max.y);
    let x1 = clamp_f32_safe(rect.max.x, x0, bounds.max.x);
    let y1 = clamp_f32_safe(rect.max.y, y0, bounds.max.y);
    egui::Rect::from_min_max(egui::Pos2::new(x0, y0), egui::Pos2::new(x1, y1))
}

/// Returns `true` when the embedded Wingwalk UI overlay is permitted to render.
///
/// Fails closed (`false`) in release builds unless `feature = "release-embed"` is enabled.
#[must_use]
pub const fn is_embed_enabled() -> bool {
    cfg!(any(debug_assertions, feature = "release-embed"))
}

/// Renders one frame of the embedded Wingwalk UI overlay and returns emitted [`WingwalkUiCommand`]s.
///
/// In release builds without the `release-embed` feature, this fails closed and returns an empty
/// command list without painting any UI.
#[must_use]
pub fn render(ctx: &egui::Context, state: &WingwalkUiState) -> Vec<WingwalkUiCommand> {
    #[cfg(all(not(debug_assertions), not(feature = "release-embed")))]
    {
        let _ = (ctx, state);
        Vec::new()
    }
    #[cfg(any(debug_assertions, feature = "release-embed"))]
    {
        render_active(ctx, state)
    }
}

#[cfg(any(debug_assertions, feature = "release-embed"))]
fn render_active(ctx: &egui::Context, state: &WingwalkUiState) -> Vec<WingwalkUiCommand> {
    let tokens = state.theme.tokens();
    let style = theme::scoped_style(ctx, state.theme, state.reduced_motion);
    let mut cmds = Vec::new();

    safety_bar::render_safety_bar(ctx, state, tokens, &style, &mut cmds);

    if let Some(council) = &state.council {
        council::render_council_drawer(ctx, council, tokens, &style, &mut cmds);
    }

    if let Some(approval) = &state.approval {
        approval::render_approval_card(
            ctx,
            approval,
            &state.approval_gate,
            tokens,
            &style,
            &mut cmds,
        );
    }

    marquee::render_marquee(ctx, state, tokens, &mut cmds);
    cmds
}
