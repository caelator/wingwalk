#![forbid(unsafe_code)]

//! Single-source-of-truth design tokens for all Wingwalk surfaces (Desktop Studio,
//! Embedded `egui` Plugin, Chrome MV3 Extension, Web Widget, and Local Auth Page).
//!
//! All constants are code-generated at compile time from `design/tokens.json` with
//! zero runtime UI or async dependencies, and every semantic foreground/background
//! pair is verified against WCAG 2.2 AA (`>= 4.5:1` text, `>= 3.0:1` UI) and
//! WCAG 2.2 AAA (`>= 7.0:1` text, `>= 4.5:1` UI) for `HighContrast`.

use std::fmt::Write as _;

/// Opaque sRGB color triple (`#RRGGBB`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Rgb {
    pub r: u8,
    pub g: u8,
    pub b: u8,
}

impl Rgb {
    /// Constructs an sRGB color from 8-bit channel values.
    #[must_use]
    pub const fn new(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b }
    }

    /// Returns `[r, g, b]`.
    #[must_use]
    pub const fn to_array(self) -> [u8; 3] {
        [self.r, self.g, self.b]
    }

    /// Returns `[r, g, b, alpha]` for direct conversion into `egui::Color32` or GPU buffers.
    #[must_use]
    pub const fn to_rgba_array(self, alpha: u8) -> [u8; 4] {
        [self.r, self.g, self.b, alpha]
    }

    /// Formats as uppercase `#RRGGBB`.
    #[must_use]
    pub fn to_hex(self) -> String {
        format!("#{:02X}{:02X}{:02X}", self.r, self.g, self.b)
    }

    /// Computes WCAG 2.2 relative luminance `L` in `[0.0, 1.0]`.
    ///
    /// Uses the IEC 61966-2-1 / WCAG 2.2 threshold `0.04045`:
    /// `linear(c) = if c <= 0.04045 { c / 12.92 } else { ((c + 0.055) / 1.055)^2.4 }`.
    #[must_use]
    pub fn relative_luminance(self) -> f64 {
        fn linearize(channel: u8) -> f64 {
            let srgb = f64::from(channel) / 255.0;
            if srgb <= 0.04045 {
                srgb / 12.92
            } else {
                ((srgb + 0.055) / 1.055).powf(2.4)
            }
        }
        0.2126 * linearize(self.r) + 0.7152 * linearize(self.g) + 0.0722 * linearize(self.b)
    }
}

/// Computes the WCAG 2.2 contrast ratio `(L1 + 0.05) / (L2 + 0.05)` in `[1.0, 21.0]`.
#[must_use]
pub fn wcag_contrast_ratio(a: Rgb, b: Rgb) -> f64 {
    let la = a.relative_luminance();
    let lb = b.relative_luminance();
    let (hi, lo) = if la >= lb { (la, lb) } else { (lb, la) };
    (hi + 0.05) / (lo + 0.05)
}

/// Supported color themes across all Wingwalk surfaces.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum ThemeKind {
    #[default]
    Dark,
    Light,
    HighContrast,
}

impl ThemeKind {
    /// Returns the static token palette for this theme.
    #[must_use]
    pub const fn tokens(self) -> &'static ThemeTokens {
        match self {
            Self::Dark => &DARK_THEME,
            Self::Light => &LIGHT_THEME,
            Self::HighContrast => &HIGH_CONTRAST_THEME,
        }
    }

    /// Canonical `data-ww-theme` attribute value.
    #[must_use]
    pub const fn css_attr(self) -> &'static str {
        match self {
            Self::Dark => "dark",
            Self::Light => "light",
            Self::HighContrast => "high-contrast",
        }
    }

    /// All three supported themes.
    pub const ALL: [Self; 3] = [Self::Dark, Self::Light, Self::HighContrast];
}

/// Color triad for a semantic badge or risk-tier pill.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BadgeTokens {
    pub bg: Rgb,
    pub fg: Rgb,
    pub border: Rgb,
}

/// Color quad for live sensor & mode chrome pills.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SensorBadgeTokens {
    pub bg: Rgb,
    pub fg: Rgb,
    pub border: Rgb,
    pub dot: Rgb,
}

/// Risk-tier tokens (`T0` read-only through `T3` critical blast radius).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RiskTierTokens {
    pub t0_read_only: BadgeTokens,
    pub t1_local: BadgeTokens,
    pub t2_high_impact: BadgeTokens,
    pub t3_critical: BadgeTokens,
}

/// Always-visible sensor & mode chrome badge tokens.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SensorTokens {
    pub mic_live: SensorBadgeTokens,
    pub watch_live: SensorBadgeTokens,
    pub sim_badge: SensorBadgeTokens,
    pub remote_target: SensorBadgeTokens,
    pub worktree_badge: SensorBadgeTokens,
}

/// Complete semantic color palette for a single theme.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThemeTokens {
    pub bg_canvas: Rgb,
    pub bg_panel: Rgb,
    pub bg_elevated: Rgb,
    pub bg_input: Rgb,
    pub text_primary: Rgb,
    pub text_secondary: Rgb,
    pub text_muted: Rgb,
    pub accent: Rgb,
    pub accent_fg: Rgb,
    pub accent_hover: Rgb,
    pub accent_soft: Rgb,
    pub accent_soft_fg: Rgb,
    pub danger: Rgb,
    pub danger_fg: Rgb,
    pub danger_soft: Rgb,
    pub danger_soft_fg: Rgb,
    pub warning: Rgb,
    pub warning_fg: Rgb,
    pub warning_soft: Rgb,
    pub warning_soft_fg: Rgb,
    pub success: Rgb,
    pub success_fg: Rgb,
    pub success_soft: Rgb,
    pub success_soft_fg: Rgb,
    pub info: Rgb,
    pub info_fg: Rgb,
    pub info_soft: Rgb,
    pub info_soft_fg: Rgb,
    pub border_subtle: Rgb,
    pub border_strong: Rgb,
    pub focus_ring: Rgb,
    pub risk_tiers: RiskTierTokens,
    pub sensors: SensorTokens,
}

/// Single typographic style entry.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TypeStyle {
    pub size_px: f32,
    pub line_height_px: f32,
    pub weight: u16,
}

/// Canonical Wingwalk type scale.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TypeScale {
    pub display: TypeStyle,
    pub heading: TypeStyle,
    pub title: TypeStyle,
    pub body: TypeStyle,
    pub label: TypeStyle,
    pub caption: TypeStyle,
    pub code: TypeStyle,
    pub micro: TypeStyle,
}

/// Font families and scale tokens.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TypographyTokens {
    pub font_sans: &'static str,
    pub font_mono: &'static str,
    pub scale: TypeScale,
}

/// 4px base spacing scale.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpacingTokens {
    pub s0: u16,
    pub s1: u16,
    pub s2: u16,
    pub s3: u16,
    pub s4: u16,
    pub s5: u16,
    pub s6: u16,
    pub s8: u16,
    pub s10: u16,
    pub s12: u16,
}

/// Corner radii scale.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RadiiTokens {
    pub none: u16,
    pub xs: u16,
    pub sm: u16,
    pub md: u16,
    pub lg: u16,
    pub xl: u16,
    pub pill: u16,
}

/// Shadow elevation & scrim alpha tokens.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ElevationTokens {
    pub none: &'static str,
    pub sm: &'static str,
    pub md: &'static str,
    pub lg: &'static str,
    pub scrim_alpha_dark: f32,
    pub scrim_alpha_light: f32,
}

/// Ergonomic hit-target, safety chrome, focus-ring, and opacity minimums.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TargetMinimums {
    pub min_hit_px: u16,
    pub standard_hit_px: u16,
    pub touch_hit_px: u16,
    pub primary_cta_height_px: u16,
    pub safety_bar_height_px: u16,
    pub focus_ring_width_px: u16,
    pub focus_ring_offset_px: u16,
    pub min_surface_opacity: f32,
}

/// Motion overrides applied when `prefers-reduced-motion: reduce` is active.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReducedMotionTokens {
    pub fast_ms: u16,
    pub base_ms: u16,
    pub slow_ms: u16,
    pub allow_pulse: bool,
}

/// Motion duration & easing tokens.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MotionTokens {
    pub fast_ms: u16,
    pub base_ms: u16,
    pub slow_ms: u16,
    pub easing_standard: &'static str,
    pub reduced_motion: ReducedMotionTokens,
}

include!(concat!(env!("OUT_DIR"), "/generated_tokens.rs"));

fn write_theme_vars(out: &mut String, indent: &str, t: &ThemeTokens) {
    let pairs: [(&str, Rgb); 31] = [
        ("--ww-bg-canvas", t.bg_canvas),
        ("--ww-bg-panel", t.bg_panel),
        ("--ww-bg-elevated", t.bg_elevated),
        ("--ww-bg-input", t.bg_input),
        ("--ww-text-primary", t.text_primary),
        ("--ww-text-secondary", t.text_secondary),
        ("--ww-text-muted", t.text_muted),
        ("--ww-accent", t.accent),
        ("--ww-accent-fg", t.accent_fg),
        ("--ww-accent-hover", t.accent_hover),
        ("--ww-accent-soft", t.accent_soft),
        ("--ww-accent-soft-fg", t.accent_soft_fg),
        ("--ww-danger", t.danger),
        ("--ww-danger-fg", t.danger_fg),
        ("--ww-danger-soft", t.danger_soft),
        ("--ww-danger-soft-fg", t.danger_soft_fg),
        ("--ww-warning", t.warning),
        ("--ww-warning-fg", t.warning_fg),
        ("--ww-warning-soft", t.warning_soft),
        ("--ww-warning-soft-fg", t.warning_soft_fg),
        ("--ww-success", t.success),
        ("--ww-success-fg", t.success_fg),
        ("--ww-success-soft", t.success_soft),
        ("--ww-success-soft-fg", t.success_soft_fg),
        ("--ww-info", t.info),
        ("--ww-info-fg", t.info_fg),
        ("--ww-info-soft", t.info_soft),
        ("--ww-info-soft-fg", t.info_soft_fg),
        ("--ww-border-subtle", t.border_subtle),
        ("--ww-border-strong", t.border_strong),
        ("--ww-focus-ring", t.focus_ring),
    ];
    for (name, rgb) in pairs {
        let _ = writeln!(out, "{indent}{name}: {};", rgb.to_hex());
    }

    for (slug, b) in [
        ("t0-read-only", t.risk_tiers.t0_read_only),
        ("t1-local", t.risk_tiers.t1_local),
        ("t2-high-impact", t.risk_tiers.t2_high_impact),
        ("t3-critical", t.risk_tiers.t3_critical),
    ] {
        let _ = writeln!(out, "{indent}--ww-risk-{slug}-bg: {};", b.bg.to_hex());
        let _ = writeln!(out, "{indent}--ww-risk-{slug}-fg: {};", b.fg.to_hex());
        let _ = writeln!(
            out,
            "{indent}--ww-risk-{slug}-border: {};",
            b.border.to_hex()
        );
    }

    for (slug, s) in [
        ("mic-live", t.sensors.mic_live),
        ("watch-live", t.sensors.watch_live),
        ("sim-badge", t.sensors.sim_badge),
        ("remote-target", t.sensors.remote_target),
        ("worktree-badge", t.sensors.worktree_badge),
    ] {
        let _ = writeln!(out, "{indent}--ww-sensor-{slug}-bg: {};", s.bg.to_hex());
        let _ = writeln!(out, "{indent}--ww-sensor-{slug}-fg: {};", s.fg.to_hex());
        let _ = writeln!(
            out,
            "{indent}--ww-sensor-{slug}-border: {};",
            s.border.to_hex()
        );
        let _ = writeln!(out, "{indent}--ww-sensor-{slug}-dot: {};", s.dot.to_hex());
    }
}

fn write_scale_vars(out: &mut String, indent: &str) {
    let _ = writeln!(out, "{indent}--ww-font-sans: {};", TYPOGRAPHY.font_sans);
    let _ = writeln!(out, "{indent}--ww-font-mono: {};", TYPOGRAPHY.font_mono);
    for (name, st) in [
        ("display", TYPOGRAPHY.scale.display),
        ("heading", TYPOGRAPHY.scale.heading),
        ("title", TYPOGRAPHY.scale.title),
        ("body", TYPOGRAPHY.scale.body),
        ("label", TYPOGRAPHY.scale.label),
        ("caption", TYPOGRAPHY.scale.caption),
        ("code", TYPOGRAPHY.scale.code),
        ("micro", TYPOGRAPHY.scale.micro),
    ] {
        let _ = writeln!(out, "{indent}--ww-text-{name}-size: {}px;", st.size_px);
        let _ = writeln!(out, "{indent}--ww-text-{name}-lh: {}px;", st.line_height_px);
        let _ = writeln!(out, "{indent}--ww-text-{name}-weight: {};", st.weight);
    }

    for (name, px) in [
        ("0", SPACING.s0),
        ("1", SPACING.s1),
        ("2", SPACING.s2),
        ("3", SPACING.s3),
        ("4", SPACING.s4),
        ("5", SPACING.s5),
        ("6", SPACING.s6),
        ("8", SPACING.s8),
        ("10", SPACING.s10),
        ("12", SPACING.s12),
    ] {
        let _ = writeln!(out, "{indent}--ww-space-{name}: {px}px;");
    }

    for (name, px) in [
        ("none", RADII.none),
        ("xs", RADII.xs),
        ("sm", RADII.sm),
        ("md", RADII.md),
        ("lg", RADII.lg),
        ("xl", RADII.xl),
        ("pill", RADII.pill),
    ] {
        let _ = writeln!(out, "{indent}--ww-radius-{name}: {px}px;");
    }

    let _ = writeln!(out, "{indent}--ww-shadow-none: {};", ELEVATION.none);
    let _ = writeln!(out, "{indent}--ww-shadow-sm: {};", ELEVATION.sm);
    let _ = writeln!(out, "{indent}--ww-shadow-md: {};", ELEVATION.md);
    let _ = writeln!(out, "{indent}--ww-shadow-lg: {};", ELEVATION.lg);
    let _ = writeln!(
        out,
        "{indent}--ww-scrim-alpha-dark: {:.2};",
        ELEVATION.scrim_alpha_dark
    );
    let _ = writeln!(
        out,
        "{indent}--ww-scrim-alpha-light: {:.2};",
        ELEVATION.scrim_alpha_light
    );

    let _ = writeln!(out, "{indent}--ww-min-hit: {}px;", TARGETS.min_hit_px);
    let _ = writeln!(
        out,
        "{indent}--ww-standard-hit: {}px;",
        TARGETS.standard_hit_px
    );
    let _ = writeln!(out, "{indent}--ww-touch-hit: {}px;", TARGETS.touch_hit_px);
    let _ = writeln!(
        out,
        "{indent}--ww-primary-cta-height: {}px;",
        TARGETS.primary_cta_height_px
    );
    let _ = writeln!(
        out,
        "{indent}--ww-safety-bar-height: {}px;",
        TARGETS.safety_bar_height_px
    );
    let _ = writeln!(
        out,
        "{indent}--ww-focus-ring-width: {}px;",
        TARGETS.focus_ring_width_px
    );
    let _ = writeln!(
        out,
        "{indent}--ww-focus-ring-offset: {}px;",
        TARGETS.focus_ring_offset_px
    );
    let _ = writeln!(
        out,
        "{indent}--ww-min-surface-opacity: {:.2};",
        TARGETS.min_surface_opacity
    );

    let _ = writeln!(out, "{indent}--ww-motion-fast: {}ms;", MOTION.fast_ms);
    let _ = writeln!(out, "{indent}--ww-motion-base: {}ms;", MOTION.base_ms);
    let _ = writeln!(out, "{indent}--ww-motion-slow: {}ms;", MOTION.slow_ms);
    let _ = writeln!(
        out,
        "{indent}--ww-motion-easing: {};",
        MOTION.easing_standard
    );
    let _ = writeln!(out, "{indent}--ww-allow-pulse: 1;");
}

/// Emits a scoped CSS custom-property block for a single theme (useful for Shadow DOM `:host`).
#[must_use]
pub fn to_css_variables_for(theme: ThemeKind, selector: &str) -> String {
    let mut out = String::with_capacity(3072);
    let _ = writeln!(out, "{selector} {{");
    write_theme_vars(&mut out, "  ", theme.tokens());
    write_scale_vars(&mut out, "  ");
    if theme == ThemeKind::HighContrast {
        let _ = writeln!(out, "  --ww-shadow-sm: none;");
        let _ = writeln!(out, "  --ww-shadow-md: none;");
        let _ = writeln!(out, "  --ww-shadow-lg: none;");
    }
    let _ = writeln!(out, "}}");
    out
}

/// Generates the canonical cross-surface CSS custom-property stylesheet including Dark, Light,
/// High-Contrast (`prefers-contrast: more`), `prefers-reduced-motion`, and
/// `prefers-reduced-transparency` rules.
#[must_use]
pub fn to_css_variables() -> String {
    let mut out = String::with_capacity(8192);
    let _ = writeln!(
        out,
        "/* Generated by wingwalk-tokens (schema v{SCHEMA_VERSION}) from design/tokens.json */"
    );
    let _ = writeln!(out, ":root, :host, [data-ww-theme=\"dark\"] {{");
    let _ = writeln!(out, "  color-scheme: dark light;");
    write_theme_vars(&mut out, "  ", &DARK_THEME);
    write_scale_vars(&mut out, "  ");
    let _ = writeln!(out, "}}\n");

    let _ = writeln!(out, "[data-ww-theme=\"light\"] {{");
    write_theme_vars(&mut out, "  ", &LIGHT_THEME);
    let _ = writeln!(out, "}}\n");

    let _ = writeln!(out, "@media (prefers-color-scheme: light) {{");
    let _ = writeln!(
        out,
        "  :root:not([data-ww-theme]), :host(:not([data-ww-theme])) {{"
    );
    write_theme_vars(&mut out, "    ", &LIGHT_THEME);
    let _ = writeln!(out, "  }}");
    let _ = writeln!(out, "}}\n");

    let _ = writeln!(out, "[data-ww-theme=\"high-contrast\"] {{");
    write_theme_vars(&mut out, "  ", &HIGH_CONTRAST_THEME);
    let _ = writeln!(out, "  --ww-shadow-sm: none;");
    let _ = writeln!(out, "  --ww-shadow-md: none;");
    let _ = writeln!(out, "  --ww-shadow-lg: none;");
    let _ = writeln!(out, "}}\n");

    let _ = writeln!(out, "@media (prefers-contrast: more) {{");
    let _ = writeln!(
        out,
        "  :root:not([data-ww-theme]), :host(:not([data-ww-theme])) {{"
    );
    write_theme_vars(&mut out, "    ", &HIGH_CONTRAST_THEME);
    let _ = writeln!(out, "    --ww-shadow-sm: none;");
    let _ = writeln!(out, "    --ww-shadow-md: none;");
    let _ = writeln!(out, "    --ww-shadow-lg: none;");
    let _ = writeln!(out, "  }}");
    let _ = writeln!(out, "}}\n");

    let _ = writeln!(out, "@media (pointer: coarse) {{");
    let _ = writeln!(out, "  :root, :host {{");
    let _ = writeln!(out, "    --ww-min-hit: {}px;", TARGETS.touch_hit_px);
    let _ = writeln!(out, "    --ww-standard-hit: {}px;", TARGETS.touch_hit_px);
    let _ = writeln!(out, "  }}");
    let _ = writeln!(out, "}}\n");

    let _ = writeln!(out, "@media (prefers-reduced-motion: reduce) {{");
    let _ = writeln!(out, "  :root, :host {{");
    let _ = writeln!(
        out,
        "    --ww-motion-fast: {}ms;",
        MOTION.reduced_motion.fast_ms
    );
    let _ = writeln!(
        out,
        "    --ww-motion-base: {}ms;",
        MOTION.reduced_motion.base_ms
    );
    let _ = writeln!(
        out,
        "    --ww-motion-slow: {}ms;",
        MOTION.reduced_motion.slow_ms
    );
    let _ = writeln!(
        out,
        "    --ww-allow-pulse: {};",
        u8::from(MOTION.reduced_motion.allow_pulse)
    );
    let _ = writeln!(out, "  }}");
    let _ = writeln!(out, "}}\n");

    let _ = writeln!(out, "@media (prefers-reduced-transparency: reduce) {{");
    let _ = writeln!(out, "  :root, :host {{");
    let _ = writeln!(out, "    --ww-min-surface-opacity: 1.00;");
    let _ = writeln!(out, "  }}");
    let _ = writeln!(out, "}}");

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_contrast(theme: ThemeKind, pair: &str, fg: Rgb, bg: Rgb, min_ratio: f64) {
        let ratio = wcag_contrast_ratio(fg, bg);
        assert!(
            ratio >= min_ratio,
            "[{theme:?}] `{pair}` ({} on {}) contrast ratio {ratio:.2}:1 is below WCAG minimum {min_ratio:.1}:1",
            fg.to_hex(),
            bg.to_hex()
        );
    }

    #[test]
    fn wcag_luminance_and_ratio_reference_values() {
        let black = Rgb::new(0, 0, 0);
        let white = Rgb::new(255, 255, 255);
        assert!((black.relative_luminance() - 0.0).abs() < 1e-9);
        assert!((white.relative_luminance() - 1.0).abs() < 1e-9);
        assert!((wcag_contrast_ratio(white, black) - 21.0).abs() < 1e-6);
        assert!((wcag_contrast_ratio(black, white) - 21.0).abs() < 1e-6);
        assert!((wcag_contrast_ratio(white, white) - 1.0).abs() < 1e-6);
        // WCAG 2.2 sanity check: pure blue #0000FF has L = 0.0722 -> 8.59:1 against white
        let pure_blue = Rgb::new(0, 0, 255);
        assert!((pure_blue.relative_luminance() - 0.0722).abs() < 1e-4);
        assert!((wcag_contrast_ratio(white, pure_blue) - 8.592).abs() < 0.02);
    }

    #[test]
    fn all_themes_pass_wcag_2_2_text_and_button_contrast() {
        for kind in ThemeKind::ALL {
            let t = kind.tokens();
            let min_text = if kind == ThemeKind::HighContrast {
                7.0
            } else {
                4.5
            };

            let surfaces = [
                ("bg_canvas", t.bg_canvas),
                ("bg_panel", t.bg_panel),
                ("bg_elevated", t.bg_elevated),
                ("bg_input", t.bg_input),
            ];
            let texts = [
                ("text_primary", t.text_primary),
                ("text_secondary", t.text_secondary),
                ("text_muted", t.text_muted),
            ];
            for (t_name, fg) in texts {
                for (s_name, bg) in surfaces {
                    assert_contrast(kind, &format!("{t_name} on {s_name}"), fg, bg, min_text);
                }
            }

            // Solid CTA & status buttons (fg on solid bg)
            assert_contrast(kind, "accent_fg on accent", t.accent_fg, t.accent, min_text);
            assert_contrast(
                kind,
                "accent_fg on accent_hover",
                t.accent_fg,
                t.accent_hover,
                min_text,
            );
            assert_contrast(kind, "danger_fg on danger", t.danger_fg, t.danger, min_text);
            assert_contrast(
                kind,
                "warning_fg on warning",
                t.warning_fg,
                t.warning,
                min_text,
            );
            assert_contrast(
                kind,
                "success_fg on success",
                t.success_fg,
                t.success,
                min_text,
            );
            assert_contrast(kind, "info_fg on info", t.info_fg, t.info, min_text);

            // Soft tinted surfaces & panel readability
            for (name, fg, soft_bg) in [
                ("accent_soft", t.accent_soft_fg, t.accent_soft),
                ("danger_soft", t.danger_soft_fg, t.danger_soft),
                ("warning_soft", t.warning_soft_fg, t.warning_soft),
                ("success_soft", t.success_soft_fg, t.success_soft),
                ("info_soft", t.info_soft_fg, t.info_soft),
            ] {
                assert_contrast(kind, &format!("{name}_fg on {name}"), fg, soft_bg, min_text);
                assert_contrast(
                    kind,
                    &format!("{name}_fg on bg_panel"),
                    fg,
                    t.bg_panel,
                    min_text,
                );
                assert_contrast(
                    kind,
                    &format!("{name}_fg on bg_canvas"),
                    fg,
                    t.bg_canvas,
                    min_text,
                );
            }
        }
    }

    #[test]
    fn all_themes_pass_wcag_2_2_ui_borders_focus_risk_and_sensors() {
        for kind in ThemeKind::ALL {
            let t = kind.tokens();
            let min_text = if kind == ThemeKind::HighContrast {
                7.0
            } else {
                4.5
            };
            let min_ui = if kind == ThemeKind::HighContrast {
                4.5
            } else {
                3.0
            };

            for (s_name, bg) in [
                ("bg_canvas", t.bg_canvas),
                ("bg_panel", t.bg_panel),
                ("bg_elevated", t.bg_elevated),
                ("bg_input", t.bg_input),
            ] {
                assert_contrast(
                    kind,
                    &format!("focus_ring on {s_name}"),
                    t.focus_ring,
                    bg,
                    min_ui,
                );
            }
            assert_contrast(
                kind,
                "border_strong on bg_canvas",
                t.border_strong,
                t.bg_canvas,
                min_ui,
            );
            assert_contrast(
                kind,
                "border_strong on bg_panel",
                t.border_strong,
                t.bg_panel,
                min_ui,
            );

            for (name, badge) in [
                ("risk.t0_read_only", t.risk_tiers.t0_read_only),
                ("risk.t1_local", t.risk_tiers.t1_local),
                ("risk.t2_high_impact", t.risk_tiers.t2_high_impact),
                ("risk.t3_critical", t.risk_tiers.t3_critical),
            ] {
                assert_contrast(
                    kind,
                    &format!("{name}.fg on bg"),
                    badge.fg,
                    badge.bg,
                    min_text,
                );
                assert_contrast(
                    kind,
                    &format!("{name}.border on bg"),
                    badge.border,
                    badge.bg,
                    min_ui,
                );
                assert_contrast(
                    kind,
                    &format!("{name}.border on bg_panel"),
                    badge.border,
                    t.bg_panel,
                    min_ui,
                );
            }

            for (name, sensor) in [
                ("sensor.mic_live", t.sensors.mic_live),
                ("sensor.watch_live", t.sensors.watch_live),
                ("sensor.sim_badge", t.sensors.sim_badge),
                ("sensor.remote_target", t.sensors.remote_target),
                ("sensor.worktree_badge", t.sensors.worktree_badge),
            ] {
                assert_contrast(
                    kind,
                    &format!("{name}.fg on bg"),
                    sensor.fg,
                    sensor.bg,
                    min_text,
                );
                assert_contrast(
                    kind,
                    &format!("{name}.border on bg"),
                    sensor.border,
                    sensor.bg,
                    min_ui,
                );
                assert_contrast(
                    kind,
                    &format!("{name}.border on bg_panel"),
                    sensor.border,
                    t.bg_panel,
                    min_ui,
                );
                assert_contrast(
                    kind,
                    &format!("{name}.dot on bg"),
                    sensor.dot,
                    sensor.bg,
                    min_ui,
                );
            }
        }
    }

    #[test]
    fn ergonomic_invariants_and_scales_hold() {
        let targets = std::hint::black_box(TARGETS);
        let motion = std::hint::black_box(MOTION);
        assert_eq!(std::hint::black_box(SCHEMA_VERSION), 1);
        assert!(targets.min_hit_px >= 28);
        assert!(targets.touch_hit_px >= 44);
        assert_eq!(std::hint::black_box(TOUCH_HIT_PX), targets.touch_hit_px);
        assert_eq!(targets.safety_bar_height_px, 36);
        assert!(targets.min_surface_opacity >= 0.85);
        assert!(targets.focus_ring_width_px >= 2);
        assert_eq!(motion.reduced_motion.fast_ms, 0);
        assert_eq!(motion.reduced_motion.base_ms, 0);
        assert_eq!(motion.reduced_motion.slow_ms, 0);
        assert!(!motion.reduced_motion.allow_pulse);
        // 4px spacing grid
        for sp in [
            SPACING.s0,
            SPACING.s1,
            SPACING.s2,
            SPACING.s3,
            SPACING.s4,
            SPACING.s5,
            SPACING.s6,
            SPACING.s8,
            SPACING.s10,
            SPACING.s12,
        ] {
            assert_eq!(sp % 4, 0);
        }
    }

    #[test]
    fn css_variables_export_is_valid_and_complete() {
        let css = to_css_variables();
        let opens = css.matches('{').count();
        let closes = css.matches('}').count();
        assert_eq!(opens, closes, "CSS braces must be balanced");
        assert!(opens >= 9);

        for needle in [
            ":root, :host, [data-ww-theme=\"dark\"]",
            "[data-ww-theme=\"light\"]",
            "[data-ww-theme=\"high-contrast\"]",
            "@media (prefers-color-scheme: light)",
            "@media (prefers-contrast: more)",
            "@media (prefers-reduced-motion: reduce)",
            "@media (prefers-reduced-transparency: reduce)",
            ":root:not([data-ww-theme]), :host(:not([data-ww-theme]))",
            "@media (pointer: coarse)",
            "--ww-bg-canvas: #0B0E14;",
            "--ww-focus-ring: #60A5FA;",
            "--ww-risk-t3-critical-bg:",
            "--ww-sensor-mic-live-dot:",
            "--ww-min-hit: 28px;",
            "--ww-touch-hit: 44px;",
            "--ww-safety-bar-height: 36px;",
            "--ww-motion-fast: 0ms;",
            "--ww-allow-pulse: 0;",
        ] {
            assert!(
                css.contains(needle),
                "generated CSS missing required rule/token: `{needle}`"
            );
        }

        let scoped = to_css_variables_for(ThemeKind::Light, ":host");
        assert!(scoped.starts_with(":host {"));
        assert!(scoped.contains("--ww-bg-canvas: #F6F8FB;"));

        let hc_scoped = to_css_variables_for(ThemeKind::HighContrast, ":host");
        assert!(hc_scoped.contains("--ww-shadow-sm: none;"));
        assert!(hc_scoped.contains("--ww-shadow-md: none;"));
        assert!(hc_scoped.contains("--ww-shadow-lg: none;"));
    }
}
