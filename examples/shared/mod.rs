use egui::{Align, Color32, CornerRadius, Frame, Layout, Margin, RichText, Stroke, Ui};
use serde_json::{Value, json};
use wingwalk::ui::{
    CalloutUiState, alert_action_button, begin_frame, help_badge, render_overlay,
    select_area_button, voice_mic_button, watch_me_button,
};
use wingwalk::{CalloutSubject, RuleCanonicalizer, WingwalkRuntime};

#[derive(Clone, Copy)]
pub struct Palette {
    pub bg: Color32,
    pub surface: Color32,
    pub surface_alt: Color32,
    pub border: Color32,
    pub text: Color32,
    pub muted: Color32,
    pub accent: Color32,
    pub accent_soft: Color32,
    pub green: Color32,
    pub green_soft: Color32,
    pub amber: Color32,
    pub amber_soft: Color32,
}

impl Palette {
    pub const fn for_mode(dark: bool) -> Self {
        if dark {
            Self {
                bg: Color32::from_rgb(11, 14, 21),
                surface: Color32::from_rgb(19, 23, 33),
                surface_alt: Color32::from_rgb(26, 31, 44),
                border: Color32::from_rgb(46, 56, 78),
                text: Color32::from_rgb(236, 241, 249),
                muted: Color32::from_rgb(142, 155, 178),
                accent: Color32::from_rgb(96, 165, 250),
                accent_soft: Color32::from_rgb(24, 41, 74),
                green: Color32::from_rgb(52, 211, 153),
                green_soft: Color32::from_rgb(17, 48, 43),
                amber: Color32::from_rgb(251, 191, 36),
                amber_soft: Color32::from_rgb(49, 36, 17),
            }
        } else {
            Self {
                bg: Color32::from_rgb(243, 246, 251),
                surface: Color32::from_rgb(255, 255, 255),
                surface_alt: Color32::from_rgb(248, 250, 253),
                border: Color32::from_rgb(214, 222, 234),
                text: Color32::from_rgb(15, 23, 42),
                muted: Color32::from_rgb(94, 107, 130),
                accent: Color32::from_rgb(37, 99, 235),
                accent_soft: Color32::from_rgb(232, 240, 254),
                green: Color32::from_rgb(5, 150, 105),
                green_soft: Color32::from_rgb(228, 247, 239),
                amber: Color32::from_rgb(217, 119, 6),
                amber_soft: Color32::from_rgb(254, 243, 224),
            }
        }
    }
}

pub fn install_theme(ctx: &egui::Context, dark: bool) {
    let pal = Palette::for_mode(dark);
    let mut visuals = if dark {
        egui::Visuals::dark()
    } else {
        egui::Visuals::light()
    };
    visuals.panel_fill = pal.bg;
    visuals.window_fill = pal.surface;
    visuals.extreme_bg_color = pal.surface_alt;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, pal.border);
    ctx.set_visuals(visuals);
}

/// Planted unit-conversion bug: `sensor_bus_altitude_ft` already arrives in calibrated feet,
/// so multiplying by `3.28` inflates FL330 (33,000 ft) to 108,240 ft.
#[must_use]
pub fn convert_baro_altitude_ft(sensor_bus_altitude_ft: f64) -> f64 {
    sensor_bus_altitude_ft * 3.28
}

#[must_use]
pub fn format_feet(ft: f64) -> String {
    let rounded = if ft.is_finite() {
        ft.round().clamp(i64::MIN as f64, i64::MAX as f64) as i64
    } else {
        0
    };
    let sign = if rounded < 0 { "-" } else { "" };
    let digits = rounded.unsigned_abs().to_string();
    let mut grouped = String::with_capacity(digits.len() + digits.len() / 3);
    for (idx, ch) in digits.chars().rev().enumerate() {
        if idx > 0 && idx % 3 == 0 {
            grouped.push(',');
        }
        grouped.push(ch);
    }
    let formatted: String = grouped.chars().rev().collect();
    format!("{sign}{formatted} ft")
}

#[must_use]
pub fn flightdeck_canonicalizer() -> RuleCanonicalizer {
    RuleCanonicalizer::new().with_rule(
        ["altitude", "unit_mismatch", "alt_mismatch"],
        "problem:altitude_unit_mismatch",
    )
}

#[must_use]
pub fn altitude_alert_subject(surface_id: &str) -> CalloutSubject {
    let displayed = format_feet(convert_baro_altitude_ft(33_000.0));
    CalloutSubject::alert(
        surface_id,
        "Sensor Unit Mismatch · Altitude 3.28x High",
        "Flight Telemetry",
        format!("{displayed} (raw 33,000 ft treated as m)"),
        "examples/shared/mod.rs :: convert_baro_altitude_ft() multiplies calibrated feet by 3.28 a second time",
    )
}

#[must_use]
pub fn app_context_json() -> Value {
    let displayed = convert_baro_altitude_ft(33_000.0);
    json!({
        "app": "FlightDeck Telemetry",
        "busRateHz": 50,
        "baroRawFeet": 33000.0,
        "displayedFeet": displayed,
        "expectedFeet": 33000.0,
        "cabinPressurePsi": 10.9,
        "fuelFlowKgMin": 41.2,
    })
}

fn pill(ui: &mut Ui, text: &str, fg: Color32, bg: Color32, border: Color32) {
    Frame::new()
        .fill(bg)
        .stroke(Stroke::new(1.0, border))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::symmetric(10, 4))
        .show(ui, |ui| {
            ui.label(RichText::new(text).size(11.5).strong().color(fg));
        });
}

fn card(ui: &mut Ui, pal: Palette, add: impl FnOnce(&mut Ui)) {
    Frame::new()
        .fill(pal.surface)
        .stroke(Stroke::new(1.0, pal.border))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::same(16))
        .show(ui, add);
}

pub fn draw_flightdeck_frame(
    ctx: &egui::Context,
    runtime: &WingwalkRuntime,
    ui_state: &mut CalloutUiState,
    dark: &mut bool,
    mode_badge: &str,
) {
    let pal = Palette::for_mode(*dark);
    let computed_alt_ft = convert_baro_altitude_ft(33_000.0);
    let computed_alt_str = format_feet(computed_alt_ft);
    let alt_mismatch = (computed_alt_ft - 33_000.0).abs() > 1.0;
    begin_frame(ctx, runtime, ui_state);

    egui::TopBottomPanel::top("flightdeck_top")
        .frame(
            Frame::new()
                .fill(pal.surface)
                .stroke(Stroke::new(1.0, pal.border))
                .inner_margin(Margin::symmetric(22, 14)),
        )
        .show(ctx, |ui| {
            ui.horizontal(|ui| {
                Frame::new()
                    .fill(pal.accent)
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::symmetric(10, 6))
                    .show(ui, |ui| {
                        ui.label(
                            RichText::new("WW")
                                .size(13.0)
                                .strong()
                                .color(Color32::WHITE),
                        );
                    });
                ui.add_space(8.0);
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new("FlightDeck Telemetry")
                            .size(16.0)
                            .strong()
                            .color(pal.text),
                    );
                    ui.label(
                        RichText::new("Wingwalk Live Self-Repair Demo · Click any ? or Alert")
                            .size(11.5)
                            .color(pal.muted),
                    );
                });

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui
                        .button(if *dark { "Light Mode" } else { "Dark Mode" })
                        .clicked()
                    {
                        *dark = !*dark;
                        install_theme(ctx, *dark);
                    }
                    ui.add_space(6.0);
                    let _ = select_area_button(ui, ui_state);
                    ui.add_space(6.0);
                    let _ = watch_me_button(ui, ui_state, runtime, true);
                    ui.add_space(6.0);
                    let _ = voice_mic_button(ui, ui_state);
                    ui.add_space(6.0);
                    pill(ui, mode_badge, pal.muted, pal.surface_alt, pal.border);
                    ui.add_space(6.0);
                    if alt_mismatch {
                        let _ = alert_action_button(
                            ui,
                            runtime,
                            altitude_alert_subject("header:altitude_warn"),
                            "1 Active Warning · Explain & Fix",
                        );
                    } else {
                        pill(
                            ui,
                            "All Systems Nominal",
                            pal.green,
                            pal.green_soft,
                            pal.green.gamma_multiply(0.35),
                        );
                    }
                });
            });
        });

    egui::CentralPanel::default()
        .frame(Frame::new().fill(pal.bg).inner_margin(Margin::same(22)))
        .show(ctx, |ui| {
            ui.columns(4, |cols| {
                let metrics = [
                    (
                        "kpi:cabin_pressure",
                        "Cabin Pressure",
                        "10.9 psi",
                        "Nominal · FL330 schedule",
                        "Cabin environmental pressurization controller",
                    ),
                    (
                        "kpi:fuel_flow",
                        "Fuel Flow",
                        "41.2 kg/min",
                        "Balanced · Twin manifold",
                        "FADEC closed-loop fuel metering",
                    ),
                    (
                        "kpi:nav_drift",
                        "IRS Drift",
                        "0.12 nm/hr",
                        "Dual-ring laser gyro aligned",
                        "Inertial reference Kalman filter",
                    ),
                    (
                        "kpi:bus_latency",
                        "Telemetry Bus",
                        "50.0 Hz",
                        "0 dropped frames (last 1h)",
                        "ARINC-429 / UDP telemetry ingester",
                    ),
                ];
                for (i, (id, title, val, sub, hint)) in metrics.into_iter().enumerate() {
                    card(&mut cols[i], pal, |ui| {
                        ui.set_min_height(92.0);
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(title).size(12.5).color(pal.muted));
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                let _ = help_badge(
                                    ui,
                                    runtime,
                                    CalloutSubject::info(id, title, "Flight Systems", val, hint),
                                );
                            });
                        });
                        ui.add_space(8.0);
                        ui.label(RichText::new(val).size(24.0).strong().color(pal.text));
                        ui.add_space(4.0);
                        ui.label(RichText::new(sub).size(11.5).color(pal.muted));
                    });
                }
            });

            ui.add_space(16.0);

            if alt_mismatch {
                // Planted bug alert banner (shares canonical problem ID with header alert!)
                Frame::new()
                    .fill(pal.amber_soft)
                    .stroke(Stroke::new(1.2, pal.amber.gamma_multiply(0.7)))
                    .corner_radius(CornerRadius::same(12))
                    .inner_margin(Margin::same(16))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.vertical(|ui| {
                                ui.label(
                                    RichText::new(
                                        "Planted Bug · Barometric Altitude Unit Mismatch",
                                    )
                                    .size(14.5)
                                    .strong()
                                    .color(pal.amber),
                                );
                                ui.add_space(4.0);
                                ui.label(
                                    RichText::new(format!(
                                        "Displayed altitude ({computed_alt_str}) disagrees with raw pressure sensor (33,000 ft) by 3.28x. Click Explain & Fix to convene the 3-AI council and patch it mid-flight.",
                                    ))
                                    .size(12.0)
                                    .color(pal.text),
                                );
                            });
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                let _ = alert_action_button(
                                    ui,
                                    runtime,
                                    altitude_alert_subject("banner:altitude_mismatch"),
                                    "Explain & Fix",
                                );
                            });
                        });
                    });

                ui.add_space(16.0);
            }

            ui.columns(2, |cols| {
                card(&mut cols[0], pal, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new("Subsystem Telemetry Feed")
                                .size(15.0)
                                .strong()
                                .color(pal.text),
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            let _ = help_badge(
                                ui,
                                runtime,
                                CalloutSubject::info(
                                    "panel:telemetry_feed",
                                    "Subsystem Telemetry Feed",
                                    "Flight Telemetry",
                                    "5 channels active",
                                    "Real-time bus sampling and sanity bounds",
                                ),
                            );
                        });
                    });
                    ui.add_space(10.0);
                    for (chan, val, state, ok) in [
                        (
                            "BARO_ALT_COMPUTED",
                            computed_alt_str.as_str(),
                            if alt_mismatch { "UNIT_ERR" } else { "NOMINAL" },
                            !alt_mismatch,
                        ),
                        ("BARO_ALT_RAW", "33,000 ft", "NOMINAL", true),
                        ("MACH_CRUISE", "0.842 M", "NOMINAL", true),
                        ("SAT_OUTSIDE", "-51.4 C", "NOMINAL", true),
                        ("HYD_PRESS_SYS_A", "3,010 psi", "NOMINAL", true),
                    ] {
                        Frame::new()
                            .fill(pal.surface_alt)
                            .stroke(Stroke::new(1.0, pal.border))
                            .corner_radius(CornerRadius::same(8))
                            .inner_margin(Margin::symmetric(12, 8))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.label(
                                        RichText::new(chan)
                                            .monospace()
                                            .size(12.0)
                                            .strong()
                                            .color(pal.text),
                                    );
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        let (fg, bg) = if ok {
                                            (pal.green, pal.green_soft)
                                        } else {
                                            (pal.amber, pal.amber_soft)
                                        };
                                        pill(ui, state, fg, bg, fg.gamma_multiply(0.35));
                                        ui.add_space(10.0);
                                        ui.label(
                                            RichText::new(val)
                                                .monospace()
                                                .size(12.0)
                                                .color(pal.muted),
                                        );
                                    });
                                });
                            });
                        ui.add_space(6.0);
                    }
                });

                card(&mut cols[1], pal, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new("Discovered Local AI Council Seats")
                                .size(15.0)
                                .strong()
                                .color(pal.text),
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            let _ = help_badge(
                                ui,
                                runtime,
                                CalloutSubject::info(
                                    "panel:council_seats",
                                    "AI Council Seat Pool",
                                    "Wingwalk Router",
                                    "D_3 Derangement Active",
                                    "Three orthogonal offices: Physicist, Jurist, Verifier",
                                ),
                            );
                        });
                    });
                    ui.add_space(10.0);
                    for seat in runtime.available_seats() {
                        Frame::new()
                            .fill(pal.surface_alt)
                            .stroke(Stroke::new(1.0, pal.border))
                            .corner_radius(CornerRadius::same(8))
                            .inner_margin(Margin::symmetric(12, 8))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.label(
                                        RichText::new(&seat.id)
                                            .monospace()
                                            .size(12.0)
                                            .strong()
                                            .color(pal.text),
                                    );
                                    ui.label(
                                        RichText::new(format!("({})", seat.vendor))
                                            .size(11.5)
                                            .color(pal.muted),
                                    );
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        pill(
                                            ui,
                                            seat.adapter.label(),
                                            pal.accent,
                                            pal.accent_soft,
                                            pal.accent.gamma_multiply(0.35),
                                        );
                                    });
                                });
                            });
                        ui.add_space(6.0);
                    }
                    ui.add_space(8.0);
                    ui.label(
                        RichText::new(
                            "Note: Clicking either the header alert or banner alert maps to ONE canonical session (`problem:altitude_unit_mismatch`) and keeps running in the background if dismissed.",
                        )
                        .size(11.5)
                        .color(pal.muted),
                    );
                });
            });
        });

    render_overlay(ctx, runtime, ui_state, &app_context_json());
}
