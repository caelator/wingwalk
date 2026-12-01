#[path = "shared/mod.rs"]
mod shared;

use egui::{Pos2, Rect, Vec2};
use std::fs;
use std::path::Path;
use std::sync::Arc;
use wingwalk::ui::CalloutUiState;
use wingwalk::{
    CalloutSubject, Diagnosis, ExplainSession, HeadlessCamera, RenderConfig, RepairPhase,
    RepairPolicy, RepairProgress, SeatOpinion, SelectionRegion, SimulatedBackend, VisualAttachment,
    WingwalkRuntime, now_ms,
};

fn sample_diagnosis() -> Diagnosis {
    Diagnosis {
        headline: "Double meter-to-foot conversion (3.28x inflation)".into(),
        what_happened: "Sensor bus delivers barometric altitude already scaled in feet (33,000 ft), but `convert_baro_altitude_ft()` applies `3.28` a second time, displaying 108,240 ft.".into(),
        severity: "warn".into(),
        can_fix: true,
        fix_title: "Remove duplicate * 3.28 multiplier + add unit test".into(),
        fix_plan: "Update `examples/shared/mod.rs` to pass calibrated feet through unchanged, run `cargo test`, rebuild `--release`, codesign, and relaunch.".into(),
        requires_relaunch: true,
        question_for_user: String::new(),
        seat_summary: "3-Seat Council (D_3 Derangement)".into(),
        models_used: vec!["claude".into(), "codex".into(), "gemini".into()],
        seat_notes: vec![
            SeatOpinion {
                office: "Physicist".into(),
                seat_id: "claude".into(),
                adapter: "claude".into(),
                summary: "108,240 / 33,000 = 3.2800 exact m->ft scale error in attached crop.".into(),
                elapsed_ms: 410,
            },
            SeatOpinion {
                office: "Jurist".into(),
                seat_id: "codex".into(),
                adapter: "codex".into(),
                summary: "Verified cabin pressurization schedule remains unaffected.".into(),
                elapsed_ms: 445,
            },
            SeatOpinion {
                office: "Verifier".into(),
                seat_id: "gemini".into(),
                adapter: "gemini".into(),
                summary: "Add FL330 invariant test (assert 33,000 +/- 1 ft).".into(),
                elapsed_ms: 390,
            },
        ],
        ..Default::default()
    }
}

fn render_scene(
    camera: &HeadlessCamera,
    config: &RenderConfig,
    runtime: &WingwalkRuntime,
    ui_state: &mut CalloutUiState,
    mut dark: bool,
    badge: &str,
    out_path: &Path,
) -> Result<(), String> {
    let initial_dark = dark;
    let frame = camera
        .render_frame(
            config,
            |ctx| shared::install_theme(ctx, initial_dark),
            |ctx, _| {
                shared::draw_flightdeck_frame(ctx, runtime, ui_state, &mut dark, badge);
            },
        )
        .map_err(|e| e.to_string())?;
    frame.save_png(out_path).map_err(|e| e.to_string())?;
    println!(
        "rendered {} ({}x{} px)",
        out_path.display(),
        frame.width_px(),
        frame.height_px()
    );
    Ok(())
}

fn main() -> Result<(), String> {
    let out_dir = Path::new("assets");
    fs::create_dir_all(out_dir).map_err(|e| e.to_string())?;

    let camera = HeadlessCamera::new().map_err(|e| e.to_string())?;
    let info = camera.adapter_info();
    println!("wingwalk headless GPU: {} ({:?})", info.name, info.backend);

    let config = RenderConfig::retina_1280x800();
    let banner_anchor = Rect::from_min_size(Pos2::new(820.0, 290.0), Vec2::new(140.0, 32.0));
    let selection_box = Rect::from_min_max(Pos2::new(18.0, 224.0), Pos2::new(1262.0, 298.0));
    let canon_id = "problem:altitude_unit_mismatch".to_owned();

    // 1. Select Area marquee box overlay (Dark) — also captures & crops the real 2x Retina box!
    let visual_att: VisualAttachment = {
        let rt = WingwalkRuntime::new(
            Arc::new(SimulatedBackend::instant()),
            RepairPolicy::dry_run("."),
        )
        .map_err(|e| e.to_string())?
        .with_canonicalizer(Arc::new(shared::flightdeck_canonicalizer()));

        let mut clean_ui = CalloutUiState::default();
        let mut dark_flag = true;
        let clean_frame = camera
            .render_frame(
                &config,
                |ctx| shared::install_theme(ctx, true),
                |ctx, _| {
                    shared::draw_flightdeck_frame(
                        ctx,
                        &rt,
                        &mut clean_ui,
                        &mut dark_flag,
                        "SELECT AREA",
                    );
                },
            )
            .map_err(|e| e.to_string())?;
        let region = SelectionRegion::new(
            selection_box.min.x,
            selection_box.min.y,
            selection_box.width(),
            selection_box.height(),
            2.0,
        );
        let att = clean_frame
            .crop_and_annotate(
                region,
                std::env::temp_dir().join("wingwalk-doc-tmp"),
                "banner",
            )
            .map_err(|e| e.to_string())?;

        let mut sel_ui = CalloutUiState {
            preview_selection_rect: Some(selection_box),
            ..Default::default()
        };
        render_scene(
            &camera,
            &config,
            &rt,
            &mut sel_ui,
            true,
            "SELECT AREA",
            &out_dir.join("select-area-dark.png"),
        )?;
        att
    };

    let mut subject = shared::altitude_alert_subject("banner:altitude_mismatch");
    subject.visual = Some(visual_att);

    // 2. Council diagnosis callout with 2x Retina Vision attached (Dark)
    {
        let rt = WingwalkRuntime::new(
            Arc::new(SimulatedBackend::instant()),
            RepairPolicy::dry_run("."),
        )
        .map_err(|e| e.to_string())?
        .with_canonicalizer(Arc::new(shared::flightdeck_canonicalizer()));

        rt.seed_explain_session(ExplainSession {
            canonical_id: canon_id.clone(),
            subject: subject.clone(),
            loading: false,
            started_at_ms: now_ms().saturating_sub(2_400),
            diagnosis: Some(sample_diagnosis()),
            error: None,
            history: Vec::new(),
            live_seats: Vec::new(),
            current_round: 1,
            total_rounds: 1,
            idle_warning: None,
            deliberation: wingwalk::DeliberationMode::Parallel,
        });

        let mut ui = CalloutUiState::default();
        ui.open_subject(subject.clone(), Some(banner_anchor));
        render_scene(
            &camera,
            &config,
            &rt,
            &mut ui,
            true,
            "3-SEAT COUNCIL",
            &out_dir.join("callout-council-dark.png"),
        )?;
    }

    // 3. Live 4-stage self-repair progress (Dark)
    {
        let rt = WingwalkRuntime::new(
            Arc::new(SimulatedBackend::instant()),
            RepairPolicy::dry_run("."),
        )
        .map_err(|e| e.to_string())?
        .with_canonicalizer(Arc::new(shared::flightdeck_canonicalizer()));

        rt.seed_explain_session(ExplainSession {
            canonical_id: canon_id.clone(),
            subject: subject.clone(),
            loading: false,
            started_at_ms: now_ms().saturating_sub(14_000),
            diagnosis: Some(sample_diagnosis()),
            error: None,
            history: Vec::new(),
            live_seats: Vec::new(),
            current_round: 1,
            total_rounds: 1,
            idle_warning: None,
            deliberation: wingwalk::DeliberationMode::Parallel,
        });
        rt.seed_repair_progress(
            canon_id.clone(),
            RepairProgress {
                phase: RepairPhase::TestingAndBuilding,
                status_line: "Step 3/4 · Running `cargo test` & release build…".into(),
                models_used: vec!["claude".into(), "codex".into(), "gemini".into()],
                started_at_ms: now_ms().saturating_sub(14_000),
                summary: Some(
                    "Patch verified against FL330 invariant; compiling signed bundle.".into(),
                ),
                files_modified: vec![
                    "src/telemetry.rs".into(),
                    "tests/altitude_invariants.rs".into(),
                ],
                verification_note: Some("18/18 workspace tests passed (0 warnings)".into()),
                relaunch_scheduled: false,
                error: None,
                ..Default::default()
            },
        );

        let mut ui = CalloutUiState::default();
        ui.open_subject(subject.clone(), Some(banner_anchor));
        render_scene(
            &camera,
            &config,
            &rt,
            &mut ui,
            true,
            "SELF-REPAIR LIVE",
            &out_dir.join("repair-progress-dark.png"),
        )?;
    }

    // 4. Background continuation floating pill (Light)
    {
        let rt = WingwalkRuntime::new(
            Arc::new(SimulatedBackend::instant()),
            RepairPolicy::dry_run("."),
        )
        .map_err(|e| e.to_string())?
        .with_canonicalizer(Arc::new(shared::flightdeck_canonicalizer()));

        let light_subject = CalloutSubject::alert(
            "banner:altitude_mismatch",
            "Altitude Mismatch",
            "Flight Telemetry",
            "108,240 ft vs 33,000 ft",
            "Unit scale mismatch",
        );

        rt.seed_explain_session(ExplainSession {
            canonical_id: canon_id.clone(),
            subject: light_subject,
            loading: false,
            started_at_ms: now_ms().saturating_sub(14_000),
            diagnosis: Some(sample_diagnosis()),
            error: None,
            history: Vec::new(),
            live_seats: Vec::new(),
            current_round: 1,
            total_rounds: 1,
            idle_warning: None,
            deliberation: wingwalk::DeliberationMode::Parallel,
        });
        rt.seed_repair_progress(
            canon_id,
            RepairProgress {
                phase: RepairPhase::TestingAndBuilding,
                status_line: "Step 3/4 · Compiling release binary…".into(),
                models_used: vec!["claude".into(), "codex".into(), "gemini".into()],
                started_at_ms: now_ms().saturating_sub(14_000),
                summary: None,
                files_modified: vec!["src/telemetry.rs".into()],
                verification_note: None,
                relaunch_scheduled: false,
                error: None,
                ..Default::default()
            },
        );

        let mut ui = CalloutUiState::default();
        render_scene(
            &camera,
            &config,
            &rt,
            &mut ui,
            false,
            "BACKGROUND PILL",
            &out_dir.join("background-pill-light.png"),
        )?;
    }

    Ok(())
}
