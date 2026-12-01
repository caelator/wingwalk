#[path = "shared/mod.rs"]
mod shared;

use std::sync::Arc;
use wingwalk::ui::CalloutUiState;
use wingwalk::video::{ActionScript, HeadlessSession, Target, VideoConfig, VideoFormat};
use wingwalk::{RenderConfig, RepairPolicy, SimulatedBackend, WingwalkRuntime};

fn main() -> Result<(), String> {
    let rt = WingwalkRuntime::new(
        Arc::new(SimulatedBackend::default()),
        RepairPolicy::dry_run("."),
    )
    .map_err(|e| e.to_string())?
    .with_canonicalizer(Arc::new(shared::flightdeck_canonicalizer()));

    let mut ui_state = CalloutUiState {
        show_launcher_bubble: true,
        ..Default::default()
    };
    let mut dark = true;

    let render_cfg = RenderConfig::retina_1280x800().with_warmup_frames(2);
    let mut session =
        HeadlessSession::new(render_cfg.clone(), |ctx| shared::install_theme(ctx, true))
            .map_err(|e| e.to_string())?;

    let script = ActionScript::new()
        .wait(250)
        .click_text("Wingwalk")
        .wait(300)
        .click_text("Select Area")
        .wait(250)
        .drag_points(18.0, 224.0, 1262.0, 298.0, 450)
        .wait(250)
        .type_text("Altitude shows 108,240 ft instead of 33,000 ft", 20)
        .click_text("Inspect Box & Plan Fix")
        .wait(900)
        .move_to(Target::Text("Approve Fix & Wingwalk".into()), 250)
        .click_text("Approve Fix & Wingwalk")
        .wait(1200);

    let apng_cfg = VideoConfig {
        render: render_cfg.clone(),
        fps: 12,
        format: VideoFormat::Apng,
        draw_cursor: true,
        deduplicate_frames: true,
    };

    let summary = session
        .record_script(&apng_cfg, &script, "target/demo-clip.png", |ctx| {
            shared::draw_flightdeck_frame(ctx, &rt, &mut ui_state, &mut dark, "ACTION REPLAY");
        })
        .map_err(|e| e.to_string())?;

    println!(
        "recorded {} ({} rendered -> {} written, {} ms)",
        summary.out_path.display(),
        summary.frames_rendered,
        summary.frames_written,
        summary.duration_ms
    );

    Ok(())
}
