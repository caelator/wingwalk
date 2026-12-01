#![cfg(feature = "vision-video")]

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};
use wingwalk::ui::CalloutUiState;
use wingwalk::video::{
    ActionScript, HeadlessSession, Target, VideoConfig, VideoFormat, compute_visual_diff,
};
use wingwalk::{CapturedFrame, DockCorner, Error, HeadlessCamera, RenderConfig, WingwalkPlugin};

fn temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    std::env::temp_dir().join(format!(
        "wingwalk-vid-{label}-{}-{nanos}",
        std::process::id()
    ))
}

#[test]
fn launcher_bubble_renders_cleanly_at_desktop_and_compact_viewports() {
    let camera = HeadlessCamera::new().expect("gpu adapter");
    let mut plugin = WingwalkPlugin::builder()
        .simulated()
        .corner(DockCorner::BottomRight)
        .build()
        .expect("plugin");

    let collapsed = camera
        .render_frame(
            &RenderConfig::default()
                .with_size(640.0, 480.0)
                .with_scale(2.0),
            |ctx| ctx.set_visuals(egui::Visuals::dark()),
            |ctx, _| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    ui.heading("Compact Host App");
                });
                plugin.ui(ctx);
            },
        )
        .expect("collapsed render");

    plugin.ui_state_mut().bubble_open = true;
    let expanded = camera
        .render_frame(
            &RenderConfig::default()
                .with_size(640.0, 480.0)
                .with_scale(2.0),
            |ctx| ctx.set_visuals(egui::Visuals::dark()),
            |ctx, _| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    ui.heading("Compact Host App");
                });
                plugin.ui(ctx);
            },
        )
        .expect("expanded render");

    let diff = compute_visual_diff(&collapsed, &expanded).expect("visual diff");
    assert!(
        diff.changed_pixels > 5_000,
        "opening launcher bubble must visibly change the rendered frame"
    );
}

#[test]
fn headless_session_replays_actions_loops_back_screenshot_and_streams_apng_gif() {
    let out_dir = temp_dir("replay");
    fs::create_dir_all(&out_dir).unwrap();

    let mut plugin = WingwalkPlugin::builder().simulated().build().unwrap();
    let cfg = RenderConfig::default()
        .with_size(640.0, 480.0)
        .with_scale(1.0)
        .with_warmup_frames(2);
    let mut session =
        HeadlessSession::new(cfg.clone(), |ctx| ctx.set_visuals(egui::Visuals::dark()))
            .expect("headless session");

    let script = ActionScript::new()
        .wait(80)
        .click_text("Wingwalk")
        .wait(80)
        .click_text("Select Area")
        .wait(80)
        .drag_points(40.0, 40.0, 240.0, 140.0, 120)
        .wait(80)
        .type_text("Label clipped", 20)
        .assert_visible("Inspect Box & Plan Fix");

    let apng_path = out_dir.join("replay.png");
    let apng_summary = session
        .record_script(
            &VideoConfig {
                render: cfg.clone(),
                fps: 12,
                format: VideoFormat::Apng,
                draw_cursor: true,
                deduplicate_frames: true,
            },
            &script,
            &apng_path,
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    ui.heading("Replay Target App");
                    ui.label("Barometric Altitude: 108,240 ft");
                });
                plugin.ui(ctx);
            },
        )
        .expect("APNG action-replay recording");
    assert!(apng_summary.frames_written > 1);

    let apng_bytes = fs::read(&apng_path).unwrap();
    assert!(apng_bytes.starts_with(b"\x89PNG\r\n\x1a\n"));
    let actl_pos = apng_bytes
        .windows(4)
        .position(|w| w == b"acTL")
        .expect("APNG must contain acTL chunk");
    let num_frames = u32::from_be_bytes([
        apng_bytes[actl_pos + 4],
        apng_bytes[actl_pos + 5],
        apng_bytes[actl_pos + 6],
        apng_bytes[actl_pos + 7],
    ]);
    assert_eq!(num_frames, apng_summary.frames_written);

    // Also verify GIF streaming & Target::Text missing error.
    let mut ui_state = CalloutUiState::default();
    let gif_path = out_dir.join("replay.gif");
    let gif_script = ActionScript::new()
        .wait(100)
        .move_to(Target::Point(100.0, 100.0), 100);
    let gif_summary = session
        .record_script(
            &VideoConfig {
                render: cfg,
                fps: 10,
                format: VideoFormat::Gif,
                draw_cursor: true,
                deduplicate_frames: false,
            },
            &gif_script,
            &gif_path,
            |ctx| {
                let _ = &mut ui_state;
                egui::CentralPanel::default().show(ctx, |ui| {
                    ui.label("GIF Frame");
                });
            },
        )
        .expect("GIF recording");
    assert!(gif_summary.frames_written >= 2);
    let gif_bytes = fs::read(&gif_path).unwrap();
    assert!(gif_bytes.starts_with(b"GIF89a"));

    let missing = session
        .record_script(
            &VideoConfig::default(),
            &ActionScript::new().click_text("DefinitelyNotOnScreen"),
            out_dir.join("missing.png"),
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    ui.label("Only This Text");
                });
            },
        )
        .expect_err("missing Target::Text must return TargetNotFound");
    assert!(matches!(missing, Error::TargetNotFound(_)));

    // Verify compute_visual_diff zero-diff case.
    let a = CapturedFrame::from_rgba(4, 4, 1.0, vec![10; 64]).unwrap();
    let d = compute_visual_diff(&a, &a).unwrap();
    assert_eq!(d.changed_pixels, 0);

    let _ = fs::remove_dir_all(&out_dir);
}
