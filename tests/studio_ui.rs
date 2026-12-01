#![cfg(all(feature = "hud", feature = "vision-wgpu"))]

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use wingwalk::studio::{StudioState, StudioTab, render_studio_ui};
use wingwalk::{HeadlessCamera, RenderConfig};

fn temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    std::env::temp_dir().join(format!(
        "wingwalk-studio-{label}-{}-{nanos}",
        std::process::id()
    ))
}

#[test]
fn studio_control_center_renders_all_tabs_at_desktop_and_compact_viewports() {
    let dir = temp_dir("render");
    fs::create_dir_all(&dir).unwrap();
    let cfg_path = dir.join("studio.toml");

    let mut state = StudioState::simulated_for_tests(&dir, cfg_path.clone()).expect("studio state");
    state.website_url_draft = "https://example.org".to_owned();
    state.save_config().expect("save atomic config");
    assert!(cfg_path.is_file());

    let camera = HeadlessCamera::new().expect("gpu adapter");
    let setup_frame = camera
        .render_frame(
            &RenderConfig::default()
                .with_size(960.0, 680.0)
                .with_scale(2.0),
            |ctx| ctx.set_visuals(egui::Visuals::dark()),
            |ctx, _| render_studio_ui(ctx, &mut state, None),
        )
        .expect("setup frame");

    state.active_tab = StudioTab::QuickFix;
    let quick_frame = camera
        .render_frame(
            &RenderConfig::default()
                .with_size(960.0, 680.0)
                .with_scale(2.0),
            |ctx| ctx.set_visuals(egui::Visuals::dark()),
            |ctx, _| render_studio_ui(ctx, &mut state, None),
        )
        .expect("quick fix frame");

    state.active_tab = StudioTab::Safety;
    state.refresh_git_audit();
    let compact_safety = camera
        .render_frame(
            &RenderConfig::default()
                .with_size(680.0, 560.0)
                .with_scale(1.0),
            |ctx| ctx.set_visuals(egui::Visuals::dark()),
            |ctx, _| render_studio_ui(ctx, &mut state, None),
        )
        .expect("compact safety frame");

    assert!(setup_frame.as_rgba().iter().any(|&b| b != 0));
    assert!(compact_safety.as_rgba().iter().any(|&b| b != 0));
    assert_ne!(setup_frame.as_rgba(), quick_frame.as_rgba());

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(feature = "bridge")]
#[test]
fn bridge_handle_live_pins_chrome_extension_without_restart() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use wingwalk::bridge::start_bridge_server;
    use wingwalk::{SimulatedBackend, WingwalkConfig};

    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let mut cfg = WingwalkConfig::default();
        cfg.bridge.port = 0;
        cfg.bridge.allow_origins = vec!["https://app.example.org".into()];
        cfg.wingwalk.mode = "sim".into();

        let handle = start_bridge_server(cfg, Some(Arc::new(SimulatedBackend::instant())), true)
            .await
            .expect("bridge start");
        let addr = handle.addr();
        let host = format!("localhost:{}", addr.port());
        let tok = handle.token().to_owned();
        let ext_id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let ext_origin = format!("chrome-extension://{ext_id}");

        async fn send_health(
            addr: std::net::SocketAddr,
            host: &str,
            org: &str,
            token: &str,
        ) -> u16 {
            let mut s = TcpStream::connect(addr).await.unwrap();
            let req = format!(
                "GET /api/health?pageOrigin=https://app.example.org HTTP/1.1\r\nHost: {host}\r\nOrigin: {org}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
            );
            s.write_all(req.as_bytes()).await.unwrap();
            let mut raw = Vec::new();
            s.read_to_end(&mut raw).await.unwrap();
            let text = String::from_utf8_lossy(&raw);
            text.lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|c| c.parse::<u16>().ok())
                .unwrap_or(0)
        }

        // Before live pinning -> 403
        assert_eq!(send_health(addr, &host, &ext_origin, &tok).await, 403);

        // Live pin -> immediate 200 without bridge restart
        handle.pin_extension_id(ext_id).expect("valid 32-char ID");
        assert_eq!(send_health(addr, &host, &ext_origin, &tok).await, 200);

        handle.shutdown();
    });
}
