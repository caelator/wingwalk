#![forbid(unsafe_code)]

use serde_json::Value;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use wingwalk_auth::{WebAuthnManager, WebAuthnPolicy};
use wingwalk_bridge::{BridgeServer, BridgeServerConfig};
use wingwalk_core::clock::MockClock;
use wingwalk_core::config::WebAuthnMode;
use wingwalk_core::crypto::{SecretBytes, random_hex};
use wingwalk_protocol::WatchEventKind;
use wingwalk_studio::{
    ProjectProfile, STUDIO_STRICT_CSP, StudioActor, StudioActorHandle, StudioShellConfig,
    StudioShellHost, StudioTab,
};

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!("ww-studio-{tag}-{}", random_hex(8)));
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

async fn http_req(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, String, String) {
    let mut s = TcpStream::connect(addr).await.unwrap();
    let mut req = format!("{method} {path} HTTP/1.1\r\n");
    let mut has_host = false;
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("host") {
            has_host = true;
        }
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if !has_host {
        req.push_str(&format!("Host: 127.0.0.1:{}\r\n", addr.port()));
    }
    req.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    ));
    s.write_all(req.as_bytes()).await.unwrap();
    if !body.is_empty() {
        s.write_all(body).await.unwrap();
    }
    let mut buf = Vec::new();
    let _ = s.read_to_end(&mut buf).await;
    let txt = String::from_utf8_lossy(&buf).into_owned();
    let (hdr, body_str) = txt.split_once("\r\n\r\n").unwrap_or((&txt, ""));
    let code = hdr
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    (code, hdr.to_owned(), body_str.to_owned())
}

#[tokio::test]
async fn profile_switch_immediately_stops_active_mic_watch_and_helper_browser() {
    let tmp = TempDir::new("profile-switch");
    let ws1 = tmp.path().join("ws1");
    let ws2 = tmp.path().join("ws2");
    fs::create_dir_all(&ws1).unwrap();
    fs::create_dir_all(&ws2).unwrap();

    let p1 = ProjectProfile::local("proj-a", "Alpha", &ws1, tmp.path().join("j1"));
    let p2 = ProjectProfile::local("proj-b", "Beta", &ws2, tmp.path().join("j2"));
    let clock = Arc::new(MockClock::new(1_767_225_600_000));

    let actor = StudioActor::new(p1, clock).unwrap();
    let handle = StudioActorHandle::spawn(actor, &tokio::runtime::Handle::current());

    // Start Watch Me + live mic + supervised helper child.
    let _watch_id = handle.start_watch(true).await.unwrap();
    let _seq = handle
        .record_watch_event(WatchEventKind::Scroll { dx: 0.0, dy: 40.0 })
        .await
        .unwrap();
    let mut dummy_helper = std::process::Command::new("/bin/sleep");
    dummy_helper.arg("30");
    handle.spawn_helper_browser(dummy_helper).await.unwrap();

    let before = handle.snapshot_latest();
    assert!(before.watch_sensors.watch_live);
    assert!(before.watch_sensors.mic_live);
    assert!(before.helper_browser_running);

    // Switch profile -> MUST immediately stop mic, Watch Me, and helper browser!
    let after = handle.switch_profile(p2).await.unwrap();
    assert_eq!(after.active_profile_id, "proj-b");
    assert_eq!(after.profile_switch_count, 1);
    assert!(
        !after.watch_sensors.watch_live,
        "Watch Me must stop on profile switch"
    );
    assert!(
        !after.watch_sensors.mic_live,
        "Live mic must stop on profile switch"
    );
    assert!(
        !after.helper_browser_running,
        "Helper browser child must be reaped on profile switch"
    );

    // Lock-free UI snapshot read + non-blocking try_set_tab never block.
    assert!(handle.try_set_tab(StudioTab::ThreadsAndDiff));
    let tab_snap = handle
        .set_tab(StudioTab::ProjectAndGuardrails)
        .await
        .unwrap();
    assert_eq!(tab_snap.active_tab, StudioTab::ProjectAndGuardrails);
}

#[tokio::test]
async fn studio_bridge_service_runs_end_to_end_stage_approve_and_undo_with_workspace_actor() {
    let tmp = TempDir::new("bridge-e2e");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::write(ws.join("src/lib.rs"), "pub fn v() -> u32 { 1 }\n").unwrap();

    let profile = ProjectProfile::local("demo", "Demo App", &ws, tmp.path().join("journal"));
    let clock = Arc::new(MockClock::new(1_767_225_600_000));
    let actor = StudioActor::new(profile, clock.clone()).unwrap();
    let handle = StudioActorHandle::spawn(actor, &tokio::runtime::Handle::current());
    let service = handle.bridge_service();

    let webauthn = Arc::new(
        WebAuthnManager::with_clock(
            WebAuthnPolicy {
                mode: WebAuthnMode::Off,
                keys_path: tmp.path().join("keys.toml"),
                ..Default::default()
            },
            clock,
        )
        .unwrap(),
    );

    let tok = "studio-e2e-bridge-token";
    let srv = BridgeServer::start(
        BridgeServerConfig {
            bridge_token: SecretBytes::new(tok.as_bytes().to_vec()),
            allow_mutations: true,
            ..Default::default()
        },
        service,
        webauthn,
    )
    .await
    .unwrap();
    let auth = format!("Bearer {tok}");

    // 1. /api/explain
    let (st_exp, _, body_exp) = http_req(
        srv.addr(),
        "POST",
        "/api/explain",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        br#"{"canonicalId":"session:studio-e2e","title":"Fix version","userPrompt":"bump to 2"}"#,
    )
    .await;
    assert_eq!(st_exp, 200, "explain failed: {body_exp}");

    // 2. /api/repair (stage Myers diff in isolated staging dir)
    let (st_rep, _, body_rep) = http_req(
        srv.addr(),
        "POST",
        "/api/repair",
        &[("Authorization", &auth), ("Content-Type", "application/json")],
        br#"{"canonicalId":"session:studio-e2e","edits":{"src/lib.rs":"pub fn v() -> u32 { 2 }\n"}}"#,
    )
    .await;
    assert_eq!(st_rep, 200, "repair stage failed: {body_rep}");
    let rep_json: Value = serde_json::from_str(&body_rep).unwrap();
    let sha = rep_json["patchSha256"].as_str().unwrap().to_owned();
    // Live file must still be `1` prior to approval!
    assert_eq!(
        fs::read_to_string(ws.join("src/lib.rs")).unwrap(),
        "pub fn v() -> u32 { 1 }\n"
    );

    // 3. /api/repair/approve -> atomically promotes to live workspace with disk backup
    let approve_body = format!(r#"{{"canonicalId":"session:studio-e2e","patchSha256":"{sha}"}}"#);
    let (st_app, _, body_app) = http_req(
        srv.addr(),
        "POST",
        "/api/repair/approve",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        approve_body.as_bytes(),
    )
    .await;
    assert_eq!(st_app, 200, "approve failed: {body_app}");
    assert_eq!(
        fs::read_to_string(ws.join("src/lib.rs")).unwrap(),
        "pub fn v() -> u32 { 2 }\n"
    );

    // 4. /api/revert -> restores live workspace cleanly back to `1` via durable disk backup!
    let (st_rev, _, body_rev) = http_req(
        srv.addr(),
        "POST",
        "/api/revert",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        br#"{"canonicalId":"session:studio-e2e"}"#,
    )
    .await;
    assert_eq!(st_rev, 200, "revert failed: {body_rev}");
    assert_eq!(
        fs::read_to_string(ws.join("src/lib.rs")).unwrap(),
        "pub fn v() -> u32 { 1 }\n"
    );

    srv.shutdown();
}

#[tokio::test]
async fn studio_shell_host_enforces_strict_csp_loopback_and_blocks_traversal() {
    let tmp = TempDir::new("shell-host");
    let ui_dir = tmp.path().join("studio-ui");
    let auth_dir = tmp.path().join("auth-page");
    fs::create_dir_all(&ui_dir).unwrap();
    fs::create_dir_all(&auth_dir).unwrap();
    fs::write(ui_dir.join("index.html"), "<!doctype html><h1>Studio</h1>").unwrap();
    fs::write(auth_dir.join("index.html"), "<!doctype html><h1>Auth</h1>").unwrap();
    fs::write(tmp.path().join("secret.txt"), "TOP SECRET").unwrap();

    let slot = Arc::new(wingwalk_media::FrameSlot::new("shell-test"));

    // Non-loopback bind MUST fail closed!
    assert!(
        StudioShellHost::start(
            StudioShellConfig {
                bind_addr: SocketAddr::from(([0, 0, 0, 0], 0)),
                studio_ui_root: ui_dir.clone(),
                auth_page_root: Some(auth_dir.clone()),
            },
            Arc::clone(&slot),
        )
        .await
        .is_err()
    );

    let host = StudioShellHost::start(
        StudioShellConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            studio_ui_root: ui_dir,
            auth_page_root: Some(auth_dir),
        },
        slot,
    )
    .await
    .unwrap();

    // 1. Studio index serves with strict CSP + nosniff + DENY!
    let (st_idx, hdr_idx, body_idx) = http_req(host.addr(), "GET", "/", &[], b"").await;
    assert_eq!(st_idx, 200);
    assert!(body_idx.contains("Studio"));
    assert!(hdr_idx.contains(&format!("Content-Security-Policy: {STUDIO_STRICT_CSP}")));
    assert!(hdr_idx.contains("X-Frame-Options: DENY"));
    assert!(hdr_idx.contains("X-Content-Type-Options: nosniff"));

    // 2. /auth route serves auth-page bundle with strict CSP.
    let (st_auth, hdr_auth, body_auth) =
        http_req(host.addr(), "GET", "/auth?cid=abc", &[], b"").await;
    assert_eq!(st_auth, 200);
    assert!(body_auth.contains("Auth"));
    assert!(hdr_auth.contains("Content-Security-Policy: default-src 'self'"));

    // 3. Path traversal (`/../secret.txt`) MUST be blocked 403!
    let (st_trav, _, _) = http_req(host.addr(), "GET", "/../secret.txt", &[], b"").await;
    assert_eq!(st_trav, 403);

    // 4. DNS-rebinding Host (`evil.com`) MUST be blocked 403!
    let (st_host, _, _) = http_req(host.addr(), "GET", "/", &[("Host", "evil.com")], b"").await;
    assert_eq!(st_host, 403);

    host.shutdown();
}
