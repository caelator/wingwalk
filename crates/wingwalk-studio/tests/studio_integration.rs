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
    ProjectProfile, STUDIO_STRICT_CSP, StudioActor, StudioActorHandle, StudioRuntimeConfig,
    StudioShellConfig, StudioShellHost, StudioTab,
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

    // 1. /api/explain runs REAL 3-seat DeliberationEngine returning seatNotes + diagnosis!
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
    let exp_json: Value = serde_json::from_str(&body_exp).unwrap();
    assert_eq!(exp_json["status"], "diagnosed");
    assert_eq!(exp_json["mode"], "sim");
    assert_eq!(exp_json["seatNotes"].as_array().unwrap().len(), 3);
    assert!(exp_json["diagnosis"].is_object());

    // 1b. /api/studio/state, /api/watch/*, and /api/metrics round-trip!
    let (st_state, _, body_state) = http_req(
        srv.addr(),
        "GET",
        "/api/studio/state",
        &[("Authorization", &auth)],
        b"",
    )
    .await;
    assert_eq!(st_state, 200, "studio state failed: {body_state}");
    let state_json: Value = serde_json::from_str(&body_state).unwrap();
    assert_eq!(state_json["activeProfileName"], "Demo App");

    let (st_ws, _, body_ws) = http_req(
        srv.addr(),
        "POST",
        "/api/watch/start",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        br#"{"enableMic":true}"#,
    )
    .await;
    assert_eq!(st_ws, 200, "watch start failed: {body_ws}");

    let (st_we, _, body_we) = http_req(
        srv.addr(),
        "POST",
        "/api/watch/event",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        br##"{"kind":"click","x":120,"y":80,"target":"#btn"}"##,
    )
    .await;
    assert_eq!(st_we, 200, "watch event failed: {body_we}");

    let (st_wstop, _, body_wstop) = http_req(
        srv.addr(),
        "POST",
        "/api/watch/stop",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        b"{}",
    )
    .await;
    assert_eq!(st_wstop, 200, "watch stop failed: {body_wstop}");

    let (st_met, _, body_met) = http_req(
        srv.addr(),
        "GET",
        "/api/metrics",
        &[("Authorization", &auth)],
        b"",
    )
    .await;
    assert_eq!(st_met, 200, "metrics failed: {body_met}");
    let met_json: Value = serde_json::from_str(&body_met).unwrap();
    assert!(met_json["api_requests_total"].as_u64().unwrap() >= 5);
    assert_eq!(met_json["active_profile"], "Demo App");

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

    let host = StudioShellHost::start_with_runtime_config(
        StudioShellConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            studio_ui_root: ui_dir,
            auth_page_root: Some(auth_dir),
        },
        Some(StudioRuntimeConfig {
            bridge_url: "http://127.0.0.1:49152".into(),
            auth_url: "http://127.0.0.1:49153/auth".into(),
            mode: "sim".into(),
            webauthn_mode: "strict".into(),
            dev_token: None,
            workspace: "/tmp/ws".into(),
            allow_mutations: false,
            protocol_version: 2,
        }),
        slot,
    )
    .await
    .unwrap();

    // 0. /studio-config.json exposes runtime discovery payload with strict CSP!
    let (st_cfg, hdr_cfg, body_cfg) =
        http_req(host.addr(), "GET", "/studio-config.json", &[], b"").await;
    assert_eq!(st_cfg, 200);
    assert!(hdr_cfg.contains(&format!("Content-Security-Policy: {STUDIO_STRICT_CSP}")));
    let cfg_json: Value = serde_json::from_str(&body_cfg).unwrap();
    assert_eq!(cfg_json["bridgeUrl"], "http://127.0.0.1:49152");
    assert_eq!(cfg_json["protocolVersion"], 2);
    assert!(cfg_json.get("devToken").is_none());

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

    // 5. Built-in /favicon.ico and /favicon.svg return 200 OK with strict CSP (0 console 404s!).
    let (st_ico, hdr_ico, body_ico) = http_req(host.addr(), "GET", "/favicon.ico", &[], b"").await;
    assert_eq!(st_ico, 200);
    assert!(hdr_ico.contains("Content-Type: image/x-icon"));
    assert!(hdr_ico.contains(&format!("Content-Security-Policy: {STUDIO_STRICT_CSP}")));
    assert!(!body_ico.is_empty());

    let (st_svg, hdr_svg, body_svg) = http_req(host.addr(), "GET", "/favicon.svg", &[], b"").await;
    assert_eq!(st_svg, 200);
    assert!(hdr_svg.contains("Content-Type: image/svg+xml"));
    assert!(hdr_svg.contains(&format!("Content-Security-Policy: {STUDIO_STRICT_CSP}")));
    assert!(body_svg.contains("<svg"));

    host.shutdown();
}

#[tokio::test]
async fn workspace_wingwalk_toml_allowed_extensions_are_honored_on_boot_and_profile_switch() {
    let tmp = TempDir::new("ws-toml-policy");
    let ws_a = tmp.path().join("ws-a");
    let ws_b = tmp.path().join("ws-b");
    fs::create_dir_all(ws_a.join("app")).unwrap();
    fs::create_dir_all(ws_b.join("app")).unwrap();
    fs::write(ws_a.join("app/main.py"), "print('v1')\n").unwrap();
    fs::write(ws_a.join("README.md"), "# docs\n").unwrap();
    // Legacy v1 wingwalk.toml without schema_version or auto_test_in_worktree.
    fs::write(
        ws_a.join("wingwalk.toml"),
        "[wingwalk]\nworkspace = \".\"\n\n[repair]\nallowed_extensions = [\"rs\", \"toml\", \"py\", \"html\", \"js\", \"css\"]\n",
    )
    .unwrap();
    fs::write(ws_b.join("app/script.py"), "x = 1\n").unwrap();
    fs::write(
        ws_b.join("wingwalk.toml"),
        "schema_version = 2\n\n[repair]\nallowed_extensions = [\"py\", \"html\"]\n",
    )
    .unwrap();

    // 1. Boot profile loads `<ws_a>/wingwalk.toml` and keeps fail-closed `auto_test_in_worktree = false`.
    let profile_a = ProjectProfile::local("ws-a", "Workspace A", &ws_a, tmp.path().join("j-a"));
    assert_eq!(profile_a.config_path, Some(ws_a.join("wingwalk.toml")));
    assert_eq!(
        profile_a.config.repair.allowed_extensions,
        vec!["rs", "toml", "py", "html", "js", "css"]
    );
    assert!(
        !profile_a.config.repair.auto_test_in_worktree,
        "auto_test_in_worktree must stay fail-closed false when omitted"
    );

    let clock = Arc::new(MockClock::new(1_767_225_600_000));
    let actor = StudioActor::new(profile_a, clock.clone()).unwrap();
    let handle = StudioActorHandle::spawn(actor, &tokio::runtime::Handle::current());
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
    let tok = "ws-toml-policy-token";
    let srv = BridgeServer::start(
        BridgeServerConfig {
            bridge_token: SecretBytes::new(tok.as_bytes().to_vec()),
            allow_mutations: true,
            ..Default::default()
        },
        handle.bridge_service(),
        webauthn,
    )
    .await
    .unwrap();
    let auth = format!("Bearer {tok}");

    // 2. `/api/studio/state` reports the loaded `allowedExtensions`.
    let (st_state, _, body_state) = http_req(
        srv.addr(),
        "GET",
        "/api/studio/state",
        &[("Authorization", &auth)],
        b"",
    )
    .await;
    assert_eq!(st_state, 200);
    let state_json: Value = serde_json::from_str(&body_state).unwrap();
    assert_eq!(
        state_json["guardrails"]["allowedExtensions"],
        serde_json::json!(["rs", "toml", "py", "html", "js", "css"])
    );
    assert_eq!(state_json["guardrails"]["autoTestInWorktree"], false);

    // 3. Staging a `.py` repair SUCCEEDS under ws-a's wingwalk.toml, while unlisted `.md` is BLOCKED!
    let (st_py, _, body_py) = http_req(
        srv.addr(),
        "POST",
        "/api/repair",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        br#"{"canonicalId":"session:py-ok","edits":{"app/main.py":"print('v2')\n"}}"#,
    )
    .await;
    assert_eq!(st_py, 200, "py repair should succeed: {body_py}");

    let (st_md, _, body_md) = http_req(
        srv.addr(),
        "POST",
        "/api/repair",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        br##"{"canonicalId":"session:md-blocked","edits":{"README.md":"# blocked\n"}}"##,
    )
    .await;
    assert_eq!(st_md, 400, "unlisted .md must still be rejected: {body_md}");

    // 4. Switching profile via `POST /api/studio/profile` loads `<ws_b>/wingwalk.toml`!
    let switch_body = serde_json::json!({
        "workspace": ws_b.display().to_string(),
        "name": "Workspace B"
    })
    .to_string();
    let (st_sw, _, body_sw) = http_req(
        srv.addr(),
        "POST",
        "/api/studio/profile",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        switch_body.as_bytes(),
    )
    .await;
    assert_eq!(st_sw, 200, "profile switch failed: {body_sw}");
    let sw_json: Value = serde_json::from_str(&body_sw).unwrap();
    assert_eq!(
        sw_json["guardrails"]["allowedExtensions"],
        serde_json::json!(["py", "html"])
    );

    srv.shutdown();
}

#[tokio::test]
async fn f013_rejected_repair_never_leaks_staging_worktrees() {
    let tmp = TempDir::new("f013-no-wt-leak");
    let ws = tmp.path().join("repo");
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::write(ws.join("src/lib.rs"), "pub fn ok() -> u32 { 1 }\n").unwrap();

    // Initialize a real git repo so `prepare_staging` allocates real git worktrees!
    let git = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .current_dir(&ws)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    git(&["init", "-b", "main"]);
    git(&["config", "user.name", "Test User"]);
    git(&["config", "user.email", "test@example.com"]);
    git(&["config", "commit.gpgsign", "false"]);
    git(&["add", "."]);
    git(&["commit", "-m", "initial"]);

    let count_worktrees = || -> usize {
        git(&["worktree", "list", "--porcelain"])
            .lines()
            .filter(|l| l.starts_with("worktree "))
            .count()
    };
    assert_eq!(count_worktrees(), 1);

    let profile = ProjectProfile::local("leak-check", "Leak Check", &ws, tmp.path().join("j"));
    let clock = Arc::new(MockClock::new(1_767_225_600_000));
    let actor = StudioActor::new(profile, clock.clone()).unwrap();
    let handle = StudioActorHandle::spawn(actor, &tokio::runtime::Handle::current());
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
    let tok = "f013-no-leak-token";
    let srv = BridgeServer::start(
        BridgeServerConfig {
            bridge_token: SecretBytes::new(tok.as_bytes().to_vec()),
            allow_mutations: true,
            ..Default::default()
        },
        handle.bridge_service(),
        webauthn,
    )
    .await
    .unwrap();
    let auth = format!("Bearer {tok}");

    // 1. Path traversal edit -> 400 BEFORE worktree alloc; 0 leaked worktrees.
    let (st_trav, _, body_trav) = http_req(
        srv.addr(),
        "POST",
        "/api/repair",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        br#"{"canonicalId":"session:f013-trav","edits":{"../../etc/evil.rs":"fn bad() {}\n"}}"#,
    )
    .await;
    assert_eq!(st_trav, 400, "traversal must be 400: {body_trav}");
    assert_eq!(count_worktrees(), 1, "traversal must leak 0 worktrees");

    // 2. Absolute path edit -> 400 BEFORE worktree alloc; 0 leaked worktrees.
    let (st_abs, _, body_abs) = http_req(
        srv.addr(),
        "POST",
        "/api/repair",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        br#"{"canonicalId":"session:f013-abs","edits":{"/tmp/evil.rs":"fn bad() {}\n"}}"#,
    )
    .await;
    assert_eq!(st_abs, 400, "absolute path must be 400: {body_abs}");
    assert_eq!(count_worktrees(), 1, "absolute path must leak 0 worktrees");

    // 3. Empty/missing edits -> 400 BEFORE worktree alloc; 0 leaked worktrees.
    let (st_empty, _, body_empty) = http_req(
        srv.addr(),
        "POST",
        "/api/repair",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        br#"{"canonicalId":"session:f013-empty","edits":{}}"#,
    )
    .await;
    assert_eq!(st_empty, 400, "empty edits must be 400: {body_empty}");
    assert_eq!(count_worktrees(), 1, "empty edits must leak 0 worktrees");

    // 4. Disallowed extension (`probe.md`) -> fails during finalize_staging (400), MUST abort & clean up worktree!
    let (st_md, _, body_md) = http_req(
        srv.addr(),
        "POST",
        "/api/repair",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        br##"{"canonicalId":"session:f013-md","edits":{"probe.md":"# blocked\n"}}"##,
    )
    .await;
    assert_eq!(st_md, 400, "disallowed .md must be 400: {body_md}");
    assert_eq!(
        count_worktrees(),
        1,
        "disallowed extension failure in finalize_staging must abort & remove worktree"
    );

    srv.shutdown();
}

async fn http_req_bytes(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, String, Vec<u8>) {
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
    let split_pos = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(buf.len());
    let hdr = String::from_utf8_lossy(&buf[..split_pos]).into_owned();
    let body_bytes = if split_pos + 4 <= buf.len() {
        buf[split_pos + 4..].to_vec()
    } else {
        Vec::new()
    };
    let code = hdr
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    (code, hdr, body_bytes)
}

#[tokio::test]
async fn step2_surface_viewport_capture_detected_clis_and_voice_fail_closed() {
    let tmp = TempDir::new("step2-surface");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&ws).unwrap();

    let profile = ProjectProfile::local("step2", "Step2 Studio", &ws, tmp.path().join("j"));
    let clock = Arc::new(MockClock::new(1_767_225_600_000));
    let actor = StudioActor::new(profile, clock.clone()).unwrap();
    let handle = StudioActorHandle::spawn(actor, &tokio::runtime::Handle::current());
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
    let tok = "step2-surface-token";
    let srv = BridgeServer::start(
        BridgeServerConfig {
            bridge_token: SecretBytes::new(tok.as_bytes().to_vec()),
            allow_mutations: true,
            ..Default::default()
        },
        handle.bridge_service(),
        webauthn,
    )
    .await
    .unwrap();
    let auth = format!("Bearer {tok}");

    // 1. `GET /api/studio/state` includes `detectedClis` array and `activeSurface` object.
    let (st_state, _, body_state) = http_req(
        srv.addr(),
        "GET",
        "/api/studio/state",
        &[("Authorization", &auth)],
        b"",
    )
    .await;
    assert_eq!(st_state, 200);
    let state_json: Value = serde_json::from_str(&body_state).unwrap();
    assert!(state_json["detectedClis"].is_array());
    assert_eq!(state_json["activeSurface"]["connected"], false);
    assert_eq!(state_json["activeSurface"]["kind"], "none");

    // 2. `GET /api/surface/frame` returns 204 No Content when FrameSlot is empty.
    let (st_idle, hdr_idle, bytes_idle) = http_req_bytes(
        srv.addr(),
        "GET",
        "/api/surface/frame",
        &[("Authorization", &auth)],
        b"",
    )
    .await;
    assert_eq!(st_idle, 204, "idle frame must return 204: {hdr_idle}");
    assert!(bytes_idle.is_empty());

    // 3. Headless `POST /api/surface/capture-region` before any frame -> 200 with `hasLiveFrame: false`.
    let (st_cap0, _, body_cap0) = http_req(
        srv.addr(),
        "POST",
        "/api/surface/capture-region",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        br#"{"x":10,"y":20,"w":100,"h":50}"#,
    )
    .await;
    assert_eq!(st_cap0, 200, "headless capture failed: {body_cap0}");
    let cap0_json: Value = serde_json::from_str(&body_cap0).unwrap();
    assert_eq!(cap0_json["hasLiveFrame"], false);
    assert!(cap0_json["mediaId"].as_str().unwrap().starts_with("media-"));
    let captured_png_media_id = cap0_json["mediaId"].as_str().unwrap().to_owned();

    // 4. `POST /api/surface/connect`: screen, ssh_pty, device, invalid kind (400), SSRF metadata (403).
    let (st_scr, _, body_scr) = http_req(
        srv.addr(),
        "POST",
        "/api/surface/connect",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        br#"{"kind":"screen","label":"Main Display"}"#,
    )
    .await;
    assert_eq!(st_scr, 200, "screen connect failed: {body_scr}");
    let scr_json: Value = serde_json::from_str(&body_scr).unwrap();
    assert_eq!(scr_json["connected"], true);
    assert_eq!(scr_json["kind"], "screen");
    assert_eq!(scr_json["label"], "Main Display");

    let (st_ssh, _, body_ssh) = http_req(
        srv.addr(),
        "POST",
        "/api/surface/connect",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        br#"{"kind":"ssh_pty","host":"192.0.2.10","user":"dev","port":2222}"#,
    )
    .await;
    assert_eq!(st_ssh, 200, "ssh_pty connect failed: {body_ssh}");
    let ssh_json: Value = serde_json::from_str(&body_ssh).unwrap();
    assert_eq!(ssh_json["connected"], true);
    assert_eq!(ssh_json["kind"], "ssh_pty");
    assert_eq!(ssh_json["target"], "dev@192.0.2.10:2222");

    let (st_dev, _, body_dev) = http_req(
        srv.addr(),
        "POST",
        "/api/surface/connect",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        br#"{"kind":"device","url":"http://127.0.0.1:18765/frame","label":"Test Device"}"#,
    )
    .await;
    assert_eq!(st_dev, 200, "device connect failed: {body_dev}");
    let dev_json: Value = serde_json::from_str(&body_dev).unwrap();
    assert_eq!(dev_json["connected"], true);
    assert_eq!(dev_json["kind"], "device");

    let (st_bad_kind, _, _) = http_req(
        srv.addr(),
        "POST",
        "/api/surface/connect",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        br#"{"kind":"telepathy"}"#,
    )
    .await;
    assert_eq!(st_bad_kind, 400);

    let (st_ssrf, _, _) = http_req(
        srv.addr(),
        "POST",
        "/api/surface/connect",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        br#"{"kind":"device","url":"http://169.254.169.254/latest/meta-data"}"#,
    )
    .await;
    assert_eq!(st_ssrf, 403);

    // 5. Push a real 16x12 RGBA frame into `FrameSlot` -> `GET /api/surface/frame` returns 200 image/png!
    let rgba = [56u8, 189, 248, 255].repeat(16 * 12);
    let frame = Arc::new(
        wingwalk_media::FrameHandle::new_rgba(
            9,
            120,
            16,
            12,
            wingwalk_media::AlphaMode::Opaque,
            rgba,
        )
        .unwrap(),
    );
    handle.frame_slot().push(frame);

    let (st_frame, hdr_frame, png_bytes) = http_req_bytes(
        srv.addr(),
        "GET",
        "/api/surface/frame",
        &[
            ("Authorization", &auth),
            ("Origin", &format!("http://127.0.0.1:{}", srv.addr().port())),
        ],
        b"",
    )
    .await;
    assert_eq!(st_frame, 200, "expected 200 PNG frame: {hdr_frame}");
    assert!(hdr_frame.contains("Content-Type: image/png"));
    assert!(hdr_frame.contains("X-Wingwalk-Frame-Seq: 9"));
    assert!(hdr_frame.contains("X-Wingwalk-Frame-Width: 16"));
    assert!(hdr_frame.contains("X-Wingwalk-Frame-Height: 12"));
    assert!(hdr_frame.contains("X-Wingwalk-Frame-Seq, X-Wingwalk-Frame-Width"));
    assert!(png_bytes.starts_with(b"\x89PNG\r\n\x1a\n"));
    assert_eq!(
        u32::from_be_bytes(png_bytes[16..20].try_into().unwrap()),
        16
    );
    assert_eq!(
        u32::from_be_bytes(png_bytes[20..24].try_into().unwrap()),
        12
    );

    // 6. `POST /api/surface/capture-region` crops the live 16x12 frame to exact 8x6 PNG!
    let (st_cap1, _, body_cap1) = http_req(
        srv.addr(),
        "POST",
        "/api/surface/capture-region",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        br#"{"x":2,"y":2,"w":8,"h":6,"canonicalId":"session:step2-crop"}"#,
    )
    .await;
    assert_eq!(st_cap1, 200, "live capture-region failed: {body_cap1}");
    let cap1_json: Value = serde_json::from_str(&body_cap1).unwrap();
    assert_eq!(cap1_json["hasLiveFrame"], true);
    assert_eq!(cap1_json["width"], 8);
    assert_eq!(cap1_json["height"], 6);
    assert_eq!(cap1_json["sha256"].as_str().unwrap().len(), 64);

    // Invalid region bounds -> 400.
    let (st_bad_reg, _, _) = http_req(
        srv.addr(),
        "POST",
        "/api/surface/capture-region",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        br#"{"x":0,"y":0,"w":0,"h":10}"#,
    )
    .await;
    assert_eq!(st_bad_reg, 400);

    // 7. `POST /api/surface/disconnect` tears down surface cleanly.
    let (st_disc, _, body_disc) = http_req(
        srv.addr(),
        "POST",
        "/api/surface/disconnect",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        b"{}",
    )
    .await;
    assert_eq!(st_disc, 200, "disconnect failed: {body_disc}");
    let disc_json: Value = serde_json::from_str(&body_disc).unwrap();
    assert_eq!(disc_json["connected"], false);
    assert_eq!(disc_json["kind"], "none");

    // 8. `POST /api/voice/transcribe` fails closed on missing/unknown/non-WAV mediaId.
    let (st_v_missing, _, _) = http_req(
        srv.addr(),
        "POST",
        "/api/voice/transcribe",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        b"{}",
    )
    .await;
    assert_eq!(st_v_missing, 400);

    let (st_v_unknown, _, _) = http_req(
        srv.addr(),
        "POST",
        "/api/voice/transcribe",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        br#"{"mediaId":"media-does-not-exist"}"#,
    )
    .await;
    assert_eq!(st_v_unknown, 400);

    let bad_mime_body = serde_json::json!({ "mediaId": captured_png_media_id }).to_string();
    let (st_v_png, _, _) = http_req(
        srv.addr(),
        "POST",
        "/api/voice/transcribe",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        bad_mime_body.as_bytes(),
    )
    .await;
    assert_eq!(st_v_png, 400);

    srv.shutdown();
}
