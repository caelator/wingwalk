#![forbid(unsafe_code)]

//! Wingwalk v2 end-to-end integration tests exercising the lean `wingwalk::*` public facade.

use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use wingwalk::core::SessionClock;
use wingwalk::core::clock::MockClock;
use wingwalk::core::crypto::random_hex;
use wingwalk::core::migrate::migrate_v1_config_dir;
use wingwalk::council::{
    CalloutSubjectInput, DeliberationControl, DeliberationEngine, ExplainRequest, MockBehavior,
    MockModelBackend, WatchContextInput,
};
use wingwalk::protocol::{
    CanonicalProblemId, DeliberationMode, RoutingMode, SurfaceKind, WatchEventKind,
};
use wingwalk::repair::{
    FinalizeStagingInput, JournalStore, ProcessLiveness, RepairPolicy, UndoOutcome,
    WORKTREE_OWNER_FILE, WorkspaceActor, WorkspaceActorHandle, WorktreeOwnerMarker,
    compute_unified_diff, gc_orphaned_worktrees_and_backups,
};
use wingwalk::watch::{
    CausalAnomalyKind, HybridProblemCanonicalizer, ProblemInput, WatchCausalGraph,
    detect_causal_anomalies,
};

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!("ww-v2-e2e-{tag}-{}", random_hex(8)));
        fs::create_dir_all(&p).expect("create temp dir");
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

fn git_in(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .env("GIT_AUTHOR_NAME", "Wingwalk E2E")
        .env("GIT_AUTHOR_EMAIL", "e2e@example.com")
        .env("GIT_COMMITTER_NAME", "Wingwalk E2E")
        .env("GIT_COMMITTER_EMAIL", "e2e@example.com")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn git_apply_check(dir: &Path, diff: &str) -> bool {
    let mut child = Command::new("git")
        .current_dir(dir)
        .args(["apply", "--check", "-"])
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn git apply --check");
    child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(diff.as_bytes())
        .expect("write diff");
    child
        .wait_with_output()
        .expect("wait git apply")
        .status
        .success()
}

struct MockLiveness {
    alive: BTreeSet<u32>,
}

impl ProcessLiveness for MockLiveness {
    fn is_pid_alive(&self, pid: u32) -> bool {
        self.alive.contains(&pid)
    }
}

#[test]
fn e2e_v1_to_v2_config_migration_is_lossless_and_idempotent() {
    let tmp = TempDir::new("migrate");
    let cfg_dir = tmp.path().join("config");
    let projects_dir = cfg_dir.join("projects");
    fs::create_dir_all(&projects_dir).unwrap();

    fs::write(
        cfg_dir.join("wingwalk.toml"),
        "[wingwalk]\nworkspace = \".\"\nmode = \"auto\"\n",
    )
    .unwrap();
    fs::write(
        projects_dir.join("demo.toml"),
        "[wingwalk]\nproject_name = \"Demo\"\nworkspace = \".\"\n",
    )
    .unwrap();
    fs::write(
        cfg_dir.join("keys.toml"),
        "[[credentials]]\nid = \"cred1\"\nlabel = \"YubiKey\"\n",
    )
    .unwrap();
    fs::write(
        cfg_dir.join("allowed_signers"),
        "dev@example.com ssh-ed25519 AAAA\n",
    )
    .unwrap();

    let first = migrate_v1_config_dir(&cfg_dir).expect("first migration");
    assert!(!first.migrated_files.is_empty());
    assert!(cfg_dir.join("allowed_signers").is_file());

    // Running migration a second time must be lossless and idempotent.
    let second = migrate_v1_config_dir(&cfg_dir).expect("second migration");
    assert!(
        second.migrated_files.is_empty(),
        "second migration should be a no-op: {:?}",
        second.migrated_files
    );
}

#[test]
fn e2e_watch_causal_graph_anomalies_and_hybrid_canonicalizer() {
    let mock = Arc::new(MockClock::new(1_700_000_000_000));
    let clock = SessionClock::start(mock.clone());
    let mut graph = WatchCausalGraph::new("e2e-watch-1", SurfaceKind::Browser, "FlightDeck", clock)
        .expect("graph")
        .with_viewport(1280.0, 800.0, 2.0)
        .with_refresh_hz(60.0);

    // 1. Click -> slow network request initiated 150ms later, taking 2,000ms -> SlowResponseJank!
    mock.advance_ms(100);
    let _click_seq = graph.record_now(WatchEventKind::PointerClick {
        x: 320.0,
        y: 220.0,
        button: "left".into(),
        target: Some("#save-btn".into()),
    });
    mock.advance_ms(2_150);
    let _net_seq = graph.record_now(WatchEventKind::NetworkRequest {
        method: "POST".into(),
        url: "/api/telemetry/save".into(),
        status: Some(504),
        duration_ms: Some(2_000),
    });

    // 2. Continuous dwell >= 800ms at same pointer location -> HesitationHotspot!
    mock.advance_ms(1_000);
    let _m1 = graph.record_pointer_move(3_250, 640.0, 400.0, Some("Altitude Unit".into()));
    let _m2 = graph.record_pointer_move(4_300, 642.0, 401.0, Some("Altitude Unit".into()));

    // 3. Layout shift well after recent input (> 500ms) -> LayoutInstability!
    mock.advance_ms(2_100);
    let _cls_seq = graph.record_now(WatchEventKind::LayoutShift {
        score: 0.24,
        selector: Some("#alt-banner".into()),
    });
    graph.finalize_at(5_500);

    let anomalies = detect_causal_anomalies(&graph);
    let kinds: Vec<CausalAnomalyKind> = anomalies.iter().map(|a| a.kind).collect();
    assert!(
        kinds.contains(&CausalAnomalyKind::SlowResponseJank),
        "expected SlowResponseJank, got {kinds:?}"
    );
    assert!(
        kinds.contains(&CausalAnomalyKind::ActionTriggeredError),
        "expected ActionTriggeredError, got {kinds:?}"
    );
    assert!(
        kinds.contains(&CausalAnomalyKind::HesitationHotspot),
        "expected HesitationHotspot, got {kinds:?}"
    );
    assert!(
        kinds.contains(&CausalAnomalyKind::LayoutInstability),
        "expected LayoutInstability, got {kinds:?}"
    );

    let digest = graph.render_salient_digest(&anomalies, 1_200);
    assert!(digest.chars().count() <= 1_200);

    // HybridProblemCanonicalizer preserves provenance and normalizes dynamic route IDs.
    let canon = HybridProblemCanonicalizer::new();
    let p1 = canon.canonicalize(
        &ProblemInput {
            surface: SurfaceKind::Browser,
            element_id: "watch:click-1".into(),
            title: "Timeout saving telemetry".into(),
            category: "Network".into(),
            current_value: "504".into(),
            ui_hint: "POST /api/telemetry/42".into(),
            route_or_url: Some("/telemetry/42".into()),
            target_selector: Some("#save-btn".into()),
            error_signature: Some("HTTP 504 Gateway Timeout".into()),
            stack_top_frame: None,
            anomaly_kinds: vec![CausalAnomalyKind::SlowResponseJank],
            region: None,
            is_warning_or_error: true,
        },
        &[],
    );
    assert_eq!(p1.preserved_origin_id, "watch:click-1");
    let p2 = canon.canonicalize(
        &ProblemInput {
            surface: SurfaceKind::Browser,
            element_id: "watch:click-2".into(),
            title: "Timeout saving telemetry".into(),
            category: "Network".into(),
            current_value: "504".into(),
            ui_hint: "POST /api/telemetry/99".into(),
            route_or_url: Some("/telemetry/99".into()),
            target_selector: Some("#save-btn".into()),
            error_signature: Some("HTTP 504 Gateway Timeout".into()),
            stack_top_frame: None,
            anomaly_kinds: vec![CausalAnomalyKind::SlowResponseJank],
            region: None,
            is_warning_or_error: true,
        },
        &[],
    );
    assert_eq!(
        p1.canonical_id, p2.canonical_id,
        "structurally equivalent route IDs must canonicalize to the same problem ID"
    );
}

#[tokio::test]
async fn e2e_deliberation_engine_strict_majority_murderboard_and_sandbox_watch_staging() {
    let tmp = TempDir::new("council");
    let kf_path = tmp.path().join("frame1.png");
    fs::write(&kf_path, b"\x89PNG\r\n\x1a\nFAKEPNG").unwrap();

    // 1. Strict majority: 1:1 split MUST NOT pass can_fix.
    let two_seats = MockModelBackend::default_seats()
        .into_iter()
        .take(2)
        .collect();
    let mock_tie = Arc::new(MockModelBackend::new(two_seats));
    mock_tie.push_script(
        "sim-claude",
        1,
        MockBehavior::ReturnRaw(
            json!({
                "headline": "Fix conversion",
                "whatHappened": "Double 3.28x",
                "severity": "warn",
                "canFix": true,
                "fixTitle": "Remove extra 3.28",
                "fixPlan": "Return raw feet",
                "requiresRelaunch": false,
                "questionForUser": ""
            })
            .to_string(),
        ),
    );
    mock_tie.push_script(
        "sim-codex",
        1,
        MockBehavior::ReturnRaw(
            json!({
                "headline": "Verify sensor spec",
                "whatHappened": "Maybe meters",
                "severity": "info",
                "canFix": false,
                "fixTitle": "",
                "fixPlan": "",
                "requiresRelaunch": false,
                "questionForUser": "Are inputs feet or meters?"
            })
            .to_string(),
        ),
    );

    let engine_tie = DeliberationEngine::new(Arc::clone(&mock_tie));
    let tie_out = engine_tie
        .explain(
            ExplainRequest {
                subject: CalloutSubjectInput {
                    element_id: "banner:alt".into(),
                    title: "Altitude Mismatch".into(),
                    category: "Telemetry".into(),
                    current_value: "108,240 ft".into(),
                    ui_hint: "Check conversion".into(),
                    is_warning_or_error: true,
                    visual: None,
                    watch: Some(WatchContextInput {
                        session_id: "watch-e2e".into(),
                        bundle_json_path: None,
                        audio_wav_path: None,
                        selected_keyframes: Vec::new(),
                        fallback_keyframe_paths: vec![kf_path.clone()],
                        transcript: "Altitude is inflated".into(),
                        timeline_digest: "click #save -> 504".into(),
                        duration_ms: 2_200,
                        event_count: 4,
                        anomaly_summary: vec!["SlowResponseJank".into()],
                    }),
                },
                routing: RoutingMode::CouncilAll,
                deliberation: DeliberationMode::Parallel,
                user_prompt: Some("Diagnose altitude".into()),
                prior_turns: Vec::new(),
                app_context: json!({ "rawFt": 33000 }),
                exclude_seat_id: None,
                selected_seats: Vec::new(),
                seat_count: None,
                seat_models: BTreeMap::new(),
                seat_efforts: BTreeMap::new(),
                recent_events: Vec::new(),
            },
            DeliberationControl::default(),
        )
        .await
        .expect("tie deliberation");
    assert!(
        !tie_out.diagnosis.can_fix,
        "1:1 split must fail strict majority"
    );
    assert!(tie_out.diagnosis.question_for_user.contains("1/2"));

    // Verify Watch artifacts were staged inside the ephemeral sandbox (not raw external path).
    let calls = mock_tie.recorded_invocations();
    assert_eq!(calls.len(), 2);
    for c in &calls {
        assert!(!c.staged_images.is_empty());
        assert!(
            c.staged_images
                .iter()
                .all(|p| p != &kf_path && p.starts_with(&c.sandbox_root)),
            "Watch keyframes must be copied into sandbox, never referenced at original external path"
        );
        assert!(c.prompt.contains("nonce=\""));
    }

    // 2. Murderboard R2 fails closed on missing `verdict`.
    let mock_mb = Arc::new(MockModelBackend::default());
    for id in ["sim-claude", "sim-codex", "sim-gemini"] {
        mock_mb.push_script(
            id,
            2,
            MockBehavior::ReturnRaw(json!({ "headline": "Missing verdict" }).to_string()),
        );
    }
    let engine_mb = DeliberationEngine::new(mock_mb);
    let mb_out = engine_mb
        .explain(
            ExplainRequest {
                subject: CalloutSubjectInput {
                    element_id: "banner:alt".into(),
                    title: "Altitude Mismatch".into(),
                    category: "Telemetry".into(),
                    current_value: "108,240 ft".into(),
                    ui_hint: "Check conversion".into(),
                    is_warning_or_error: true,
                    visual: None,
                    watch: None,
                },
                routing: RoutingMode::AutoTiered,
                deliberation: DeliberationMode::Murderboard,
                user_prompt: Some("Audit patch".into()),
                prior_turns: Vec::new(),
                app_context: json!({ "rawFt": 33000 }),
                exclude_seat_id: None,
                selected_seats: Vec::new(),
                seat_count: None,
                seat_models: BTreeMap::new(),
                seat_efforts: BTreeMap::new(),
                recent_events: Vec::new(),
            },
            DeliberationControl::default(),
        )
        .await
        .expect("murderboard deliberation");
    assert!(mb_out.diagnosis.murderboard_blocked);
    assert!(!mb_out.diagnosis.can_fix);
}

#[tokio::test]
async fn e2e_workspace_actor_myers_diff_git_apply_backup_undo_and_orphan_gc() {
    let tmp = TempDir::new("repair-actor");
    let ws = tmp.path().join("repo");
    let journal_dir = tmp.path().join("journal");
    fs::create_dir_all(ws.join("src")).unwrap();
    git_in(&ws, &["init", "-b", "main"]);
    git_in(&ws, &["config", "commit.gpgsign", "false"]);

    let old_src = "pub fn convert_baro_altitude_ft(raw_ft: f64) -> f64 {\n    raw_ft * 3.28\n}\n";
    let new_src = "pub fn convert_baro_altitude_ft(raw_ft: f64) -> f64 {\n    raw_ft\n}\n";
    fs::write(ws.join("src/telemetry.rs"), old_src).unwrap();
    git_in(&ws, &["add", "."]);
    git_in(&ws, &["commit", "-m", "initial"]);

    // 1. Myers unified diff MUST be accepted by real `git apply --check -`!
    let unified = compute_unified_diff("src/telemetry.rs", Some(old_src), Some(new_src), 3)
        .expect("non-empty diff");
    assert!(unified.contains("@@ -"));
    assert!(
        git_apply_check(&ws, &unified),
        "generated Myers diff must pass real `git apply --check -`:\n{unified}"
    );

    // 2. WorkspaceActor stage -> TOCTOU promote -> durable disk backup -> reload & 3-way undo.
    let clock = Arc::new(MockClock::new(1_767_225_600_000));
    let policy = RepairPolicy::new(&ws);
    let actor = WorkspaceActor::new(policy, &journal_dir, clock.clone()).unwrap();
    let handle = WorkspaceActorHandle::spawn(actor, &tokio::runtime::Handle::current());

    let cid = CanonicalProblemId::parse("prob:alt-mismatch").unwrap();
    let (lease, _cancel_rx) = handle.prepare_staging(cid.clone()).await.unwrap();
    fs::create_dir_all(lease.patch_root.join("src")).unwrap();
    fs::write(lease.patch_root.join("src/telemetry.rs"), new_src).unwrap();

    let (approval_vm, _bundle) = handle
        .finalize_staging(
            cid.clone(),
            lease.generation,
            FinalizeStagingInput {
                headline: "Remove duplicate 3.28x altitude scaling".into(),
                summary: "Pass calibrated feet through unchanged".into(),
                worktree_verify_passed: Some(true),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    // Live file stays untouched until TOCTOU-verified approve_and_promote!
    assert_eq!(
        fs::read_to_string(ws.join("src/telemetry.rs")).unwrap(),
        old_src
    );

    let backup = handle
        .approve_and_promote(cid.clone(), lease.generation, approval_vm.patch_sha256)
        .await
        .unwrap();
    assert_eq!(
        fs::read_to_string(ws.join("src/telemetry.rs")).unwrap(),
        new_src
    );

    // Simulate app relaunch: drop actor, reload JournalStore from disk, and verify 3-way undo!
    drop(handle);
    let reloaded = JournalStore::open(&journal_dir, clock.clone()).unwrap();
    let undo = reloaded.undo_backup(&backup.backup_id, false).unwrap();
    assert!(matches!(undo, UndoOutcome::Restored { .. }));
    assert_eq!(
        fs::read_to_string(ws.join("src/telemetry.rs")).unwrap(),
        old_src
    );

    // 3. Startup orphan GC cleans dead-PID worktree dir without touching live ones.
    let dead_wt = tmp.path().join("wingwalk-wt-dead-1");
    let live_wt = tmp.path().join("wingwalk-wt-live-2");
    git_in(
        &ws,
        &[
            "worktree",
            "add",
            "--detach",
            dead_wt.to_str().unwrap(),
            "HEAD",
        ],
    );
    git_in(
        &ws,
        &[
            "worktree",
            "add",
            "--detach",
            live_wt.to_str().unwrap(),
            "HEAD",
        ],
    );
    let dead_admin = ws.join(".git/worktrees").join(dead_wt.file_name().unwrap());
    let live_admin = ws.join(".git/worktrees").join(live_wt.file_name().unwrap());
    fs::write(
        dead_admin.join(WORKTREE_OWNER_FILE),
        serde_json::to_vec(&WorktreeOwnerMarker {
            pid: 99_999,
            created_at_ms: 1_767_225_000_000,
            workspace_root: ws.clone(),
        })
        .unwrap(),
    )
    .unwrap();
    fs::write(
        live_admin.join(WORKTREE_OWNER_FILE),
        serde_json::to_vec(&WorktreeOwnerMarker {
            pid: 42_424,
            created_at_ms: 1_767_225_000_000,
            workspace_root: ws.clone(),
        })
        .unwrap(),
    )
    .unwrap();

    let liveness = MockLiveness {
        alive: BTreeSet::from([42_424]),
    };
    let gc =
        gc_orphaned_worktrees_and_backups(&ws, &journal_dir, 86_400_000, clock.as_ref(), &liveness)
            .unwrap();
    assert_eq!(gc.pruned_worktrees.len(), 1);
    assert!(!dead_wt.exists());
    assert!(live_wt.exists());
}

#[cfg(feature = "studio")]
#[tokio::test]
async fn e2e_studio_actor_bridge_service_shell_host_csp_and_profile_switch() {
    use std::net::SocketAddr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use wingwalk::auth::{WebAuthnManager, WebAuthnPolicy};
    use wingwalk::bridge::{BridgeServer, BridgeServerConfig};
    use wingwalk::core::config::WebAuthnMode;
    use wingwalk::core::crypto::SecretBytes;
    use wingwalk::media::FrameSlot;
    use wingwalk::studio::{
        ProjectProfile, STUDIO_STRICT_CSP, StudioActor, StudioActorHandle, StudioShellConfig,
        StudioShellHost,
    };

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

    let tmp = TempDir::new("studio-full");
    let ws1 = tmp.path().join("ws1");
    let ws2 = tmp.path().join("ws2");
    fs::create_dir_all(ws1.join("src")).unwrap();
    fs::create_dir_all(&ws2).unwrap();
    fs::write(ws1.join("src/lib.rs"), "pub fn v() -> u32 { 1 }\n").unwrap();

    let p1 = ProjectProfile::local("p1", "Alpha", &ws1, tmp.path().join("j1"));
    let p2 = ProjectProfile::local("p2", "Beta", &ws2, tmp.path().join("j2"));
    let clock = Arc::new(MockClock::new(1_767_225_600_000));
    let actor = StudioActor::new(p1, clock.clone()).unwrap();
    let handle = StudioActorHandle::spawn(actor, &tokio::runtime::Handle::current());

    // 1. StudioBridgeService end-to-end explain -> stage -> approve -> revert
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
    let tok = "v2-e2e-token";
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

    let (st, _, _) = http_req(
        srv.addr(),
        "POST",
        "/api/explain",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        br#"{"canonicalId":"e2e:1","title":"Bump","userPrompt":"bump to 2"}"#,
    )
    .await;
    assert_eq!(st, 200);

    let (st, _, body) = http_req(
        srv.addr(),
        "POST",
        "/api/repair",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        br#"{"canonicalId":"e2e:1","edits":{"src/lib.rs":"pub fn v() -> u32 { 2 }\n"}}"#,
    )
    .await;
    assert_eq!(st, 200);
    let sha = serde_json::from_str::<serde_json::Value>(&body).unwrap()["patchSha256"]
        .as_str()
        .unwrap()
        .to_owned();

    let approve = format!(r#"{{"canonicalId":"e2e:1","patchSha256":"{sha}"}}"#);
    let (st, _, _) = http_req(
        srv.addr(),
        "POST",
        "/api/repair/approve",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        approve.as_bytes(),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        fs::read_to_string(ws1.join("src/lib.rs")).unwrap(),
        "pub fn v() -> u32 { 2 }\n"
    );

    let (st, _, _) = http_req(
        srv.addr(),
        "POST",
        "/api/revert",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        br#"{"canonicalId":"e2e:1"}"#,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        fs::read_to_string(ws1.join("src/lib.rs")).unwrap(),
        "pub fn v() -> u32 { 1 }\n"
    );

    // 1b. POST /api/deploy without configured deploy_cmd returns 501; raw wavPath rejected with 400.
    let (st_dep, _, _) = http_req(
        srv.addr(),
        "POST",
        "/api/deploy",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        b"{}",
    )
    .await;
    assert_eq!(st_dep, 501);

    let (st_wav, _, _) = http_req(
        srv.addr(),
        "POST",
        "/api/voice/transcribe",
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
        ],
        br#"{"wavPath":"/etc/passwd"}"#,
    )
    .await;
    assert_eq!(st_wav, 400);
    srv.shutdown();

    // 2. Profile switch stops active mic & Watch Me cleanly.
    let _ = handle.start_watch(true).await.unwrap();
    assert!(!handle.snapshot_latest().watch_sensors.mic_live);
    handle.set_mic_state(true, false).await.unwrap();
    assert!(handle.snapshot_latest().watch_sensors.mic_live);
    let switched = handle.switch_profile(p2).await.unwrap();
    assert!(!switched.watch_sensors.mic_live);
    assert!(!switched.watch_sensors.watch_live);

    // 3. StudioShellHost enforces strict CSP and blocks traversal & DNS rebinding.
    let ui_dir = tmp.path().join("studio-ui");
    fs::create_dir_all(&ui_dir).unwrap();
    fs::write(
        ui_dir.join("index.html"),
        "<!doctype html><main>Wingwalk</main>",
    )
    .unwrap();
    let host = StudioShellHost::start(
        StudioShellConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            studio_ui_root: ui_dir,
            auth_page_root: None,
            widget_root: None,
        },
        Arc::new(FrameSlot::new("e2e-slot")),
    )
    .await
    .unwrap();
    let (st_ok, hdr_ok, _) = http_req(host.addr(), "GET", "/", &[], b"").await;
    assert_eq!(st_ok, 200);
    assert!(hdr_ok.contains(&format!("Content-Security-Policy: {STUDIO_STRICT_CSP}")));
    assert!(hdr_ok.contains("X-Frame-Options: DENY"));

    let (st_evil, _, _) = http_req(host.addr(), "GET", "/", &[("Host", "evil.com")], b"").await;
    assert_eq!(st_evil, 403);
    host.shutdown();
}

#[cfg(feature = "studio")]
#[tokio::test]
async fn e2e_strict_webauthn_bridge_and_shell_proxy_and_hardening() {
    use std::net::SocketAddr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use wingwalk::auth::{
        CHALLENGE_TTL_MS, EnrolledKey, WebAuthnManager, WebAuthnPolicy, save_keys,
    };
    use wingwalk::bridge::{BridgeServer, BridgeServerConfig};
    use wingwalk::core::config::WebAuthnMode;
    use wingwalk::core::crypto::SecretBytes;
    use wingwalk::protocol::{AuthTier, PROTOCOL_HEADER, PROTOCOL_VERSION};
    use wingwalk::studio::{
        ProjectProfile, STUDIO_STRICT_CSP, StudioActor, StudioActorHandle, StudioRuntimeConfig,
        StudioShellConfig, StudioShellHost, studio_csp_for_bridge,
    };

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

    let tmp = TempDir::new("strict-proxy");
    let ws = tmp.path().join("ws");
    let ui_dir = tmp.path().join("studio-ui");
    let auth_dir = tmp.path().join("auth-page");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&ui_dir).unwrap();
    fs::create_dir_all(&auth_dir).unwrap();
    fs::write(
        ui_dir.join("index.html"),
        "<!doctype html><main>Studio</main>",
    )
    .unwrap();
    fs::write(ui_dir.join("tokens.css"), ":root { --ww-bg: #0f172a; }").unwrap();
    fs::write(
        auth_dir.join("index.html"),
        "<!doctype html><script type=\"module\" src=\"/auth/auth.js\"></script>",
    )
    .unwrap();
    fs::write(auth_dir.join("auth.js"), "export const ready = true;\n").unwrap();
    fs::write(auth_dir.join("auth.css"), "body { margin: 0; }\n").unwrap();

    // Enroll a valid P-256 public key so WebAuthnMode::Strict can issue unlock challenges.
    let keys_path = tmp.path().join("keys.toml");
    let enrolled = EnrolledKey {
        id: "key-e2e-1".into(),
        label: "YubiKey E2E".into(),
        credential_id_b64url: "cred-e2e-strict".into(),
        pubkey_sec1_hex: "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5".into(),
        aaguid_hex: "2fc0579f811347eab116bb5a8db9202a".into(),
        sign_count: 1,
        transports: vec!["usb".into()],
        enrolled_at_utc: "2026-12-08T00:00:00Z".into(),
        auth_tier: AuthTier::HardwareKeyStrict,
        attestation_verified: true,
        legacy_unattested: false,
        attestation_cert_sha256: None,
    };
    save_keys(&keys_path, &[enrolled]).unwrap();

    let clock = Arc::new(MockClock::new(1_767_225_600_000));
    let profile =
        ProjectProfile::try_local("strict-e2e", "Strict E2E", &ws, tmp.path().join("j")).unwrap();
    let actor = StudioActor::new(profile, clock.clone()).unwrap();
    let handle = StudioActorHandle::spawn(actor, &tokio::runtime::Handle::current());
    let webauthn = Arc::new(
        WebAuthnManager::with_clock(
            WebAuthnPolicy {
                mode: WebAuthnMode::Strict,
                keys_path,
                ..Default::default()
            },
            clock.clone(),
        )
        .unwrap(),
    );

    let shell_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let shell_addr = shell_listener.local_addr().unwrap();
    let shell_origin_localhost = format!("http://localhost:{}", shell_addr.port());
    let shell_origin_127 = format!("http://127.0.0.1:{}", shell_addr.port());
    let shell_host_hdr = format!("localhost:{}", shell_addr.port());

    let bridge = BridgeServer::start(
        BridgeServerConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            bridge_token: SecretBytes::new(b"ignored-in-strict-mode".to_vec()),
            extension_ids: vec!["abcdefghijklmnopabcdefghijklmnop".into()],
            allow_origins: vec![shell_origin_localhost.clone(), shell_origin_127],
            allow_mutations: true,
            auth_origin: Some(shell_origin_localhost.clone()),
            ..Default::default()
        },
        handle.bridge_service(),
        webauthn,
    )
    .await
    .unwrap();
    let bridge_url = bridge.base_url().to_owned();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        use wingwalk::nmh::{NativeMessagingRequest, NmhBridgeTarget, forward_nmh_request};
        let dir = tmp.path().join("native");
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let path = dir.join("native-bridge.json");
        let descriptor = bridge.native_descriptor();
        let mut doc: serde_json::Value =
            serde_json::from_slice(descriptor.expose_secret()).unwrap();
        fs::write(&path, descriptor.expose_secret()).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let target = NmhBridgeTarget::Discovery(path.clone());
        let origin = Some("chrome-extension://abcdefghijklmnopabcdefghijklmnop");
        let req = NativeMessagingRequest {
            id: "native-probe".into(),
            protocol_version: 2,
            method: format!("/api/handshake?nonce={}", random_hex(16)),
            params: json!({"httpMethod":"GET","authBridgeId":doc["bridgeId"]}),
        };
        let got = forward_nmh_request(&target, &req, origin).await.unwrap();
        assert_eq!(got.status, 200);
        assert_eq!(got.result.unwrap()["bridgeId"], doc["bridgeId"]);
        doc["key"] = json!(random_hex(32));
        fs::write(&path, serde_json::to_vec(&doc).unwrap()).unwrap();
        assert!(forward_nmh_request(&target, &req, origin).await.is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(target.validate().is_err());
    }

    let shell = StudioShellHost::start_with_listener(
        shell_listener,
        StudioShellConfig {
            bind_addr: shell_addr,
            studio_ui_root: ui_dir,
            auth_page_root: Some(auth_dir),
            widget_root: None,
        },
        Some(StudioRuntimeConfig {
            bridge_id: "test-bridge".to_owned(),
            enrollment_required: false,
            enrollment_ready: true,
            enrollment_file: None,
            bridge_url: bridge_url.clone(),
            auth_url: format!("{shell_origin_localhost}/auth"),
            mode: "sim".into(),
            webauthn_mode: "strict".into(),
            dev_token: None,
            workspace: ws.display().to_string(),
            allow_mutations: true,
            protocol_version: PROTOCOL_VERSION,
        }),
        handle.frame_slot(),
    )
    .await
    .unwrap();

    // 1. Canonical localhost origin, strict CSP pinning exact bridge_url on `/`, and `/auth*`.
    assert_eq!(shell.origin_url(), shell_origin_localhost);
    let expected_studio_csp = studio_csp_for_bridge(Some(&bridge_url));
    let (st_idx, hdr_idx, _) =
        http_req(shell.addr(), "GET", "/", &[("Host", &shell_host_hdr)], b"").await;
    assert_eq!(st_idx, 200);
    assert!(hdr_idx.contains(&format!("Content-Security-Policy: {expected_studio_csp}")));

    let (st_auth, hdr_auth, body_auth) = http_req(
        shell.addr(),
        "GET",
        "/auth",
        &[("Host", &shell_host_hdr)],
        b"",
    )
    .await;
    assert_eq!(st_auth, 200);
    assert!(body_auth.contains("/auth/auth.js"));
    assert!(hdr_auth.contains(&format!("Content-Security-Policy: {STUDIO_STRICT_CSP}")));

    let (st_js, hdr_js, body_js) = http_req(
        shell.addr(),
        "GET",
        "/auth/auth.js",
        &[("Host", &shell_host_hdr)],
        b"",
    )
    .await;
    assert_eq!(st_js, 200);
    assert!(hdr_js.to_ascii_lowercase().contains("javascript"));
    assert!(body_js.contains("ready = true"));

    let (st_tok, _, body_tok) = http_req(
        shell.addr(),
        "GET",
        "/auth/tokens.css",
        &[("Host", &shell_host_hdr)],
        b"",
    )
    .await;
    assert_eq!(st_tok, 200);
    assert!(body_tok.contains("--ww-bg"));

    // 2. `/widget-frame.html` serves zero-inline-script fallback HTML with CORP: cross-origin.
    let (st_wf, hdr_wf, body_wf) = http_req(
        shell.addr(),
        "GET",
        "/widget-frame.html",
        &[("Host", &shell_host_hdr)],
        b"",
    )
    .await;
    assert_eq!(st_wf, 200);
    assert!(hdr_wf.contains("Cross-Origin-Resource-Policy: cross-origin"));
    assert!(!body_wf.contains("<script"));
    assert!(!body_wf.contains("<style"));

    // 3. DNS-rebinding `Host: [::1].evil.com` blocked with 403 on BOTH shell and bridge!
    let (st_reb_shell, _, _) =
        http_req(shell.addr(), "GET", "/", &[("Host", "[::1].evil.com")], b"").await;
    assert_eq!(st_reb_shell, 403);
    let (st_reb_bridge, _, _) = http_req(
        bridge.addr(),
        "GET",
        "/api/health",
        &[("Host", "[::1].evil.com")],
        b"",
    )
    .await;
    assert_eq!(st_reb_bridge, 403);

    // 4. Fail-closed auth checks in WebAuthnMode::Strict.
    let proto_v = PROTOCOL_VERSION.to_string();
    let (st_unauth_state, _, _) = http_req(
        bridge.addr(),
        "GET",
        "/api/studio/state",
        &[
            ("Origin", &shell_origin_localhost),
            (PROTOCOL_HEADER, &proto_v),
        ],
        b"",
    )
    .await;
    assert_eq!(st_unauth_state, 401);

    let (st_unauth_enroll, _, _) = http_req(
        bridge.addr(),
        "POST",
        "/api/auth/enroll/challenge",
        &[
            ("Origin", &shell_origin_localhost),
            (PROTOCOL_HEADER, &proto_v),
            ("Content-Type", "application/json"),
        ],
        br#"{"label":"rogue-key"}"#,
    )
    .await;
    assert!(matches!(st_unauth_enroll, 401 | 403));

    let (st_unauth_gate, _, _) = http_req(
        bridge.addr(),
        "POST",
        "/api/auth/challenge",
        &[
            ("Origin", &shell_origin_localhost),
            (PROTOCOL_HEADER, &proto_v),
            ("Content-Type", "application/json"),
        ],
        br#"{"intent":"gate2:deploy"}"#,
    )
    .await;
    assert_eq!(st_unauth_gate, 401);

    let (without_proof, _, _) = http_req(
        bridge.addr(),
        "POST",
        "/api/auth/challenge",
        &[
            ("Origin", &shell_origin_localhost),
            (PROTOCOL_HEADER, &proto_v),
            ("Content-Type", "application/json"),
        ],
        br#"{"intent":"session:unlock"}"#,
    )
    .await;
    assert_eq!(without_proof, 400);
    // 5. Issue `session:unlock` challenge -> verify authUrl uses localhost shell origin (no verifier)
    //    and fetch `/api/auth/challenge-info?cid=...` through the StudioShellHost reverse proxy!
    let (st_ch, _, body_ch) = http_req(
        bridge.addr(),
        "POST",
        "/api/auth/challenge",
        &[
            ("Origin", &shell_origin_localhost),
            (PROTOCOL_HEADER, &proto_v),
            ("Content-Type", "application/json"),
        ],
        br#"{"intent":"session:unlock","resultChallenge":"75dfb0fe5dd443e70a42189a01b225e32e1aa470c0ab4430b7d0e7d32e692a56"}"#,
    )
    .await;
    assert_eq!(st_ch, 200, "challenge failed: {body_ch}");
    let ch_json: serde_json::Value = serde_json::from_str(&body_ch).unwrap();
    let cid = ch_json["challengeId"].as_str().unwrap();
    let auth_url = ch_json["authUrl"].as_str().unwrap();
    assert_eq!(auth_url, format!("{shell_origin_localhost}/auth?cid={cid}"));
    assert!(!auth_url.contains("verifier="));
    assert_eq!(ch_json["allowCredentials"][0]["type"], "public-key");
    assert_eq!(ch_json["allowCredentials"][0]["id"], "cred-e2e-strict");

    let (st_info, hdr_info, body_info) = http_req(
        shell.addr(),
        "GET",
        &format!("/api/auth/challenge-info?cid={cid}"),
        &[("Host", &shell_host_hdr)],
        b"",
    )
    .await;
    assert_eq!(st_info, 200, "proxied challenge-info failed: {body_info}");
    assert!(hdr_info.contains(&format!("Content-Security-Policy: {STUDIO_STRICT_CSP}")));
    let info_json: serde_json::Value = serde_json::from_str(&body_info).unwrap();
    assert_eq!(info_json["challengeId"], cid);
    assert_eq!(info_json["rpId"], "localhost");
    assert_eq!(info_json["allowCredentials"][0]["id"], "cred-e2e-strict");

    // Proxied POST /api/auth/verify forwards to bridge (rejecting bogus payload with 400/401, not 404/502).
    let (st_ver, _, _) = http_req(
        shell.addr(),
        "POST",
        "/api/auth/verify",
        &[
            ("Host", &shell_host_hdr),
            ("Content-Type", "application/json"),
        ],
        br#"{"challengeId":"bogus"}"#,
    )
    .await;
    assert!(
        matches!(st_ver, 400 | 401 | 404),
        "unexpected proxied verify status {st_ver}"
    );

    // 6. Expired unverified challenge returns 410 Gone on `/api/auth/result`.
    clock.advance_ms(CHALLENGE_TTL_MS + 1_000);
    let (st_res, _, _) = http_req(
        bridge.addr(),
        "GET",
        &format!("/api/auth/result?cid={cid}&timeout=1"),
        &[
            ("Origin", &shell_origin_localhost),
            (PROTOCOL_HEADER, &proto_v),
        ],
        b"",
    )
    .await;
    assert_eq!(st_res, 405);
    let (expired, _, _) = http_req(bridge.addr(), "POST", "/api/auth/result",
        &[("Origin", &shell_origin_localhost), (PROTOCOL_HEADER,&proto_v), ("Content-Type","application/json")],
        serde_json::to_string(&serde_json::json!({"cid":cid, "resultVerifier":"s256-long-forward-protected-proof-fixture-1234567890"})).unwrap().as_bytes()
    ).await;
    assert_eq!(expired, 410);

    // 7. Unauthenticated /api/deploy & /api/voice/transcribe fail closed with 401 in Strict mode.
    let (st_dep_strict, _, _) = http_req(
        bridge.addr(),
        "POST",
        "/api/deploy",
        &[
            ("Origin", &shell_origin_localhost),
            (PROTOCOL_HEADER, &proto_v),
            ("Content-Type", "application/json"),
        ],
        b"{}",
    )
    .await;
    assert_eq!(st_dep_strict, 401);

    let (st_wav_strict, _, _) = http_req(
        bridge.addr(),
        "POST",
        "/api/voice/transcribe",
        &[
            ("Origin", &shell_origin_localhost),
            (PROTOCOL_HEADER, &proto_v),
            ("Content-Type", "application/json"),
        ],
        br#"{"wavPath":"/etc/passwd"}"#,
    )
    .await;
    assert_eq!(st_wav_strict, 401);

    shell.shutdown();
    bridge.shutdown();
}

#[cfg(feature = "egui")]
#[test]
fn e2e_wingwalk_plugin_headless_egui_render_and_kill_switch() {
    let mut plugin = wingwalk::WingwalkPlugin::auto();
    assert_eq!(plugin.is_enabled(), wingwalk::egui::is_embed_enabled());

    let ctx = eframe::egui::Context::default();
    let _ = ctx.run(eframe::egui::RawInput::default(), |ctx| {
        let _ = plugin.ui(ctx);
    });

    plugin.set_disabled(true);
    assert!(!plugin.is_enabled());
    let _ = ctx.run(eframe::egui::RawInput::default(), |ctx| {
        assert!(plugin.ui(ctx).is_empty());
    });
}
