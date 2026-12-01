use serde_json::json;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};
use wingwalk::{
    AnomalyKind, AppEvent, CalloutSubject, DeliberationMode, ExplainRequest, RoutingMode,
    VoiceConfig, VoiceSegment, WatchEventKind, WatchSession, build_explain_prompt,
    compute_json_diff, compute_rgba_change_ratio, detect_anomalies, detect_speech_spans,
    encode_wav_pcm16, parse_stt_output, resample_mono_to_16k, transcribe_wav, write_wav_pcm16,
};

fn temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    std::env::temp_dir().join(format!(
        "wingwalk-watch-test-{label}-{}-{nanos}",
        std::process::id()
    ))
}

#[test]
fn watch_session_aggregates_metrics_diffs_and_chronological_voice() {
    let mut session = WatchSession::start("egui", "FlightDeck", 1280.0, 800.0, 2.0);
    session.seed_existing_app_events(&[AppEvent {
        timestamp_ms: 1,
        level: "info".into(),
        source: "boot".into(),
        message: "old event ignored".into(),
    }]);

    // Frame durations: 16, 16, 17, 40 (jank), 120 (freeze)
    session.record_frame_dt(50, 16.0);
    session.record_frame_dt(66, 16.0);
    session.record_frame_dt(83, 17.0);
    session.record_frame_dt(123, 40.0);
    session.record_frame_dt(243, 120.0);

    // Pointer path + click + state diff + UI text diff + app log + network + DOM + CLS
    session.record_event(
        100,
        WatchEventKind::PointerPath {
            samples: vec![[100.0, 10.0, 10.0], [200.0, 110.0, 10.0]],
            total_distance_px: 100.0,
            avg_velocity_px_s: 1000.0,
            max_velocity_px_s: 1200.0,
        },
    );
    session.record_event(
        300,
        WatchEventKind::PointerClick {
            x: 110.0,
            y: 10.0,
            button: "left".into(),
            modifiers: vec![],
            target_text: Some("Save".into()),
            target_selector: Some("#save-btn".into()),
            double_click: false,
        },
    );
    session.observe_app_context(
        290,
        &json!({ "telemetry": { "alt": 33000 }, "tags": ["a"] }),
    );
    session.observe_app_context(
        340,
        &json!({ "telemetry": { "alt": 108240 }, "tags": ["a", "b"], "warn": true }),
    );
    session.observe_ui_texts(290, &["Ready".into(), "33,000 ft".into()]);
    session.observe_ui_texts(350, &["Ready".into(), "108,240 ft".into()]);
    session.observe_app_events(
        360,
        &[
            AppEvent {
                timestamp_ms: 1,
                level: "info".into(),
                source: "boot".into(),
                message: "old event ignored".into(),
            },
            AppEvent {
                timestamp_ms: 360,
                level: "error".into(),
                source: "api".into(),
                message: "HTTP 500 saving".into(),
            },
        ],
    );
    session.record_event(
        400,
        WatchEventKind::NetworkCall {
            method: "POST".into(),
            url: "/api/save".into(),
            status: 500,
            duration_ms: 1600,
            ok: false,
            req_bytes: 64,
            resp_bytes: 12,
            error_snippet: Some("Internal Server Error".into()),
        },
    );
    session.record_event(
        420,
        WatchEventKind::DomMutation {
            added_nodes: 2,
            removed_nodes: 1,
            attr_changes: 3,
            text_changes: 1,
            summary: "+2/-1".into(),
        },
    );
    session.record_event(
        430,
        WatchEventKind::LayoutShift {
            value: 0.14,
            sources: vec!["#banner".into()],
        },
    );

    // Attach voice segment out of order (at t=150ms) — finalize must sort chronologically!
    session.attach_voice_segments(
        &[VoiceSegment {
            start_ms: 150,
            end_ms: 950,
            text: "When I click Save the banner jumps and errors out".into(),
            confidence: Some(0.95),
            is_final: true,
        }],
        None,
        Some("test-stt"),
        None,
    );

    let bundle = session.finalize(1000);
    assert_eq!(bundle.metrics.total_frames, 5);
    assert_eq!(bundle.metrics.jank_frame_count, 2);
    assert_eq!(bundle.metrics.freeze_frame_count, 1);
    assert!(bundle.metrics.p95_frame_ms >= 40.0);
    assert_eq!(bundle.metrics.max_frame_ms, 120.0);
    assert_eq!(bundle.metrics.click_count, 1);
    assert_eq!(bundle.metrics.state_diff_count, 1);
    assert_eq!(bundle.metrics.ui_text_diff_count, 1);
    assert_eq!(bundle.metrics.app_log_count, 1);
    assert_eq!(bundle.metrics.error_log_count, 1);
    assert_eq!(bundle.metrics.network_call_count, 1);
    assert_eq!(bundle.metrics.network_error_count, 1);
    assert_eq!(bundle.metrics.dom_mutation_count, 1);
    assert!((bundle.metrics.cumulative_layout_shift - 0.14).abs() < 1e-4);
    assert_eq!(bundle.metrics.voice_segment_count, 1);

    // Verify chronological sorting placed t=150ms voice before t=300ms click
    let voice_idx = bundle
        .events
        .iter()
        .position(|e| matches!(e.kind, WatchEventKind::VoiceTranscript { .. }))
        .unwrap();
    let click_idx = bundle
        .events
        .iter()
        .position(|e| matches!(e.kind, WatchEventKind::PointerClick { .. }))
        .unwrap();
    assert!(voice_idx < click_idx);

    // Verify JSON diff & RGBA pixel diff helpers
    let jdiff = compute_json_diff(
        &json!({ "a": 1, "nested": { "x": "old" } }),
        &json!({ "a": 1, "nested": { "x": "new" }, "added": true }),
        10,
    );
    assert_eq!(jdiff.len(), 2);

    let before_px = [10_u8, 10, 10, 255, 10, 10, 10, 255];
    let after_px = [200_u8, 10, 10, 255, 10, 10, 10, 255];
    let ratio = compute_rgba_change_ratio(&before_px, &after_px).unwrap();
    assert!((ratio - 50.0).abs() < 0.01);
}

#[test]
fn anomaly_detector_positive_and_negative_cases() {
    // Positive cases for all 6 anomaly kinds
    let mut s = WatchSession::start("web", "http://localhost:3000", 1280.0, 800.0, 1.0);

    // 1. DeadClick at t=100 (no response within 600ms)
    s.record_event(
        100,
        WatchEventKind::PointerClick {
            x: 50.0,
            y: 50.0,
            button: "left".into(),
            modifiers: vec![],
            target_text: Some("Submit".into()),
            target_selector: None,
            double_click: false,
        },
    );

    // 2. RageClick at t=1000..1200 (3 rapid clicks within 24px)
    for dt in [1000_u64, 1100, 1200] {
        s.record_event(
            dt,
            WatchEventKind::PointerClick {
                x: 300.0,
                y: 200.0,
                button: "left".into(),
                modifiers: vec![],
                target_text: Some("Retry".into()),
                target_selector: None,
                double_click: false,
            },
        );
    }

    // 3 & 4. ActionTriggeredError + SlowResponseJank right after click at 1200ms
    s.record_event(
        1350,
        WatchEventKind::NetworkCall {
            method: "POST".into(),
            url: "/api/order".into(),
            status: 503,
            duration_ms: 1800,
            ok: false,
            req_bytes: 0,
            resp_bytes: 0,
            error_snippet: None,
        },
    );

    // 5. HesitationHotspot >= 800ms
    s.record_event(
        2000,
        WatchEventKind::PointerDwell {
            x: 400.0,
            y: 300.0,
            dwell_ms: 950,
            target_text: Some("Checkout".into()),
        },
    );

    // 6. LayoutInstability CLS >= 0.10
    s.record_event(
        2200,
        WatchEventKind::LayoutShift {
            value: 0.15,
            sources: vec!["header".into()],
        },
    );

    let bundle = s.finalize(2500);
    let kinds: Vec<AnomalyKind> = bundle.anomalies.iter().map(|a| a.kind).collect();
    assert!(kinds.contains(&AnomalyKind::DeadClick));
    assert!(kinds.contains(&AnomalyKind::RageClick));
    assert!(kinds.contains(&AnomalyKind::ActionTriggeredError));
    assert!(kinds.contains(&AnomalyKind::SlowResponseJank));
    assert!(kinds.contains(&AnomalyKind::HesitationHotspot));
    assert!(kinds.contains(&AnomalyKind::LayoutInstability));

    // Negative test: normal click followed by quick state change + short dwell + tiny CLS -> zero anomalies
    let mut clean = WatchSession::start("egui", "CleanApp", 1280.0, 800.0, 1.0);
    clean.record_event(
        100,
        WatchEventKind::PointerClick {
            x: 20.0,
            y: 20.0,
            button: "left".into(),
            modifiers: vec![],
            target_text: Some("OK".into()),
            target_selector: None,
            double_click: false,
        },
    );
    clean.observe_app_context(100, &json!({ "ok": false }));
    clean.observe_app_context(150, &json!({ "ok": true }));
    clean.record_event(
        500,
        WatchEventKind::PointerDwell {
            x: 80.0,
            y: 80.0,
            dwell_ms: 420,
            target_text: None,
        },
    );
    clean.record_event(
        600,
        WatchEventKind::LayoutShift {
            value: 0.02,
            sources: vec![],
        },
    );
    let clean_bundle = clean.finalize(800);
    assert!(
        clean_bundle.anomalies.is_empty(),
        "expected no anomalies on healthy interaction, got: {:?}",
        clean_bundle.anomalies
    );
    assert!(detect_anomalies(&clean_bundle.events).is_empty());
}

#[test]
fn prompt_digest_is_strictly_bounded_and_injected_into_explain_prompt() {
    let mut s = WatchSession::start("egui", "StressApp", 1280.0, 800.0, 2.0);
    for i in 0..5_000_u64 {
        s.record_event(
            i * 5,
            WatchEventKind::KeyPress {
                key: "A".into(),
                modifiers: vec![],
                repeat: false,
            },
        );
    }
    s.set_user_note("I typed a lot and the input froze");
    let bundle = s.finalize(25_000);
    let digest = bundle.render_prompt_digest(3_000);
    assert!(
        digest.chars().count() <= 3_000,
        "digest exceeded max_chars: {}",
        digest.chars().count()
    );
    assert!(digest.contains("additional events omitted"));
    assert!(digest.contains("I typed a lot and the input froze"));

    let dir = temp_dir("persist");
    let json_path = bundle.save_to_dir(&dir).unwrap();
    assert!(json_path.is_file());
    assert!(json_path.parent().unwrap().join("digest.md").is_file());

    let att = bundle.to_attachment(json_path);
    let subj = CalloutSubject::watch_session(
        "watch:stress",
        "Watch Me · StressApp",
        "Input froze",
        att,
        None,
    );
    let req = ExplainRequest {
        subject: subj,
        routing: RoutingMode::AutoTiered,
        user_prompt: Some("Fix input freeze".into()),
        prior_turns: vec![],
        app_context: json!({}),
        exclude_seat_id: None,
        deliberation: DeliberationMode::Parallel,
        selected_seats: vec![],
        seat_count: None,
        recent_events: vec![],
    };
    let prompt = build_explain_prompt(
        &req,
        None,
        "<UNTRUSTED_TELEMETRY_JSON>{}</UNTRUSTED_TELEMETRY_JSON>",
    );
    assert!(prompt.contains("<WATCH_ME_RECORDING"));
    assert!(prompt.contains("</WATCH_ME_RECORDING>"));
    assert!(prompt.contains("I typed a lot and the input froze"));
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(feature = "vision-video")]
#[test]
fn watch_bundle_converts_to_replayable_action_script() {
    let mut s = WatchSession::start("egui", "ReplayApp", 1280.0, 800.0, 2.0);
    s.record_event(
        100,
        WatchEventKind::PointerClick {
            x: 120.0,
            y: 240.0,
            button: "left".into(),
            modifiers: vec![],
            target_text: None,
            target_selector: None,
            double_click: false,
        },
    );
    s.record_event(
        220,
        WatchEventKind::TextInput {
            text: "hello".into(),
            target_hint: None,
        },
    );
    s.record_event(
        350,
        WatchEventKind::KeyPress {
            key: "Enter".into(),
            modifiers: vec!["shift".into()],
            repeat: false,
        },
    );
    let bundle = s.finalize(500);
    let script = bundle.to_action_script();
    assert!(!script.actions.is_empty());
    assert!(
        script
            .actions
            .iter()
            .any(|a| matches!(a, wingwalk::video::UiAction::Click { .. }))
    );
    assert!(script.actions.iter().any(|a| matches!(
        a,
        wingwalk::video::UiAction::TypeText { text, .. } if text == "hello"
    )));
}

#[test]
fn pure_rust_dsp_wav_and_vad_detects_speech_burst() {
    // 1. 48kHz stereo -> 16kHz mono downmix/resample (1.0 second = 48,000 frames -> 16,000 samples)
    let mut stereo_48k = Vec::with_capacity(48_000 * 2);
    for i in 0..48_000_usize {
        let t = i as f32 / 48_000.0;
        let sample = (2.0 * std::f32::consts::PI * 440.0 * t).sin() * 0.5;
        stereo_48k.push(sample);
        stereo_48k.push(sample);
    }
    let mono_16k = resample_mono_to_16k(&stereo_48k, 48_000, 2);
    assert_eq!(mono_16k.len(), 16_000);

    // 2. WAV RIFF header & exact byte size
    let wav = encode_wav_pcm16(&mono_16k, 16_000);
    assert_eq!(&wav[0..4], b"RIFF");
    assert_eq!(&wav[8..12], b"WAVE");
    assert_eq!(wav.len(), 44 + 16_000 * 2);

    // 3. VAD on 0.5s silence + 0.6s 440Hz tone + 0.5s silence at 16kHz
    let mut pcm = vec![0_i16; 8_000]; // 0..500ms silence
    for i in 0..9_600_usize {
        // 500..1100ms tone
        let t = i as f32 / 16_000.0;
        let s = ((2.0 * std::f32::consts::PI * 440.0 * t).sin() * 0.4 * f32::from(i16::MAX)) as i16;
        pcm.push(s);
    }
    pcm.extend(vec![0_i16; 8_000]); // 1100..1600ms silence

    let spans = detect_speech_spans(&pcm, -38.0);
    assert_eq!(spans.len(), 1, "expected 1 speech span, got: {spans:?}");
    assert!(spans[0].start_ms >= 480 && spans[0].start_ms <= 540);
    assert!(spans[0].end_ms >= 1080 && spans[0].end_ms <= 1360);
    assert!(spans[0].peak_db > -20.0);
}

#[test]
fn stt_parsers_and_custom_stt_cmd_work() {
    let json_obj = r#"{"text":"Fix the button","segments":[{"startMs":100,"endMs":900,"text":"Fix the button","confidence":0.92}]}"#;
    let r1 = parse_stt_output(json_obj, "mock");
    assert_eq!(r1.full_text, "Fix the button");
    assert_eq!(r1.segments.len(), 1);
    assert_eq!(r1.segments[0].start_ms, 100);

    let whisper_json =
        r#"{"transcription":[{"offsets":{"from":200,"to":1400},"text":" Crash on save"}]}"#;
    let r2 = parse_stt_output(whisper_json, "whisper-cli");
    assert_eq!(r2.full_text, "Crash on save");
    assert_eq!(r2.segments[0].end_ms, 1400);

    let srt = "1\n00:00:01,250 --> 00:00:03,500\nButton stays disabled\n";
    let r3 = parse_stt_output(srt, "srt");
    assert_eq!(r3.full_text, "Button stays disabled");
    assert_eq!(r3.segments[0].start_ms, 1250);
    assert_eq!(r3.segments[0].end_ms, 3500);

    let r4 = parse_stt_output("plain text transcript", "plain");
    assert_eq!(r4.full_text, "plain text transcript");

    // Deterministic custom stt_cmd invocation with {wav} placeholder
    let dir = temp_dir("stt");
    let wav_path = dir.join("sample.wav");
    write_wav_pcm16(&wav_path, &[0_i16; 1600], 16_000).unwrap();
    let cfg = VoiceConfig {
        stt_cmd: Some(vec![
            "sh".into(),
            "-c".into(),
            "test -f \"$1\" && printf '{\"text\":\"button is dead\",\"segments\":[{\"startMs\":50,\"endMs\":750,\"text\":\"button is dead\"}]}'".into(),
            "sh".into(),
            "{wav}".into(),
        ]),
        ..Default::default()
    };
    let out = transcribe_wav(&wav_path, &cfg);
    assert_eq!(out.engine, "custom-stt");
    assert_eq!(out.full_text, "button is dead");
    assert_eq!(out.segments.len(), 1);
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(feature = "bridge")]
#[test]
fn bridge_watch_endpoint_ingests_timeline_and_triggers_explain() {
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use wingwalk::bridge::start_bridge_server;
    use wingwalk::{SimulatedBackend, WingwalkConfig};

    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let mut cfg = WingwalkConfig::default();
        cfg.bridge.port = 0;
        cfg.bridge.allow_origins = vec!["http://localhost:3000".into()];
        cfg.wingwalk.mode = "sim".into();

        let handle = start_bridge_server(cfg, Some(Arc::new(SimulatedBackend::instant())), true)
            .await
            .expect("bridge start");
        let addr = handle.addr();
        let host = format!("127.0.0.1:{}", addr.port());
        let tok = handle.token().to_owned();

        let payload = json!({
            "title": "Watch Me · Checkout Freeze",
            "surface": "web",
            "target": "http://localhost:3000/checkout",
            "viewportW": 1280.0,
            "viewportH": 800.0,
            "scaleFactor": 2.0,
            "durationMs": 1400,
            "events": [
                {
                    "tMs": 120,
                    "type": "pointer_click",
                    "x": 420.0,
                    "y": 310.0,
                    "button": "left",
                    "targetText": "Pay Now",
                    "targetSelector": "#pay-btn"
                },
                {
                    "tMs": 220,
                    "type": "region_highlight",
                    "x": 380.0,
                    "y": 290.0,
                    "width": 120.0,
                    "height": 44.0,
                    "regionSummary": "120x44 at (380,290)",
                    "targetSelector": "#pay-btn",
                    "targetText": "Pay Now"
                },
                {
                    "tMs": 320,
                    "type": "network_call",
                    "method": "POST",
                    "url": "/api/pay",
                    "status": 500,
                    "durationMs": 1700,
                    "ok": false
                }
            ],
            "frameDtsMs": [16.0, 120.0],
            "voiceSegments": [
                {
                    "startMs": 100,
                    "endMs": 1100,
                    "text": "Clicking Pay Now throws 500 and freezes",
                    "isFinal": true
                }
            ],
            "deliberation": "parallel"
        })
        .to_string();

        let req = format!(
            "POST /api/watch HTTP/1.1\r\nHost: {host}\r\nOrigin: http://localhost:3000\r\nAuthorization: Bearer {tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
            payload.len()
        );
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(req.as_bytes()).await.unwrap();
        stream.flush().await.unwrap();
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await.unwrap();
        let resp_text = String::from_utf8_lossy(&raw);
        let (head, body) = resp_text.split_once("\r\n\r\n").unwrap();
        assert!(head.contains("200 OK"), "unexpected head: {head}");

        let v: serde_json::Value = serde_json::from_str(body).unwrap();
        let cid = v["canonicalId"].as_str().unwrap().to_owned();
        assert_eq!(v["transcript"], "Clicking Pay Now throws 500 and freezes");
        assert_eq!(v["metrics"]["regionHighlightCount"], 1);
        assert!(!v["anomalies"].as_array().unwrap().is_empty());

        // Verify explain session completes on the bridge
        let mut done = false;
        for _ in 0..40 {
            let sreq = format!(
                "GET /api/session?id={cid} HTTP/1.1\r\nHost: {host}\r\nOrigin: http://localhost:3000\r\nAuthorization: Bearer {tok}\r\nConnection: close\r\n\r\n"
            );
            let mut sstream = TcpStream::connect(addr).await.unwrap();
            sstream.write_all(sreq.as_bytes()).await.unwrap();
            sstream.flush().await.unwrap();
            let mut sraw = Vec::new();
            sstream.read_to_end(&mut sraw).await.unwrap();
            let stext = String::from_utf8_lossy(&sraw);
            let (_, sbody) = stext.split_once("\r\n\r\n").unwrap();
            let sv: serde_json::Value = serde_json::from_str(sbody).unwrap();
            if sv["session"]["loading"] == false && !sv["session"]["diagnosis"].is_null() {
                done = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(done, "Watch Me explain session must complete via bridge");
        handle.shutdown();
    });
}

#[test]
fn watch_me_fuses_actions_voice_and_bounded_box_into_one_prompt() {
    use wingwalk::VisualAttachment;

    let dir = temp_dir("fused");
    fs::create_dir_all(&dir).unwrap();
    let crop_path = dir.join("box-crop.png");
    let full_path = dir.join("box-full.png");
    fs::write(&crop_path, b"PNG_CROP").unwrap();
    fs::write(&full_path, b"PNG_FULL").unwrap();

    let vis = VisualAttachment {
        crop_png_path: crop_path.clone(),
        annotated_full_png_path: full_path.clone(),
        crop_width_px: 320,
        crop_height_px: 120,
        full_width_px: 2560,
        full_height_px: 1600,
        region_summary: "160x60 pt (320x120 px @ 2.0x Retina)".into(),
    };

    let mut session = WatchSession::start("egui", "FlightDeck", 1280.0, 800.0, 2.0);
    session.record_event(
        100,
        WatchEventKind::PointerClick {
            x: 200.0,
            y: 120.0,
            button: "left".into(),
            modifiers: vec![],
            target_text: Some("Altitude Banner".into()),
            target_selector: None,
            double_click: false,
        },
    );
    session.record_region_highlight(
        250,
        150.0,
        90.0,
        160.0,
        60.0,
        Some(vis.clone()),
        Some("#alt-banner".into()),
        Some("108,240 ft".into()),
    );
    session.attach_voice_segments(
        &[VoiceSegment {
            start_ms: 180,
            end_ms: 1100,
            text: "Look inside this box right here, it shows 108,240 ft instead of 33,000 ft".into(),
            confidence: Some(0.96),
            is_final: true,
        }],
        None,
        Some("macos-speech"),
        None,
    );

    let bundle = session.finalize(1200);
    assert_eq!(bundle.metrics.region_highlight_count, 1);
    assert_eq!(bundle.visual_captures.len(), 1);
    let digest = bundle.render_prompt_digest(4_000);
    assert!(digest.contains("BOX_CAPTURE 160x60 @ (150,90)"));
    assert!(digest.contains("boxes=1"));

    let json_path = bundle.save_to_dir(&dir).unwrap();
    let att = bundle.to_attachment(json_path);
    let subj = CalloutSubject::watch_session(
        "watch:fused",
        "Watch Me · FlightDeck",
        "Look inside this box",
        att,
        Some(vis),
    );
    let req = ExplainRequest {
        subject: subj,
        routing: RoutingMode::AutoTiered,
        user_prompt: Some("Fix the boxed altitude readout".into()),
        prior_turns: vec![],
        app_context: json!({}),
        exclude_seat_id: None,
        deliberation: DeliberationMode::Parallel,
        selected_seats: vec![],
        seat_count: None,
        recent_events: vec![],
    };
    let prompt = build_explain_prompt(&req, None, "<UNTRUSTED_TELEMETRY_JSON>{}</UNTRUSTED_TELEMETRY_JSON>");
    assert!(prompt.contains("<WATCH_ME_RECORDING"));
    assert!(prompt.contains("Visual Screen Capture Attached"));
    assert!(prompt.contains("box-crop.png"));
    assert!(prompt.contains("108,240 ft instead of 33,000 ft"));

    let _ = fs::remove_dir_all(&dir);
}
