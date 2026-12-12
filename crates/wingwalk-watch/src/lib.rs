#![forbid(unsafe_code)]

//! Causal Watch Me telemetry engine (`L2`) for Wingwalk.
//!
//! Built strictly on `wingwalk-protocol` and `wingwalk-core` (`L0`), with zero UI or I/O coupling:
//! - [`graph::WatchCausalGraph`]: monotonic [`wingwalk_core::SessionClock`] event spans with
//!   explicit `caused_by: Option<u64>` causal parent links, continuous pointer dwell tracking,
//!   and salience-weighted prompt digest rendering.
//! - [`anomalies`]: six first-principles causal anomaly detectors (`DeadClick`, `RageClick`,
//!   `ActionTriggeredError`, `SlowResponseJank`, `HesitationHotspot`, `LayoutInstability` with
//!   W3C CLS session windows).
//! - [`keyframes`]: deduplicated, salience-prioritized keyframe budgeting around regions,
//!   anomalies, and voice narration spans.
//! - [`canonicalizer`]: hybrid field-scoped rule, structural fingerprint, and bounded semantic
//!   problem canonicalization preserving original surface provenance.

pub mod anomalies;
pub mod canonicalizer;
pub mod error;
pub mod graph;
pub mod keyframes;

pub use anomalies::{
    AnomalyDetectorConfig, CausalAnomaly, CausalAnomalyKind, ClsSessionWindow,
    compute_max_cls_session_window, detect_causal_anomalies, detect_causal_anomalies_with_config,
};
pub use canonicalizer::{
    CanonicalBasis, CanonicalRule, CanonicalizationResult, HybridProblemCanonicalizer,
    OpenSessionSummary, ProblemInput, RuleField, RuleMatcher, has_word_boundary_token,
    normalize_error_signature, normalize_route,
};
pub use error::{Result, WatchError};
pub use graph::{
    CausalEdgeKind, CausalNode, DEFAULT_DWELL_RADIUS_PX, DEFAULT_MAX_EVENTS, DwellSpan,
    GraphMetrics, MAX_DWELL_SPANS, MIN_RECORDED_DWELL_MS, NodeMeta, W3C_RECENT_INPUT_WINDOW_MS,
    WatchCausalGraph, redact_sensitive_telemetry,
};
pub use keyframes::{KeyframeBudget, KeyframeReason, SelectedKeyframe, select_salient_keyframes};

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::path::PathBuf;
    use std::sync::Arc;
    use wingwalk_core::{MockClock, SessionClock};
    use wingwalk_protocol::{
        AnomalyKind, CanonicalProblemId, SelectionRegion, Severity, SurfaceKind, VisualAttachment,
        WatchEventKind,
    };

    fn make_graph() -> (Arc<MockClock>, WatchCausalGraph) {
        let mock = Arc::new(MockClock::new(1_700_000_000_000));
        let clock = SessionClock::start(mock.clone());
        let g = WatchCausalGraph::new("watch-test-1", SurfaceKind::Browser, "TestApp", clock)
            .expect("valid session id")
            .with_viewport(1280.0, 800.0, 2.0)
            .with_refresh_hz(60.0);
        (mock, g)
    }

    #[test]
    fn causal_graph_monotonic_spans_and_parent_links_survive_wall_jump() {
        let (mock, mut g) = make_graph();
        mock.advance_ms(100);
        let click_seq = g.record_now(WatchEventKind::PointerClick {
            x: 120.0,
            y: 80.0,
            button: "left".into(),
            target: Some("#submit-order".into()),
        });

        // Simulate backward wall-clock jump while monotonic time advances 120ms + 2200ms network call.
        mock.set_wall_ms(1_600_000_000_000);
        mock.advance_ms(2_320);
        let net_seq = g.record_now(WatchEventKind::NetworkRequest {
            method: "POST".into(),
            url: "/api/orders".into(),
            status: Some(500),
            duration_ms: Some(2_200),
        });

        mock.advance_ms(40);
        let err_seq = g.record_now(WatchEventKind::ConsoleLog {
            level: "error".into(),
            message: "Order submit failed: HTTP 500".into(),
        });

        g.finalize();
        let net_node = g.node(net_seq).unwrap();
        assert_eq!(net_node.start_ms, 220);
        assert_eq!(net_node.end_ms, 2_420);
        assert_eq!(net_node.caused_by, Some(click_seq));
        assert_eq!(net_node.causal_edge, Some(CausalEdgeKind::TriggeredNetwork));

        let err_node = g.node(err_seq).unwrap();
        assert_eq!(err_node.caused_by, Some(net_seq));
        let chain: Vec<u64> = g.causal_chain(err_seq).into_iter().map(|n| n.seq).collect();
        assert_eq!(chain, vec![click_seq, net_seq, err_seq]);
    }

    #[test]
    fn dead_click_detects_unresponsive_button_and_ignores_info_noise_and_slow_async_calls() {
        let (_, mut g) = make_graph();

        // Click 1: genuinely dead even though background info log + heartbeat timestamp tick happen.
        let dead_seq = g.record_at(
            100,
            WatchEventKind::PointerClick {
                x: 200.0,
                y: 100.0,
                button: "left".into(),
                target: Some("#broken-save".into()),
            },
        );
        g.record_at(
            200,
            WatchEventKind::AppLog {
                level: "info".into(),
                source: "telemetry".into(),
                message: "periodic heartbeat".into(),
            },
        );
        g.record_at(
            250,
            WatchEventKind::StateDiff {
                path: "telemetry.timestamp".into(),
                before: json!(1),
                after: json!(2),
            },
        );

        // Click 2: initiates a 2,500ms network call at t=1150 (completes at t=3650) -> NOT a dead click!
        g.record_at(
            1_000,
            WatchEventKind::PointerClick {
                x: 400.0,
                y: 100.0,
                button: "left".into(),
                target: Some("#slow-export".into()),
            },
        );
        g.record_span(
            1_150,
            3_650,
            WatchEventKind::NetworkRequest {
                method: "POST".into(),
                url: "/api/export".into(),
                status: Some(200),
                duration_ms: Some(2_500),
            },
        )
        .unwrap();

        // Click 3: explicit non-interactive background whitespace -> NOT a dead click!
        g.record_with_meta(
            4_500,
            4_500,
            WatchEventKind::PointerClick {
                x: 10.0,
                y: 10.0,
                button: "left".into(),
                target: None,
            },
            NodeMeta {
                interactive_target: Some(false),
                ..NodeMeta::default()
            },
        )
        .unwrap();

        g.finalize_at(5_500);
        let anomalies = detect_causal_anomalies(&g);
        let dead: Vec<&CausalAnomaly> = anomalies
            .iter()
            .filter(|a| a.kind == CausalAnomalyKind::DeadClick)
            .collect();
        assert_eq!(dead.len(), 1);
        assert_eq!(dead[0].evidence_seqs, vec![dead_seq]);
        assert_eq!(dead[0].protocol_kind, AnomalyKind::DeadClick);
    }

    #[test]
    fn rage_click_interleaved_clusters_have_zero_index_skip_and_steppers_are_not_false_positives() {
        let (_, mut g) = make_graph();

        // Interleaved rage clicks on two distant targets A (50,50) and B (600,400):
        // Old `i += burst.len()` bug skipped B completely!
        let a1 = g.record_at(
            100,
            WatchEventKind::PointerClick {
                x: 50.0,
                y: 50.0,
                button: "left".into(),
                target: Some("#btn-a".into()),
            },
        );
        let b1 = g.record_at(
            200,
            WatchEventKind::PointerClick {
                x: 600.0,
                y: 400.0,
                button: "left".into(),
                target: Some("#btn-b".into()),
            },
        );
        let a2 = g.record_at(
            300,
            WatchEventKind::PointerClick {
                x: 52.0,
                y: 48.0,
                button: "left".into(),
                target: Some("#btn-a".into()),
            },
        );
        let a3 = g.record_at(
            450,
            WatchEventKind::PointerClick {
                x: 49.0,
                y: 51.0,
                button: "left".into(),
                target: Some("#btn-a".into()),
            },
        );
        let b2 = g.record_at(
            500,
            WatchEventKind::PointerClick {
                x: 602.0,
                y: 398.0,
                button: "left".into(),
                target: Some("#btn-b".into()),
            },
        );
        let b3 = g.record_at(
            650,
            WatchEventKind::PointerClick {
                x: 599.0,
                y: 401.0,
                button: "left".into(),
                target: Some("#btn-b".into()),
            },
        );

        // Effective stepper button (+1, +1, +1) where EVERY click causes a distinct StateDiff -> NOT rage!
        for step in 0..3_u64 {
            let t = 5_000 + step * 200;
            g.record_at(
                t,
                WatchEventKind::PointerClick {
                    x: 900.0,
                    y: 200.0,
                    button: "left".into(),
                    target: Some("#qty-plus".into()),
                },
            );
            g.record_at(
                t + 20,
                WatchEventKind::StateDiff {
                    path: "cart.qty".into(),
                    before: json!(step),
                    after: json!(step + 1),
                },
            );
        }

        g.finalize_at(7_000);
        let anomalies = detect_causal_anomalies(&g);
        let rage: Vec<&CausalAnomaly> = anomalies
            .iter()
            .filter(|a| a.kind == CausalAnomalyKind::RageClick)
            .collect();
        assert_eq!(
            rage.len(),
            2,
            "must detect BOTH interleaved rage clusters without skipping B"
        );
        assert_eq!(rage[0].evidence_seqs, vec![a1, a2, a3]);
        assert_eq!(rage[1].evidence_seqs, vec![b1, b2, b3]);
    }

    #[test]
    fn action_triggered_error_links_slow_5xx_via_start_ms_and_ignores_bare_warn_or_scroll() {
        let (_, mut g) = make_graph();

        let click_seq = g.record_at(
            1_000,
            WatchEventKind::PointerClick {
                x: 300.0,
                y: 200.0,
                button: "left".into(),
                target: Some("#checkout".into()),
            },
        );
        // Network call initiated at 1,100ms, fails with 504 after 3,500ms (completion at 4,600ms).
        let net_seq = g
            .record_span(
                1_100,
                4_600,
                WatchEventKind::NetworkRequest {
                    method: "POST".into(),
                    url: "/api/checkout".into(),
                    status: Some(504),
                    duration_ms: Some(3_500),
                },
            )
            .unwrap();

        // Bare scroll followed by a non-error warn log must NOT trigger ActionTriggeredError.
        g.record_at(6_000, WatchEventKind::Scroll { dx: 0.0, dy: 120.0 });
        g.record_at(
            6_100,
            WatchEventKind::AppLog {
                level: "warn".into(),
                source: "cache".into(),
                message: "soft cache miss".into(),
            },
        );
        g.record_at(
            6_200,
            WatchEventKind::ConsoleLog {
                level: "error".into(),
                message: "background websocket ping dropped".into(),
            },
        );

        g.finalize_at(7_000);
        let anomalies = detect_causal_anomalies(&g);
        let errs: Vec<&CausalAnomaly> = anomalies
            .iter()
            .filter(|a| a.kind == CausalAnomalyKind::ActionTriggeredError)
            .collect();
        assert_eq!(errs.len(), 1);
        assert_eq!(errs[0].evidence_seqs, vec![click_seq, net_seq]);
        assert_eq!(errs[0].protocol_kind, AnomalyKind::NetworkFailure);
        assert_eq!(errs[0].severity, Severity::Critical);
    }

    #[test]
    fn slow_response_jank_is_reachable_for_slow_network_and_ignores_idle_reactive_frames() {
        let (_, mut g) = make_graph();

        // Click at t=500 launches a 2,200ms request starting at t=650 (lag = 150ms <= 1000ms, dur = 2200ms >= 1500ms).
        let click_seq = g.record_at(
            500,
            WatchEventKind::PointerClick {
                x: 240.0,
                y: 120.0,
                button: "left".into(),
                target: Some("#load-report".into()),
            },
        );
        let slow_net_seq = g
            .record_span(
                650,
                2_850,
                WatchEventKind::NetworkRequest {
                    method: "GET".into(),
                    url: "/api/report".into(),
                    status: Some(200),
                    duration_ms: Some(2_200),
                },
            )
            .unwrap();

        // Idle reactive egui wake-up frame (450ms between idle repaints) MUST NOT trigger SlowResponseJank!
        g.record_at(
            4_000,
            WatchEventKind::PointerClick {
                x: 100.0,
                y: 100.0,
                button: "left".into(),
                target: Some("#panel".into()),
            },
        );
        g.record_frame_timing(4_050, 450.0, true).unwrap();

        // Active UI freeze (180ms render frame) 100ms after click MUST trigger SlowResponseJank!
        let freeze_click = g.record_at(
            6_000,
            WatchEventKind::PointerClick {
                x: 150.0,
                y: 150.0,
                button: "left".into(),
                target: Some("#sort-table".into()),
            },
        );
        let freeze_seq = g.record_frame_timing(6_280, 180.0, false).unwrap();

        g.finalize_at(7_000);
        let anomalies = detect_causal_anomalies(&g);
        let janks: Vec<&CausalAnomaly> = anomalies
            .iter()
            .filter(|a| a.kind == CausalAnomalyKind::SlowResponseJank)
            .collect();
        assert_eq!(
            janks.len(),
            2,
            "expected 1 slow network + 1 active freeze, 0 idle frames"
        );
        assert_eq!(janks[0].evidence_seqs, vec![click_seq, slow_net_seq]);
        assert_eq!(janks[1].evidence_seqs, vec![freeze_click, freeze_seq]);
    }

    #[test]
    fn hesitation_hotspot_tracks_continuous_dwell_past_400ms_and_reaches_800ms() {
        let (_, mut g) = make_graph();

        // Pointer stays within radius across 400ms, 700ms, 1,100ms, then moves away at 1,250ms.
        // Old EguiWatchObserver latched at 400ms making >=800ms unreachable!
        let anchor = g.record_pointer_move(100, 300.0, 220.0, Some("#confusing-icon".into()));
        g.record_pointer_move(500, 301.0, 220.5, Some("#confusing-icon".into()));
        g.record_pointer_move(850, 300.5, 221.0, Some("#confusing-icon".into()));
        g.record_pointer_move(1_350, 650.0, 500.0, None);

        // Dwell overlapping voice narration (not followed by problem click) is suppressed.
        g.record_pointer_move(3_000, 650.0, 500.0, Some("#readme".into()));
        g.record_span(
            3_100,
            4_500,
            WatchEventKind::VoiceTranscript {
                start_ms: 3_100,
                end_ms: 4_500,
                text: "Let me explain what happened here".into(),
                confidence: Some(0.95),
                is_final: true,
            },
        )
        .unwrap();
        g.record_pointer_move(4_600, 100.0, 100.0, None);

        g.finalize_at(5_000);
        assert_eq!(g.dwell_spans().len(), 3);
        assert_eq!(g.dwell_spans()[0].dwell_ms(), 1_250);

        let anomalies = detect_causal_anomalies(&g);
        let hes: Vec<&CausalAnomaly> = anomalies
            .iter()
            .filter(|a| a.kind == CausalAnomalyKind::HesitationHotspot)
            .collect();
        assert_eq!(hes.len(), 1);
        assert_eq!(hes[0].evidence_seqs, vec![anchor]);
        assert_eq!(hes[0].protocol_kind, AnomalyKind::Hesitation);
    }

    #[test]
    fn layout_instability_follows_w3c_cls_session_windows_and_excludes_recent_input() {
        // Case 1: 3 shifts of 0.04 spaced 2,000ms apart (gap > 1s) -> max session window = 0.04 < 0.10 (NO alert).
        let (_, mut g_spaced) = make_graph();
        g_spaced.record_layout_shift(1_000, 0.04, Some(".banner".into()), false);
        g_spaced.record_layout_shift(3_000, 0.04, Some(".banner".into()), false);
        g_spaced.record_layout_shift(5_000, 0.04, Some(".banner".into()), false);
        g_spaced.finalize_at(6_000);
        let win_spaced = compute_max_cls_session_window(g_spaced.nodes()).unwrap();
        assert!((win_spaced.score - 0.04).abs() < 1e-5);
        assert!(
            !detect_causal_anomalies(&g_spaced)
                .iter()
                .any(|a| a.kind == CausalAnomalyKind::LayoutInstability)
        );

        // Case 2: 3 shifts of 0.05 within 800ms -> window = 0.15 (>= 0.10 Warn), PLUS a 0.30 shift
        // occurring 150ms after a click (hadRecentInput = true) that must be excluded!
        let (_, mut g_burst) = make_graph();
        let s1 = g_burst.record_layout_shift(1_000, 0.05, Some(".hero".into()), false);
        let s2 = g_burst.record_layout_shift(1_400, 0.05, Some(".hero".into()), false);
        let s3 = g_burst.record_layout_shift(1_800, 0.05, Some(".hero".into()), false);
        // Click at 5,000 followed by expected accordion expansion shift at 5,150 -> auto-excluded!
        g_burst.record_at(
            5_000,
            WatchEventKind::PointerClick {
                x: 200.0,
                y: 200.0,
                button: "left".into(),
                target: Some("#accordion".into()),
            },
        );
        g_burst.record_at(
            5_150,
            WatchEventKind::LayoutShift {
                score: 0.30,
                selector: Some("#accordion-body".into()),
            },
        );
        g_burst.finalize_at(6_000);

        let anomalies = detect_causal_anomalies(&g_burst);
        let cls: Vec<&CausalAnomaly> = anomalies
            .iter()
            .filter(|a| a.kind == CausalAnomalyKind::LayoutInstability)
            .collect();
        assert_eq!(cls.len(), 1);
        assert_eq!(cls[0].severity, Severity::Warn);
        assert_eq!(cls[0].evidence_seqs, vec![s1, s2, s3]);

        // Case 3: 5-second maximum window cap splits continuous 900ms-spaced shifts cleanly.
        let (_, mut g_cap) = make_graph();
        for i in 0..8_u64 {
            // Shifts at 0, 900, 1800, 2700, 3600, 4500 (6 shifts in first 5s window = 0.18),
            // then 5400, 6300 start a new window (= 0.06).
            g_cap.record_layout_shift(i * 900, 0.03, Some(".feed".into()), false);
        }
        g_cap.finalize_at(7_000);
        let cap_win = compute_max_cls_session_window(g_cap.nodes()).unwrap();
        assert_eq!(cap_win.evidence_seqs.len(), 6);
        assert!((cap_win.score - 0.18).abs() < 1e-4);
    }

    #[test]
    fn keyframe_selector_deduplicates_and_prioritizes_regions_anomalies_and_voice() {
        let (_, mut g) = make_graph();

        // 1. Baseline early frame
        g.record_at(
            100,
            WatchEventKind::Keyframe {
                label: "start".into(),
                png_path: PathBuf::from("/tmp/kf-1.png"),
                width_px: 1280,
                height_px: 800,
                changed_ratio_pct: Some(0),
            },
        );
        // 2. Duplicate frame with identical content_sha256 (must be deduped!)
        g.record_with_meta(
            200,
            200,
            WatchEventKind::Keyframe {
                label: "dup-hash".into(),
                png_path: PathBuf::from("/tmp/kf-2-dup.png"),
                width_px: 1280,
                height_px: 800,
                changed_ratio_pct: Some(5),
            },
            NodeMeta {
                content_sha256: Some("abc123".into()),
                ..NodeMeta::default()
            },
        )
        .unwrap();
        g.record_with_meta(
            250,
            250,
            WatchEventKind::Keyframe {
                label: "orig-hash".into(),
                png_path: PathBuf::from("/tmp/kf-2-orig.png"),
                width_px: 1280,
                height_px: 800,
                changed_ratio_pct: Some(15),
            },
            NodeMeta {
                content_sha256: Some("abc123".into()),
                ..NodeMeta::default()
            },
        )
        .unwrap();

        // 3. Dead click anomaly at t=2,000 + nearby keyframe at t=2,100
        g.record_at(
            2_000,
            WatchEventKind::PointerClick {
                x: 100.0,
                y: 100.0,
                button: "left".into(),
                target: Some("#dead".into()),
            },
        );
        let anom_kf = g.record_at(
            2_100,
            WatchEventKind::Keyframe {
                label: "after-dead-click".into(),
                png_path: PathBuf::from("/tmp/kf-anom.png"),
                width_px: 1280,
                height_px: 800,
                changed_ratio_pct: Some(0),
            },
        );

        // 4. Voice narration at 4,000..5,000 + frame at 4,400
        g.record_span(
            4_000,
            5_000,
            WatchEventKind::VoiceTranscript {
                start_ms: 4_000,
                end_ms: 5_000,
                text: "Look at the chart clipping here".into(),
                confidence: Some(0.92),
                is_final: true,
            },
        )
        .unwrap();
        let voice_kf = g.record_at(
            4_400,
            WatchEventKind::Keyframe {
                label: "voice-moment".into(),
                png_path: PathBuf::from("/tmp/kf-voice.png"),
                width_px: 1280,
                height_px: 800,
                changed_ratio_pct: Some(2),
            },
        );

        // 5. RegionHighlight with identical crop & full paths -> must NOT double-stage!
        let reg_seq = g.record_at(
            6_000,
            WatchEventKind::RegionHighlight {
                x_pt: 10.0,
                y_pt: 20.0,
                width_pt: 200.0,
                height_pt: 100.0,
                visual: Some(VisualAttachment {
                    crop_png_path: PathBuf::from("/tmp/same.png"),
                    annotated_full_png_path: PathBuf::from("/tmp/same.png"),
                    crop_width_px: 400,
                    crop_height_px: 200,
                    full_width_px: 400,
                    full_height_px: 200,
                    region_summary: "boxed".into(),
                }),
                note: Some("clipped".into()),
            },
        );

        g.finalize_at(7_000);
        let anomalies = detect_causal_anomalies(&g);
        let picked = select_salient_keyframes(
            &g,
            &anomalies,
            KeyframeBudget {
                max_keyframes: 3,
                anomaly_window_ms: 1_500,
                voice_window_ms: 1_500,
            },
        );

        assert_eq!(picked.len(), 3);
        let seqs: Vec<u64> = picked.iter().map(|k| k.seq).collect();
        assert_eq!(seqs, vec![anom_kf, voice_kf, reg_seq]);
        // Verify chronological order and unique paths.
        assert!(picked.windows(2).all(|w| w[0].t_ms <= w[1].t_ms));
        let unique_paths: std::collections::BTreeSet<_> =
            picked.iter().map(|k| &k.png_path).collect();
        assert_eq!(unique_paths.len(), 3);
    }

    #[test]
    fn hybrid_canonicalizer_eliminates_false_merges_and_false_splits() {
        let canon = HybridProblemCanonicalizer::new().with_rule(CanonicalRule {
            field: RuleField::Title,
            matcher: RuleMatcher::WordBoundary("alt".into()),
            canonical_id: CanonicalProblemId::parse("prob-alt-sensor").unwrap(),
            warnings_only: false,
        });

        // 1. Word-boundary rule must NOT false-merge "altitude" or "alternative" with "alt"!
        let alt_text = ProblemInput {
            surface: SurfaceKind::Browser,
            element_id: "img:hero".into(),
            title: "Missing alt attribute on hero image".into(),
            category: "A11y".into(),
            current_value: String::new(),
            ui_hint: String::new(),
            route_or_url: Some("https://app.local/home".into()),
            target_selector: Some("img.hero".into()),
            error_signature: None,
            stack_top_frame: None,
            anomaly_kinds: Vec::new(),
            region: None,
            is_warning_or_error: false,
        };
        let altitude_bug = ProblemInput {
            surface: SurfaceKind::LocalDesktop,
            element_id: "gauge:altitude".into(),
            title: "Altitude readout displays meters instead of feet".into(),
            category: "Telemetry".into(),
            current_value: "3048 m".into(),
            ui_hint: String::new(),
            route_or_url: None,
            target_selector: Some("altitude-gauge".into()),
            error_signature: Some("unit mismatch altitude".into()),
            stack_top_frame: None,
            anomaly_kinds: Vec::new(),
            region: None,
            is_warning_or_error: true,
        };
        let r_alt = canon.canonicalize(&alt_text, &[]);
        let r_altitude = canon.canonicalize(&altitude_bug, &[]);
        assert_eq!(r_alt.canonical_id.as_str(), "prob-alt-sensor");
        assert_eq!(r_alt.basis, CanonicalBasis::ExplicitRule);
        assert_eq!(r_alt.preserved_origin_id, "img:hero");
        assert_ne!(
            r_altitude.canonical_id, r_alt.canonical_id,
            "word-boundary rule 'alt' must never false-merge 'Altitude'"
        );

        // 2. Cross-surface Watch Me + Console reports for the same normalized route/error must converge!
        let watch_report = ProblemInput {
            surface: SurfaceKind::Browser,
            element_id: "watch:watch-1700000001234-1".into(),
            title: "Watch Me · Checkout".into(),
            category: "Watch Me".into(),
            current_value: "4.2s".into(),
            ui_hint: String::new(),
            route_or_url: Some("http://localhost:3000/orders/98421?tab=pay".into()),
            target_selector: Some("#submit-btn".into()),
            error_signature: Some("POST /api/orders -> HTTP 500 in 2410ms".into()),
            stack_top_frame: Some("checkout.ts:88".into()),
            anomaly_kinds: vec![CausalAnomalyKind::ActionTriggeredError],
            region: None,
            is_warning_or_error: true,
        };
        let console_report = ProblemInput {
            surface: SurfaceKind::Browser,
            element_id: "browser:console:1700000099999".into(),
            title: "Fix Browser Console Errors".into(),
            category: "Console".into(),
            current_value: "1 error".into(),
            ui_hint: String::new(),
            route_or_url: Some("/orders/12345#summary".into()),
            target_selector: Some("#submit-btn".into()),
            error_signature: Some("POST /api/orders -> HTTP 500 in 1890ms".into()),
            stack_top_frame: Some("checkout.ts:88".into()),
            anomaly_kinds: vec![CausalAnomalyKind::ActionTriggeredError],
            region: None,
            is_warning_or_error: true,
        };
        let r1 = canon.canonicalize(&watch_report, &[]);
        let open = vec![OpenSessionSummary {
            canonical_id: r1.canonical_id.clone(),
            surface: SurfaceKind::Browser,
            structural_key: r1.structural_key.clone(),
            title: watch_report.title.clone(),
            route_or_url: watch_report.route_or_url.clone(),
            target_selector: watch_report.target_selector.clone(),
            error_signature: watch_report.error_signature.clone(),
            anomaly_kinds: watch_report.anomaly_kinds.clone(),
        }];
        let r2 = canon.canonicalize(&console_report, &open);
        assert_eq!(r1.canonical_id, r2.canonical_id);
        assert_eq!(r2.basis, CanonicalBasis::StructuralFingerprint);
        assert_eq!(r2.preserved_origin_id, "browser:console:1700000099999");

        // 3. Semantic similarity merges paraphrased report on same route, refuses conflicting route.
        let paraphrase_same_route = ProblemInput {
            surface: SurfaceKind::Browser,
            element_id: "drawer:1700000100000".into(),
            title: "Watch Me Checkout".into(),
            category: "Drawer".into(),
            current_value: String::new(),
            ui_hint: String::new(),
            route_or_url: Some("/orders/55555".into()),
            target_selector: Some("#submit-btn".into()),
            error_signature: Some("POST /api/orders -> HTTP 500 in 3100ms".into()),
            stack_top_frame: None, // slightly different structural key -> falls through to semantic!
            anomaly_kinds: vec![CausalAnomalyKind::ActionTriggeredError],
            region: None,
            is_warning_or_error: true,
        };
        let r3 = canon.canonicalize(&paraphrase_same_route, &open);
        assert_eq!(r3.canonical_id, r1.canonical_id);
        assert_eq!(r3.basis, CanonicalBasis::SemanticSimilarity);

        let different_route = ProblemInput {
            route_or_url: Some("/settings/billing".into()),
            ..paraphrase_same_route
        };
        let r4 = canon.canonicalize(&different_route, &open);
        assert_ne!(r4.canonical_id, r1.canonical_id);

        // 4. Quantized visual region boxes on same route converge without false splits.
        let box_a = ProblemInput {
            surface: SurfaceKind::Browser,
            element_id: "area:1".into(),
            title: "Clipped chart".into(),
            category: "Visual".into(),
            current_value: String::new(),
            ui_hint: String::new(),
            route_or_url: Some("/analytics".into()),
            target_selector: None,
            error_signature: None,
            stack_top_frame: None,
            anomaly_kinds: Vec::new(),
            region: Some(SelectionRegion::new(100.0, 200.0, 300.0, 150.0, 2.0)),
            is_warning_or_error: true,
        };
        let box_b = ProblemInput {
            element_id: "area:2".into(),
            region: Some(SelectionRegion::new(105.0, 198.0, 296.0, 154.0, 2.0)),
            ..box_a.clone()
        };
        assert_eq!(
            canon.canonicalize(&box_a, &[]).canonical_id,
            canon.canonicalize(&box_b, &[]).canonical_id
        );
    }

    #[test]
    fn salient_digest_preserves_tail_bug_even_under_tight_char_budget() {
        let (_, mut g) = make_graph();
        // Fill early timeline with noisy scrolls.
        for i in 0..80_u64 {
            g.record_at(i * 20, WatchEventKind::Scroll { dx: 0.0, dy: 10.0 });
        }
        // Bug occurs at the very tail of the session.
        g.record_at(
            5_000,
            WatchEventKind::PointerClick {
                x: 40.0,
                y: 40.0,
                button: "left".into(),
                target: Some("#pay-now".into()),
            },
        );
        g.record_at(
            5_100,
            WatchEventKind::NetworkError {
                method: "POST".into(),
                url: "/api/pay".into(),
                message: "ECONNREFUSED".into(),
            },
        );
        g.finalize_at(5_500);
        let anomalies = detect_causal_anomalies(&g);
        let digest = g.render_salient_digest(&anomalies, 900);
        assert!(digest.chars().count() <= 900);
        assert!(
            digest.contains("ECONNREFUSED"),
            "salient digest must preserve tail error instead of FIFO-dropping it: {digest}"
        );
    }

    #[test]
    fn protocol_ingestion_capacity_eviction_and_to_protocol_roundtrip() {
        let (_, mut g) = make_graph();
        g = g.with_max_events(36);
        let mut wire = Vec::new();
        for i in 1..=50_u64 {
            wire.push(wingwalk_protocol::WatchEvent {
                seq: i,
                t_ms: i * 10,
                kind: WatchEventKind::PointerMove {
                    x: i as f32,
                    y: 20.0,
                },
            });
        }
        wire.push(wingwalk_protocol::WatchEvent {
            seq: 51,
            t_ms: 600,
            kind: WatchEventKind::PointerClick {
                x: 50.0,
                y: 20.0,
                button: "left".into(),
                target: Some("#submit".into()),
            },
        });
        wire.push(wingwalk_protocol::WatchEvent {
            seq: 52,
            t_ms: 2_800,
            kind: WatchEventKind::NetworkRequest {
                method: "POST".into(),
                url: "/api/submit".into(),
                status: Some(500),
                duration_ms: Some(2_000),
            },
        });
        g.ingest_protocol_events(&wire);
        g.finalize_at(3_000);

        let metrics = g.metrics();
        assert!(metrics.total_events <= 36);
        assert!(metrics.evicted_pointer_moves >= 16);
        assert_eq!(metrics.click_count, 1);
        assert_eq!(metrics.network_error_count, 1);

        let anomalies = detect_causal_anomalies(&g);
        assert!(
            anomalies
                .iter()
                .any(|a| a.kind == CausalAnomalyKind::ActionTriggeredError)
        );
        assert!(
            anomalies
                .iter()
                .any(|a| a.kind == CausalAnomalyKind::SlowResponseJank)
        );
        for a in &anomalies {
            let wire_a = a.to_protocol();
            let json = serde_json::to_string(&wire_a).unwrap();
            let roundtrip: wingwalk_protocol::DetectedAnomaly =
                serde_json::from_str(&json).unwrap();
            assert_eq!(roundtrip, wire_a);
        }
    }

    #[test]
    fn word_boundary_and_route_normalizers_prevent_adversarial_collisions() {
        assert!(has_word_boundary_token("HTTP 500 Internal Error", "500"));
        assert!(!has_word_boundary_token("latency 500ms p95", "500"));
        assert!(!has_word_boundary_token("altitude_ft", "alt"));
        assert!(has_word_boundary_token("img_alt_missing", "alt"));
        assert_eq!(
            normalize_route(
                "https://app.example.com/v1/users/550e8400-e29b-41d4-a716-446655440000/orders/42?token=secret"
            ),
            "/v1/users/:id/orders/:id"
        );
        // UTF-8 multibyte word-boundary scan must NEVER panic on char boundaries.
        assert!(!has_word_boundary_token("aé", "é"));
        assert!(has_word_boundary_token("café é test", "é"));
        assert!(!has_word_boundary_token("a日本語b", "日本語"));
        assert!(has_word_boundary_token("foo 日本語 bar", "日本語"));
    }

    #[test]
    fn dwell_spans_are_bounded_heartbeat_does_not_suppress_rage_click_and_digest_redacts_secrets() {
        let (_, mut g) = make_graph();

        // 1. Sub-200ms micro-dwells are ignored; sustained dwells are bounded at MAX_DWELL_SPANS.
        for i in 0..3_000_u64 {
            let x = if i % 2 == 0 { 10.0 } else { 300.0 };
            g.record_pointer_move(i * 250, x, 50.0, None);
        }
        g.finalize_at(800_000);
        assert!(g.dwell_spans().len() <= MAX_DWELL_SPANS);

        // 2. Heartbeat StateDiff (`telemetry.timestamp`) must NEVER suppress RageClick.
        let (_, mut g_rage) = make_graph();
        for step in 0..3_u64 {
            let t = 1_000 + step * 150;
            g_rage.record_at(
                t,
                WatchEventKind::PointerClick {
                    x: 120.0,
                    y: 90.0,
                    button: "left".into(),
                    target: Some("#dead-submit".into()),
                },
            );
            g_rage.record_at(
                t + 20,
                WatchEventKind::StateDiff {
                    path: "telemetry.timestamp".into(),
                    before: json!(step),
                    after: json!(step + 1),
                },
            );
        }
        g_rage.finalize_at(2_000);
        let rage_anoms = detect_causal_anomalies(&g_rage);
        assert!(
            rage_anoms
                .iter()
                .any(|a| a.kind == CausalAnomalyKind::RageClick),
            "heartbeat StateDiff must not suppress RageClick"
        );

        // 3. Salient digest must redact query tokens, Bearer headers, and API keys.
        let (_, mut g_sec) = make_graph();
        g_sec.record_at(
            100,
            WatchEventKind::NetworkRequest {
                method: "GET".into(),
                url: "https://api.example.com/v1/me?token=supersecret99&page=2&api_key=abc12345"
                    .into(),
                status: Some(500),
                duration_ms: Some(120),
            },
        );
        let fake_sk = concat!("sk-pr", "oj-1234567890abcdef");
        g_sec.record_at(
            120,
            WatchEventKind::ConsoleLog {
                level: "error".into(),
                message: format!(
                    "Auth failed: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig key={fake_sk}"
                ),
            },
        );
        g_sec.finalize_at(500);
        let sec_anoms = detect_causal_anomalies(&g_sec);
        let digest = g_sec.render_salient_digest(&sec_anoms, 4_000);
        assert!(
            !digest.contains("supersecret99"),
            "query token leaked: {digest}"
        );
        assert!(
            !digest.contains("abc12345"),
            "query api_key leaked: {digest}"
        );
        assert!(
            !digest.contains("eyJhbGciOiJIUzI1NiJ9"),
            "bearer leaked: {digest}"
        );
        assert!(!digest.contains(fake_sk), "sk- key leaked: {digest}");
        assert!(
            digest.contains("page=2"),
            "benign query param preserved: {digest}"
        );
        assert!(digest.contains("[REDACTED]"));
    }
}
