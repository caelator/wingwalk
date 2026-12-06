#![forbid(unsafe_code)]

use crate::graph::{
    CausalNode, WatchCausalGraph, is_error_level, is_failing_network, long_task_duration_ms,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use wingwalk_protocol::{AnomalyKind, DetectedAnomaly, Severity, WatchEventKind};

/// Six first-principles causal anomaly classes detected across a [`WatchCausalGraph`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CausalAnomalyKind {
    DeadClick,
    RageClick,
    ActionTriggeredError,
    SlowResponseJank,
    HesitationHotspot,
    LayoutInstability,
}

impl CausalAnomalyKind {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::DeadClick => "Dead Click",
            Self::RageClick => "Rage Click",
            Self::ActionTriggeredError => "Action-Triggered Error",
            Self::SlowResponseJank => "Slow Response / Jank",
            Self::HesitationHotspot => "Hesitation Hotspot",
            Self::LayoutInstability => "Layout Instability (CLS)",
        }
    }
}

/// Enriched causal anomaly linking back to exact [`CausalNode::seq`] evidence and root cause.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CausalAnomaly {
    pub kind: CausalAnomalyKind,
    pub protocol_kind: AnomalyKind,
    pub severity: Severity,
    pub t_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_ms: Option<u64>,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_seqs: Vec<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caused_by: Option<u64>,
    pub confidence: f32,
}

impl CausalAnomaly {
    /// Converts this enriched causal anomaly into the wire-format [`DetectedAnomaly`].
    #[must_use]
    pub fn to_protocol(&self) -> DetectedAnomaly {
        DetectedAnomaly {
            kind: self.protocol_kind,
            severity: self.severity,
            t_ms: self.t_ms,
            summary: self.summary.clone(),
            evidence_seqs: self.evidence_seqs.clone(),
        }
    }
}

/// Tunable thresholds for [`detect_causal_anomalies_with_config`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AnomalyDetectorConfig {
    /// Window after a click to expect a DOM/state/network/route effect (default `600ms`).
    pub dead_click_window_ms: u64,
    /// Sliding window for clustering rapid repeated clicks (default `1500ms`).
    pub rage_click_window_ms: u64,
    /// Minimum rapid clicks within window/radius to trigger `RageClick` (default `3`).
    pub rage_click_min_count: usize,
    /// Spatial cluster radius in logical pixels (scaled by `graph.scale_factor()`, default `24.0`).
    pub rage_click_radius_px: f32,
    /// Suppress rage-click alerts when every click produced a distinct state/DOM transition (e.g. steppers).
    pub suppress_effective_steppers: bool,
    /// Maximum initiation lag from user action to error/failing-request start (default `1200ms`).
    pub action_error_window_ms: u64,
    /// Maximum lag from user action to slow network start or jank/long-task start (default `1000ms`).
    pub slow_response_action_window_ms: u64,
    /// Minimum network duration (ms) to flag `SlowResponseJank` (default `1500ms`).
    pub slow_network_threshold_ms: u64,
    /// Minimum active frame freeze or long-task duration (ms) to flag `SlowResponseJank` (default `100.0`).
    pub freeze_threshold_ms: f32,
    /// Minimum continuous pointer dwell duration (ms) for `HesitationHotspot` (default `800ms`).
    pub hesitation_threshold_ms: u64,
    /// Suppress hesitation hotspots overlapping active voice narration unless followed by a dead/rage click.
    pub suppress_voice_narration_dwell: bool,
    /// W3C CLS session-window maximum inter-shift gap (default `1000ms`).
    pub cls_max_gap_ms: u64,
    /// W3C CLS session-window maximum total duration (default `5000ms`).
    pub cls_max_window_ms: u64,
    /// W3C CLS warning threshold (default `0.10`).
    pub cls_warn_threshold: f32,
    /// W3C CLS critical threshold (default `0.25`).
    pub cls_critical_threshold: f32,
}

impl Default for AnomalyDetectorConfig {
    fn default() -> Self {
        Self {
            dead_click_window_ms: 600,
            rage_click_window_ms: 1_500,
            rage_click_min_count: 3,
            rage_click_radius_px: 24.0,
            suppress_effective_steppers: true,
            action_error_window_ms: 1_200,
            slow_response_action_window_ms: 1_000,
            slow_network_threshold_ms: 1_500,
            freeze_threshold_ms: 100.0,
            hesitation_threshold_ms: 800,
            suppress_voice_narration_dwell: true,
            cls_max_gap_ms: 1_000,
            cls_max_window_ms: 5_000,
            cls_warn_threshold: 0.10,
            cls_critical_threshold: 0.25,
        }
    }
}

/// Winning W3C CLS session window summary.
#[derive(Clone, Debug, PartialEq)]
pub struct ClsSessionWindow {
    pub start_ms: u64,
    pub end_ms: u64,
    pub score: f32,
    pub evidence_seqs: Vec<u64>,
}

/// Computes the maximum W3C CLS session window (gap <= 1s, total duration <= 5s), excluding
/// shifts with `had_recent_input == true`.
#[must_use]
pub fn compute_max_cls_session_window(nodes: &[CausalNode]) -> Option<ClsSessionWindow> {
    compute_max_cls_session_window_with(nodes, 1_000, 5_000)
}

fn compute_max_cls_session_window_with(
    nodes: &[CausalNode],
    max_gap_ms: u64,
    max_window_ms: u64,
) -> Option<ClsSessionWindow> {
    let mut shifts: Vec<(u64, u64, f32)> = nodes
        .iter()
        .filter_map(|n| match n.kind {
            WatchEventKind::LayoutShift { score, .. }
                if !n.meta.had_recent_input && score.is_finite() && score > 0.0 =>
            {
                Some((n.start_ms, n.seq, score))
            }
            _ => None,
        })
        .collect();
    if shifts.is_empty() {
        return None;
    }
    shifts.sort_by_key(|&(t, seq, _)| (t, seq));

    let mut best: Option<ClsSessionWindow> = None;
    let mut cur_start = shifts[0].0;
    let mut cur_last = shifts[0].0;
    let mut cur_score = shifts[0].2;
    let mut cur_seqs = vec![shifts[0].1];

    for &(t_ms, seq, score) in &shifts[1..] {
        let within_gap = t_ms.saturating_sub(cur_last) <= max_gap_ms;
        let within_span = t_ms.saturating_sub(cur_start) <= max_window_ms;
        if within_gap && within_span {
            cur_last = t_ms;
            cur_score += score;
            cur_seqs.push(seq);
        } else {
            let candidate = ClsSessionWindow {
                start_ms: cur_start,
                end_ms: cur_last,
                score: cur_score,
                evidence_seqs: cur_seqs,
            };
            if best.as_ref().is_none_or(|b| candidate.score > b.score) {
                best = Some(candidate);
            }
            cur_start = t_ms;
            cur_last = t_ms;
            cur_score = score;
            cur_seqs = vec![seq];
        }
    }

    let final_win = ClsSessionWindow {
        start_ms: cur_start,
        end_ms: cur_last,
        score: cur_score,
        evidence_seqs: cur_seqs,
    };
    if best.as_ref().is_none_or(|b| final_win.score > b.score) {
        best = Some(final_win);
    }
    best
}

/// Runs all 6 first-principles causal anomaly detectors using [`AnomalyDetectorConfig::default`].
#[must_use]
pub fn detect_causal_anomalies(graph: &WatchCausalGraph) -> Vec<CausalAnomaly> {
    detect_causal_anomalies_with_config(graph, AnomalyDetectorConfig::default())
}

/// Runs all 6 first-principles causal anomaly detectors with explicit thresholds.
#[must_use]
pub fn detect_causal_anomalies_with_config(
    graph: &WatchCausalGraph,
    cfg: AnomalyDetectorConfig,
) -> Vec<CausalAnomaly> {
    let nodes = graph.nodes();
    let mut anomalies = Vec::new();

    // Precompute rage-click clusters first (visited bitset, sliding window — zero index-skip bug).
    let (rage_anomalies, rage_click_seqs) = detect_rage_clicks(graph, cfg);

    // 1. DeadClick: click with no causal DOM/state/network/route/visual effect within window.
    let mut dead_click_seqs = BTreeSet::new();
    for (idx, node) in nodes.iter().enumerate() {
        let WatchEventKind::PointerClick { x, y, target, .. } = &node.kind else {
            continue;
        };
        if node.meta.interactive_target == Some(false) && !rage_click_seqs.contains(&node.seq) {
            continue;
        }
        if !click_has_causal_effect(nodes, idx, cfg.dead_click_window_ms) {
            dead_click_seqs.insert(node.seq);
            let desc = target.as_deref().unwrap_or("element");
            anomalies.push(CausalAnomaly {
                kind: CausalAnomalyKind::DeadClick,
                protocol_kind: AnomalyKind::DeadClick,
                severity: Severity::Warn,
                t_ms: node.start_ms,
                end_ms: Some(node.start_ms.saturating_add(cfg.dead_click_window_ms)),
                summary: format!(
                    "Dead click on {desc} at ({x:.0}, {y:.0}): no DOM/state/network/navigation effect within {}ms",
                    cfg.dead_click_window_ms
                ),
                evidence_seqs: vec![node.seq],
                caused_by: Some(node.seq),
                confidence: if target.is_some() { 0.90 } else { 0.72 },
            });
        }
    }

    // 2. RageClick (appended after dead-click scan).
    anomalies.extend(rage_anomalies);

    // 3. ActionTriggeredError: console/app error or failing network request linked via start_ms.
    for (idx, node) in nodes.iter().enumerate() {
        let err_info = match &node.kind {
            WatchEventKind::ConsoleLog { level, message } if is_error_level(level) => Some((
                AnomalyKind::ConsoleError,
                format!("console.{level}: {message}"),
            )),
            WatchEventKind::AppLog {
                level,
                source,
                message,
            } if is_error_level(level) => Some((
                AnomalyKind::AppError,
                format!("[{level}] {source}: {message}"),
            )),
            WatchEventKind::NetworkError {
                method,
                url,
                message,
            } => Some((
                AnomalyKind::NetworkFailure,
                format!("{method} {url} failed: {message}"),
            )),
            WatchEventKind::NetworkRequest {
                method,
                url,
                status: Some(status),
                ..
            } if *status >= 400 => Some((
                AnomalyKind::NetworkFailure,
                format!("{method} {url} -> HTTP {status}"),
            )),
            _ => None,
        };
        let Some((proto_kind, desc)) = err_info else {
            continue;
        };

        // Match triggering discrete user action against `node.start_ms` (request initiation / error onset).
        let trigger = nodes[..idx].iter().rev().find(|prev| {
            prev.is_discrete_user_action()
                && node.start_ms >= prev.start_ms
                && node.start_ms.saturating_sub(prev.start_ms) <= cfg.action_error_window_ms
        });
        if let Some(act) = trigger {
            let lag = node.start_ms.saturating_sub(act.start_ms);
            anomalies.push(CausalAnomaly {
                kind: CausalAnomalyKind::ActionTriggeredError,
                protocol_kind: proto_kind,
                severity: Severity::Critical,
                t_ms: node.end_ms,
                end_ms: Some(node.end_ms),
                summary: format!("{desc} triggered {lag}ms after user action #{}", act.seq),
                evidence_seqs: vec![act.seq, node.seq],
                caused_by: Some(act.seq),
                confidence: 0.92,
            });
        }
    }

    // 4. SlowResponseJank: slow network (checked via initiation `start_ms`!) OR active frame freeze / long task.
    let frame_budget_ms = 1000.0 / graph.refresh_hz().max(15.0);
    let adaptive_freeze_ms = cfg.freeze_threshold_ms.max(frame_budget_ms * 5.0);
    for (idx, node) in nodes.iter().enumerate() {
        let slow_desc = match &node.kind {
            WatchEventKind::NetworkRequest {
                method,
                url,
                duration_ms,
                ..
            } => {
                let dur = duration_ms.unwrap_or_else(|| node.duration_ms());
                (dur >= cfg.slow_network_threshold_ms)
                    .then(|| format!("Slow network request {method} {url} ({dur}ms)"))
            }
            WatchEventKind::FrameTiming { dt_ms }
                if !node.meta.is_idle_frame && *dt_ms >= adaptive_freeze_ms =>
            {
                Some(format!(
                    "Active frame freeze {dt_ms:.1}ms (budget {frame_budget_ms:.1}ms)"
                ))
            }
            WatchEventKind::Custom { name, payload } if name.eq_ignore_ascii_case("long_task") => {
                long_task_duration_ms(payload)
                    .filter(|&d| d >= cfg.freeze_threshold_ms)
                    .map(|d| format!("Main-thread long task ({d:.1}ms)"))
            }
            _ => None,
        };
        let Some(desc) = slow_desc else {
            continue;
        };

        // Compare `node.start_ms - act.start_ms <= slow_response_action_window_ms` so 1500ms+
        // network requests initiated immediately after a click are reliably detected!
        let trigger = nodes[..idx].iter().rev().find(|prev| {
            prev.is_discrete_user_action()
                && node.start_ms >= prev.start_ms
                && node.start_ms.saturating_sub(prev.start_ms) <= cfg.slow_response_action_window_ms
        });
        if let Some(act) = trigger {
            let lag = node.start_ms.saturating_sub(act.start_ms);
            anomalies.push(CausalAnomaly {
                kind: CausalAnomalyKind::SlowResponseJank,
                protocol_kind: AnomalyKind::FrameJank,
                severity: Severity::Warn,
                t_ms: node.start_ms,
                end_ms: Some(node.end_ms),
                summary: format!("{desc} started {lag}ms after user action #{}", act.seq),
                evidence_seqs: vec![act.seq, node.seq],
                caused_by: Some(act.seq),
                confidence: 0.88,
            });
        }
    }

    // 5. HesitationHotspot: continuous dwell spans >= hesitation_threshold_ms (never latched at 400ms!).
    for span in graph.dwell_spans() {
        let dwell_ms = span.dwell_ms();
        if dwell_ms < cfg.hesitation_threshold_ms {
            continue;
        }
        let linked_to_problem_click = span
            .followed_by_click_seq
            .is_some_and(|cseq| dead_click_seqs.contains(&cseq) || rage_click_seqs.contains(&cseq));
        if cfg.suppress_voice_narration_dwell
            && !linked_to_problem_click
            && overlaps_voice_narration(nodes, span.start_ms, span.end_ms)
        {
            continue;
        }
        let target_desc = span.target.as_deref().unwrap_or("region");
        let mut evidence = vec![span.anchor_seq];
        if let Some(cseq) = span.followed_by_click_seq {
            evidence.push(cseq);
        }
        anomalies.push(CausalAnomaly {
            kind: CausalAnomalyKind::HesitationHotspot,
            protocol_kind: AnomalyKind::Hesitation,
            severity: if linked_to_problem_click {
                Severity::Warn
            } else {
                Severity::Info
            },
            t_ms: span.start_ms,
            end_ms: Some(span.end_ms),
            summary: format!(
                "User hesitated {dwell_ms}ms over {target_desc} at ({:.0}, {:.0})",
                span.x, span.y
            ),
            evidence_seqs: evidence,
            caused_by: None,
            confidence: if linked_to_problem_click { 0.85 } else { 0.65 },
        });
    }

    // 6. LayoutInstability: true W3C CLS session window (max 1s gap, max 5s duration).
    if let Some(win) =
        compute_max_cls_session_window_with(nodes, cfg.cls_max_gap_ms, cfg.cls_max_window_ms)
        && win.score >= cfg.cls_warn_threshold
    {
        let severity = if win.score >= cfg.cls_critical_threshold {
            Severity::Critical
        } else {
            Severity::Warn
        };
        anomalies.push(CausalAnomaly {
            kind: CausalAnomalyKind::LayoutInstability,
            protocol_kind: AnomalyKind::LayoutShift,
            severity,
            t_ms: win.start_ms,
            end_ms: Some(win.end_ms),
            summary: format!(
                "W3C CLS session window = {:.3} across {} shift(s) ({}ms span)",
                win.score,
                win.evidence_seqs.len(),
                win.end_ms.saturating_sub(win.start_ms)
            ),
            evidence_seqs: win.evidence_seqs,
            caused_by: None,
            confidence: 0.95,
        });
    }

    anomalies.sort_by_key(|a| (a.t_ms, a.evidence_seqs.first().copied().unwrap_or(0)));
    anomalies
}

fn click_has_causal_effect(nodes: &[CausalNode], click_idx: usize, window_ms: u64) -> bool {
    let click = &nodes[click_idx];
    let window_end = click.start_ms.saturating_add(window_ms);

    for later in &nodes[click_idx + 1..] {
        if later.start_ms > window_end {
            break;
        }
        match &later.kind {
            WatchEventKind::DomMutation { node_count, .. } if *node_count > 0 => return true,
            WatchEventKind::RouteChange { .. } => return true,
            WatchEventKind::NetworkRequest { .. } | WatchEventKind::NetworkError { .. } => {
                // `later.start_ms` is request initiation time, so even a slow 3s request initiated
                // within 600ms of the click counts as a valid response (no false DeadClick!).
                return true;
            }
            WatchEventKind::StateDiff { path, .. } if !is_heartbeat_state_path(path) => {
                return true;
            }
            WatchEventKind::Keyframe {
                changed_ratio_pct: Some(pct),
                ..
            } if *pct >= 1 => return true,
            _ => {}
        }
    }
    false
}

fn is_heartbeat_state_path(path: &str) -> bool {
    let lc = path.trim().to_ascii_lowercase();
    lc == "timestamp"
        || lc == "now_ms"
        || lc == "clock"
        || lc == "fps"
        || lc.ends_with(".timestamp")
        || lc.ends_with(".now_ms")
        || lc.ends_with(".fps")
}

struct ClickRef<'a> {
    node_idx: usize,
    seq: u64,
    t_ms: u64,
    x: f32,
    y: f32,
    target: Option<&'a str>,
    double_click: bool,
}

fn detect_rage_clicks(
    graph: &WatchCausalGraph,
    cfg: AnomalyDetectorConfig,
) -> (Vec<CausalAnomaly>, BTreeSet<u64>) {
    let nodes = graph.nodes();
    let radius = cfg.rage_click_radius_px * graph.scale_factor().max(1.0);

    let clicks: Vec<ClickRef<'_>> = nodes
        .iter()
        .enumerate()
        .filter_map(|(idx, n)| match &n.kind {
            WatchEventKind::PointerClick { x, y, target, .. } => Some(ClickRef {
                node_idx: idx,
                seq: n.seq,
                t_ms: n.start_ms,
                x: *x,
                y: *y,
                target: target.as_deref().filter(|s| !s.trim().is_empty()),
                double_click: n.meta.double_click,
            }),
            _ => None,
        })
        .collect();

    let mut visited = vec![false; clicks.len()];
    let mut out = Vec::new();
    let mut all_rage_seqs = BTreeSet::new();

    for i in 0..clicks.len() {
        if visited[i] {
            continue;
        }
        let anchor = &clicks[i];
        let mut cluster_indices = vec![i];
        let mut window_end = anchor.t_ms.saturating_add(cfg.rage_click_window_ms);

        for j in (i + 1)..clicks.len() {
            if visited[j] {
                continue;
            }
            let cand = &clicks[j];
            if cand.t_ms > window_end {
                break;
            }
            let same_target = anchor.target.is_some() && anchor.target == cand.target;
            let dist = ((cand.x - anchor.x).powi(2) + (cand.y - anchor.y).powi(2)).sqrt();
            if same_target || dist <= radius {
                cluster_indices.push(j);
                // Sliding window extension anchored to the cluster's latest matching click,
                // capped at 2x base window to prevent unbounded drift.
                let extended = cand.t_ms.saturating_add(cfg.rage_click_window_ms);
                let max_cap = anchor
                    .t_ms
                    .saturating_add(cfg.rage_click_window_ms.saturating_mul(2));
                window_end = extended.min(max_cap);
            }
        }

        if cluster_indices.len() < cfg.rage_click_min_count {
            continue;
        }

        // Ignore pure double-click gestures if count is below 3 (already guarded) or if all
        // clicks in the burst are distinct effective state-advancing stepper clicks.
        let non_double_count = cluster_indices
            .iter()
            .filter(|&&ci| !clicks[ci].double_click)
            .count();
        if non_double_count < 2 {
            continue;
        }

        if cfg.suppress_effective_steppers
            && every_click_had_distinct_state_effect(nodes, &clicks, &cluster_indices)
        {
            continue;
        }

        let mut seqs = Vec::with_capacity(cluster_indices.len());
        let mut last_t = anchor.t_ms;
        for &ci in &cluster_indices {
            visited[ci] = true;
            seqs.push(clicks[ci].seq);
            all_rage_seqs.insert(clicks[ci].seq);
            last_t = last_t.max(clicks[ci].t_ms);
        }

        let target_label = anchor.target.unwrap_or("element");
        out.push(CausalAnomaly {
            kind: CausalAnomalyKind::RageClick,
            protocol_kind: AnomalyKind::RageClick,
            severity: Severity::Critical,
            t_ms: anchor.t_ms,
            end_ms: Some(last_t),
            summary: format!(
                "Rage click: {} rapid clicks on {target_label} near ({:.0}, {:.0}) within {}ms",
                seqs.len(),
                anchor.x,
                anchor.y,
                last_t.saturating_sub(anchor.t_ms)
            ),
            evidence_seqs: seqs,
            caused_by: Some(anchor.seq),
            confidence: 0.94,
        });
    }

    (out, all_rage_seqs)
}

fn every_click_had_distinct_state_effect(
    nodes: &[CausalNode],
    clicks: &[ClickRef<'_>],
    cluster_indices: &[usize],
) -> bool {
    let mut used_effect_seqs = BTreeSet::new();
    for (pos, &ci) in cluster_indices.iter().enumerate() {
        let start_node_idx = clicks[ci].node_idx;
        let end_node_idx = cluster_indices
            .get(pos + 1)
            .map_or(nodes.len(), |&next_ci| clicks[next_ci].node_idx);
        let click_t = nodes[start_node_idx].start_ms;
        let found = nodes[start_node_idx + 1..end_node_idx].iter().find(|n| {
            n.start_ms.saturating_sub(click_t) <= 400
                && !used_effect_seqs.contains(&n.seq)
                && matches!(
                    n.kind,
                    WatchEventKind::StateDiff { .. }
                        | WatchEventKind::DomMutation {
                            node_count: 1..,
                            ..
                        }
                )
                && !is_failing_network(n)
        });
        match found {
            Some(eff) => {
                used_effect_seqs.insert(eff.seq);
            }
            None => return false,
        }
    }
    true
}

fn overlaps_voice_narration(nodes: &[CausalNode], start_ms: u64, end_ms: u64) -> bool {
    nodes.iter().any(|n| {
        matches!(n.kind, WatchEventKind::VoiceTranscript { .. })
            && n.start_ms <= end_ms
            && n.end_ms >= start_ms
    })
}
