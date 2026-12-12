#![forbid(unsafe_code)]

use crate::error::{Result, WatchError};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use wingwalk_core::SessionClock;
use wingwalk_protocol::validate_session_id;
use wingwalk_protocol::{SurfaceKind, WatchEvent, WatchEventKind};

/// Default upper bound on retained nodes per [`WatchCausalGraph`].
pub const DEFAULT_MAX_EVENTS: usize = 10_000;

/// Minimum continuous pointer dwell duration (ms) recorded into `dwell_spans`.
pub const MIN_RECORDED_DWELL_MS: u64 = 200;

/// Hard upper bound on retained [`DwellSpan`] entries per [`WatchCausalGraph`].
pub const MAX_DWELL_SPANS: usize = 2_048;

/// Default pointer stasis radius (in logical pixels) for continuous dwell tracking.
pub const DEFAULT_DWELL_RADIUS_PX: f32 = 12.0;

/// Default W3C `hadRecentInput` window for layout shift attribution (milliseconds).
pub const W3C_RECENT_INPUT_WINDOW_MS: u64 = 500;

/// Typed causal relationship linking a child [`CausalNode`] to its `caused_by` parent node.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CausalEdgeKind {
    /// User input initiated a network request.
    TriggeredNetwork,
    /// User input or network completion caused a DOM, state, or route transition.
    TriggeredEffect,
    /// User input or failing network call produced an error/exception.
    TriggeredError,
    /// User input triggered a main-thread freeze, active frame spike, or long task.
    TriggeredJank,
    /// Voice narration overlapped or annotated a user action or visual highlight.
    VoiceAnnotation,
    /// Keyframe or region highlight captured visual state around an event.
    VisualEvidence,
}

/// Optional causal & capture metadata attached to a [`CausalNode`].
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeMeta {
    /// Explicit hint whether a click target was interactive (`Some(false)` = background/whitespace).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interactive_target: Option<bool>,
    /// True if a layout shift occurred within 500ms of discrete user input (`W3C hadRecentInput`).
    #[serde(default)]
    pub had_recent_input: bool,
    /// True if a `FrameTiming` sample was an idle reactive repaint (never treated as UI freeze).
    #[serde(default)]
    pub is_idle_frame: bool,
    /// True if a `PointerClick` was part of an intentional double-click gesture.
    #[serde(default)]
    pub double_click: bool,
    /// Content SHA-256 hex digest for deduplicating identical keyframes/captures.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_sha256: Option<String>,
}

/// Single event span inside a [`WatchCausalGraph`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CausalNode {
    pub seq: u64,
    /// Monotonic session-relative start timestamp in milliseconds.
    pub start_ms: u64,
    /// Monotonic session-relative end timestamp in milliseconds (`end_ms >= start_ms`).
    pub end_ms: u64,
    /// Causal parent event sequence ID, if resolved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caused_by: Option<u64>,
    /// Semantic kind of causal edge from `caused_by` to this node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub causal_edge: Option<CausalEdgeKind>,
    /// Causal link confidence (`0.0..=1.0`).
    #[serde(default)]
    pub causal_confidence: f32,
    pub kind: WatchEventKind,
    #[serde(default)]
    pub meta: NodeMeta,
}

impl CausalNode {
    /// Duration of this span in milliseconds (`end_ms - start_ms`).
    #[must_use]
    pub const fn duration_ms(&self) -> u64 {
        self.end_ms.saturating_sub(self.start_ms)
    }

    /// Returns true if this node represents a discrete user action (click or key press).
    #[must_use]
    pub const fn is_discrete_user_action(&self) -> bool {
        matches!(
            self.kind,
            WatchEventKind::PointerClick { .. } | WatchEventKind::KeyPress { .. }
        )
    }

    /// Returns true if this node represents any user input (including scroll).
    #[must_use]
    pub const fn is_any_user_action(&self) -> bool {
        matches!(
            self.kind,
            WatchEventKind::PointerClick { .. }
                | WatchEventKind::KeyPress { .. }
                | WatchEventKind::Scroll { .. }
        )
    }
}

/// Continuous pointer stasis interval tracked without premature latching.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DwellSpan {
    /// Sequence ID of the `PointerMove` that initiated this dwell.
    pub anchor_seq: u64,
    pub start_ms: u64,
    pub end_ms: u64,
    pub x: f32,
    pub y: f32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// Sequence ID of a click that immediately followed this dwell, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub followed_by_click_seq: Option<u64>,
}

impl DwellSpan {
    /// Total continuous dwell duration in milliseconds.
    #[must_use]
    pub const fn dwell_ms(&self) -> u64 {
        self.end_ms.saturating_sub(self.start_ms)
    }
}

#[derive(Clone, Debug)]
struct ActiveDwell {
    anchor_seq: u64,
    start_ms: u64,
    last_t_ms: u64,
    x: f32,
    y: f32,
    target: Option<String>,
}

/// Quantitative session telemetry summary computed from [`WatchCausalGraph`].
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GraphMetrics {
    pub duration_ms: u64,
    pub total_events: usize,
    pub evicted_pointer_moves: usize,
    pub active_frame_count: usize,
    pub idle_frame_count: usize,
    pub p50_active_frame_ms: f32,
    pub p95_active_frame_ms: f32,
    pub max_active_frame_ms: f32,
    pub click_count: usize,
    pub key_press_count: usize,
    pub scroll_count: usize,
    pub network_request_count: usize,
    pub network_error_count: usize,
    pub error_log_count: usize,
    pub dom_mutation_count: usize,
    pub state_diff_count: usize,
    pub max_cls_session_window: f32,
    pub max_dwell_ms: u64,
    pub keyframe_count: usize,
    pub voice_segment_count: usize,
}

/// Causal Watch Me session graph anchored to a monotonic [`SessionClock`].
#[derive(Clone, Debug)]
pub struct WatchCausalGraph {
    session_id: String,
    surface: SurfaceKind,
    target: String,
    viewport_w: f32,
    viewport_h: f32,
    scale_factor: f32,
    refresh_hz: f32,
    audio_offset_ms: i64,
    max_events: usize,
    dwell_radius_px: f32,
    clock: SessionClock,
    next_seq: u64,
    nodes: Vec<CausalNode>,
    evicted_pointer_moves: usize,
    active_dwell: Option<ActiveDwell>,
    dwell_spans: Vec<DwellSpan>,
    last_t_ms: u64,
}

impl WatchCausalGraph {
    /// Starts a new [`WatchCausalGraph`] anchored to `clock`.
    pub fn new(
        session_id: impl Into<String>,
        surface: SurfaceKind,
        target: impl Into<String>,
        clock: SessionClock,
    ) -> Result<Self> {
        let raw_id = session_id.into();
        validate_session_id(&raw_id).map_err(|e| WatchError::InvalidSessionId(e.to_string()))?;
        Ok(Self {
            session_id: raw_id,
            surface,
            target: target.into(),
            viewport_w: 1280.0,
            viewport_h: 800.0,
            scale_factor: 1.0,
            refresh_hz: 60.0,
            audio_offset_ms: 0,
            max_events: DEFAULT_MAX_EVENTS,
            dwell_radius_px: DEFAULT_DWELL_RADIUS_PX,
            clock,
            next_seq: 1,
            nodes: Vec::with_capacity(64),
            evicted_pointer_moves: 0,
            active_dwell: None,
            dwell_spans: Vec::new(),
            last_t_ms: 0,
        })
    }

    /// Configures viewport geometry and HiDPI scale factor.
    #[must_use]
    pub fn with_viewport(mut self, width: f32, height: f32, scale_factor: f32) -> Self {
        if width.is_finite() && width > 0.0 {
            self.viewport_w = width;
        }
        if height.is_finite() && height > 0.0 {
            self.viewport_h = height;
        }
        if scale_factor.is_finite() && scale_factor > 0.0 {
            self.scale_factor = scale_factor;
        }
        self
    }

    /// Configures display refresh rate in Hz (used to adapt active frame-jank budgets).
    #[must_use]
    pub fn with_refresh_hz(mut self, refresh_hz: f32) -> Self {
        if refresh_hz.is_finite() && (15.0..=360.0).contains(&refresh_hz) {
            self.refresh_hz = refresh_hz;
        }
        self
    }

    /// Configures signed audio-to-session clock calibration offset in milliseconds.
    #[must_use]
    pub const fn with_audio_offset_ms(mut self, offset_ms: i64) -> Self {
        self.audio_offset_ms = offset_ms;
        self
    }

    /// Configures maximum retained nodes before evicting low-salience `PointerMove` events.
    #[must_use]
    pub fn with_max_events(mut self, max_events: usize) -> Self {
        self.max_events = max_events.max(32);
        self
    }

    #[must_use]
    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    #[must_use]
    pub const fn surface(&self) -> SurfaceKind {
        self.surface
    }

    #[must_use]
    pub fn target(&self) -> &str {
        &self.target
    }

    #[must_use]
    pub const fn viewport(&self) -> (f32, f32, f32) {
        (self.viewport_w, self.viewport_h, self.scale_factor)
    }

    #[must_use]
    pub const fn scale_factor(&self) -> f32 {
        self.scale_factor
    }

    #[must_use]
    pub const fn refresh_hz(&self) -> f32 {
        self.refresh_hz
    }

    #[must_use]
    pub fn clock(&self) -> &SessionClock {
        &self.clock
    }

    #[must_use]
    pub const fn duration_ms(&self) -> u64 {
        self.last_t_ms
    }

    #[must_use]
    pub fn nodes(&self) -> &[CausalNode] {
        &self.nodes
    }

    #[must_use]
    pub fn dwell_spans(&self) -> &[DwellSpan] {
        &self.dwell_spans
    }

    /// Looks up a node by its monotonic sequence ID.
    #[must_use]
    pub fn node(&self, seq: u64) -> Option<&CausalNode> {
        self.nodes.iter().find(|n| n.seq == seq)
    }

    /// Returns all direct causal children of `parent_seq`.
    #[must_use]
    pub fn children_of(&self, parent_seq: u64) -> Vec<&CausalNode> {
        self.nodes
            .iter()
            .filter(|n| n.caused_by == Some(parent_seq))
            .collect()
    }

    /// Walks ancestor `caused_by` pointers from `seq` back to the root cause (root first).
    #[must_use]
    pub fn causal_chain(&self, seq: u64) -> Vec<&CausalNode> {
        let by_seq: BTreeMap<u64, &CausalNode> = self.nodes.iter().map(|n| (n.seq, n)).collect();
        let mut chain = Vec::new();
        let mut cursor = Some(seq);
        let mut guard = 0usize;
        while let Some(id) = cursor {
            if guard > 64 {
                break;
            }
            guard += 1;
            let Some(&node) = by_seq.get(&id) else {
                break;
            };
            chain.push(node);
            cursor = node.caused_by.filter(|&p| p != id);
        }
        chain.reverse();
        chain
    }

    /// Records an instantaneous event using the monotonic [`SessionClock`].
    pub fn record_now(&mut self, kind: WatchEventKind) -> u64 {
        let t_ms = self.clock.elapsed_ms();
        self.record_at(t_ms, kind)
    }

    /// Records an event at an explicit session-relative `t_ms`, reconstructing spans for
    /// `NetworkRequest { duration_ms }` and `VoiceTranscript { start_ms, end_ms }`.
    pub fn record_at(&mut self, t_ms: u64, kind: WatchEventKind) -> u64 {
        let (start_ms, end_ms) = infer_span(t_ms, &kind, self.audio_offset_ms);
        self.record_with_meta(start_ms, end_ms, kind, NodeMeta::default())
            .expect("infer_span guarantees start_ms <= end_ms")
    }

    /// Records an event with explicit monotonic `[start_ms, end_ms]` span bounds.
    pub fn record_span(&mut self, start_ms: u64, end_ms: u64, kind: WatchEventKind) -> Result<u64> {
        self.record_with_meta(start_ms, end_ms, kind, NodeMeta::default())
    }

    /// Records an event with explicit span bounds and capture metadata.
    pub fn record_with_meta(
        &mut self,
        start_ms: u64,
        end_ms: u64,
        kind: WatchEventKind,
        mut meta: NodeMeta,
    ) -> Result<u64> {
        if start_ms > end_ms {
            return Err(WatchError::InvalidSpan { start_ms, end_ms });
        }

        // Auto-detect W3C `hadRecentInput` for LayoutShift if a discrete user input occurred <= 500ms prior.
        if matches!(kind, WatchEventKind::LayoutShift { .. }) && !meta.had_recent_input {
            let recent_input = self.nodes.iter().rev().any(|n| {
                n.is_discrete_user_action()
                    && start_ms >= n.start_ms
                    && start_ms.saturating_sub(n.start_ms) <= W3C_RECENT_INPUT_WINDOW_MS
            });
            if recent_input {
                meta.had_recent_input = true;
            }
        }

        let seq = self.next_seq;
        self.next_seq += 1;
        self.last_t_ms = self.last_t_ms.max(end_ms);

        // Update continuous dwell tracker without early latching.
        match &kind {
            WatchEventKind::PointerMove { x, y } => {
                self.update_dwell_on_move(seq, start_ms, *x, *y, None);
            }
            WatchEventKind::PointerClick { x, y, target, .. } => {
                self.close_dwell_on_click(seq, start_ms, *x, *y, target.clone());
            }
            _ => {}
        }

        self.enforce_capacity();
        self.nodes.push(CausalNode {
            seq,
            start_ms,
            end_ms,
            caused_by: None,
            causal_edge: None,
            causal_confidence: 0.0,
            kind,
            meta,
        });
        Ok(seq)
    }

    /// Records a pointer move with optional hovered target label, updating continuous dwell tracking.
    pub fn record_pointer_move(
        &mut self,
        t_ms: u64,
        x: f32,
        y: f32,
        target: Option<String>,
    ) -> u64 {
        let seq = self.next_seq;
        self.next_seq += 1;
        self.last_t_ms = self.last_t_ms.max(t_ms);
        self.update_dwell_on_move(seq, t_ms, x, y, target);
        self.enforce_capacity();
        self.nodes.push(CausalNode {
            seq,
            start_ms: t_ms,
            end_ms: t_ms,
            caused_by: None,
            causal_edge: None,
            causal_confidence: 0.0,
            kind: WatchEventKind::PointerMove { x, y },
            meta: NodeMeta::default(),
        });
        seq
    }

    /// Records a frame duration sample, distinguishing active render time from reactive idle repaints.
    pub fn record_frame_timing(
        &mut self,
        t_ms: u64,
        dt_ms: f32,
        is_idle_frame: bool,
    ) -> Result<u64> {
        if !dt_ms.is_finite() || dt_ms <= 0.0 {
            return Err(WatchError::InvalidFrameTiming(dt_ms));
        }
        let span_ms = dt_ms.round().max(0.0) as u64;
        let start_ms = t_ms.saturating_sub(span_ms);
        let meta = NodeMeta {
            is_idle_frame,
            ..NodeMeta::default()
        };
        self.record_with_meta(start_ms, t_ms, WatchEventKind::FrameTiming { dt_ms }, meta)
    }

    /// Records a layout shift with explicit W3C `had_recent_input` flag.
    pub fn record_layout_shift(
        &mut self,
        t_ms: u64,
        score: f32,
        selector: Option<String>,
        had_recent_input: bool,
    ) -> u64 {
        let meta = NodeMeta {
            had_recent_input,
            ..NodeMeta::default()
        };
        self.record_with_meta(
            t_ms,
            t_ms,
            WatchEventKind::LayoutShift { score, selector },
            meta,
        )
        .expect("equal start/end span is always valid")
    }

    /// Ingests wire-format [`WatchEvent`]s from `wingwalk-protocol` in chronological order.
    pub fn ingest_protocol_events(&mut self, events: &[WatchEvent]) {
        let mut sorted: Vec<&WatchEvent> = events.iter().collect();
        sorted.sort_by_key(|e| (e.t_ms, e.seq));
        for ev in sorted {
            self.record_at(ev.t_ms, ev.kind.clone());
        }
    }

    /// Flushes any open continuous dwell span up to `end_t_ms`, sorts nodes deterministically by
    /// `(start_ms, seq)`, and resolves all causal parent links (`caused_by`).
    pub fn finalize_at(&mut self, end_t_ms: u64) {
        self.last_t_ms = self.last_t_ms.max(end_t_ms);
        if let Some(active) = self.active_dwell.take() {
            let final_end = self.last_t_ms.max(active.last_t_ms);
            if final_end.saturating_sub(active.start_ms) >= MIN_RECORDED_DWELL_MS {
                self.push_dwell_span(DwellSpan {
                    anchor_seq: active.anchor_seq,
                    start_ms: active.start_ms,
                    end_ms: final_end,
                    x: active.x,
                    y: active.y,
                    target: active.target,
                    followed_by_click_seq: None,
                });
            }
        }
        self.nodes.sort_by_key(|n| (n.start_ms, n.seq));
        self.resolve_causal_links();
    }

    /// Finalizes the graph at the current [`SessionClock::elapsed_ms`].
    pub fn finalize(&mut self) {
        let now = self.clock.elapsed_ms();
        self.finalize_at(now);
    }

    /// Resolves `caused_by`, `causal_edge`, and `causal_confidence` across all nodes in `self.nodes`.
    pub fn resolve_causal_links(&mut self) {
        let len = self.nodes.len();
        for idx in 0..len {
            let link = self.infer_parent_for(idx);
            if let Some((parent_seq, edge, confidence)) = link {
                let node = &mut self.nodes[idx];
                node.caused_by = Some(parent_seq);
                node.causal_edge = Some(edge);
                node.causal_confidence = confidence;
            } else {
                let node = &mut self.nodes[idx];
                node.caused_by = None;
                node.causal_edge = None;
                node.causal_confidence = 0.0;
            }
        }
    }

    /// Computes quantitative frame, input, error, dwell, and W3C CLS metrics for this graph.
    #[must_use]
    pub fn metrics(&self) -> GraphMetrics {
        let mut m = GraphMetrics {
            duration_ms: self.last_t_ms,
            total_events: self.nodes.len(),
            evicted_pointer_moves: self.evicted_pointer_moves,
            ..Default::default()
        };

        let mut active_dts: Vec<f32> = Vec::new();
        for node in &self.nodes {
            match &node.kind {
                WatchEventKind::PointerClick { .. } => m.click_count += 1,
                WatchEventKind::KeyPress { .. } => m.key_press_count += 1,
                WatchEventKind::Scroll { .. } => m.scroll_count += 1,
                WatchEventKind::NetworkRequest { status, .. } => {
                    m.network_request_count += 1;
                    if status.is_some_and(|s| s >= 400) {
                        m.network_error_count += 1;
                    }
                }
                WatchEventKind::NetworkError { .. } => {
                    m.network_request_count += 1;
                    m.network_error_count += 1;
                }
                WatchEventKind::ConsoleLog { level, .. } | WatchEventKind::AppLog { level, .. } => {
                    if is_error_level(level) {
                        m.error_log_count += 1;
                    }
                }
                WatchEventKind::DomMutation { .. } => m.dom_mutation_count += 1,
                WatchEventKind::StateDiff { .. } => m.state_diff_count += 1,
                WatchEventKind::FrameTiming { dt_ms } => {
                    if node.meta.is_idle_frame {
                        m.idle_frame_count += 1;
                    } else if dt_ms.is_finite() && *dt_ms > 0.0 {
                        active_dts.push(*dt_ms);
                    }
                }
                WatchEventKind::Keyframe { .. } => m.keyframe_count += 1,
                WatchEventKind::VoiceTranscript { .. } => m.voice_segment_count += 1,
                _ => {}
            }
        }

        if !active_dts.is_empty() {
            active_dts.sort_by(f32::total_cmp);
            m.active_frame_count = active_dts.len();
            m.p50_active_frame_ms = percentile(&active_dts, 0.50);
            m.p95_active_frame_ms = percentile(&active_dts, 0.95);
            m.max_active_frame_ms = *active_dts.last().unwrap_or(&0.0);
        }

        m.max_dwell_ms = self
            .dwell_spans
            .iter()
            .map(DwellSpan::dwell_ms)
            .max()
            .unwrap_or(0);

        if let Some(win) = crate::anomalies::compute_max_cls_session_window(&self.nodes) {
            m.max_cls_session_window = win.score;
        }

        m
    }

    /// Formats a bounded salience-weighted timeline digest strictly `<= max_chars` that preserves
    /// errors, causal chains, voice narration, and the session tail instead of FIFO-dropping bugs.
    #[must_use]
    pub fn render_salient_digest(
        &self,
        anomalies: &[crate::anomalies::CausalAnomaly],
        max_chars: usize,
    ) -> String {
        if max_chars == 0 {
            return String::new();
        }
        let metrics = self.metrics();
        let mut header = format!(
            "Session: {} | Surface: {} | Target: {} | Viewport: {:.0}x{:.0}@{:.1}x | Duration: {:.2}s\n\
             Metrics: clicks={} keys={} net={} (err={}) errs={} dom={} state={} active_p95={:.1}ms cls_win={:.3} max_dwell={}ms kfs={} voice={}\n",
            self.session_id,
            self.surface.as_str(),
            self.target,
            self.viewport_w,
            self.viewport_h,
            self.scale_factor,
            self.last_t_ms as f64 / 1000.0,
            metrics.click_count,
            metrics.key_press_count,
            metrics.network_request_count,
            metrics.network_error_count,
            metrics.error_log_count,
            metrics.dom_mutation_count,
            metrics.state_diff_count,
            metrics.p95_active_frame_ms,
            metrics.max_cls_session_window,
            metrics.max_dwell_ms,
            metrics.keyframe_count,
            metrics.voice_segment_count,
        );

        if !anomalies.is_empty() {
            header.push_str("\nAnomalies:\n");
            for a in anomalies.iter().take(12) {
                let clean_summary = truncate_chars(&redact_sensitive_telemetry(&a.summary), 200);
                header.push_str(&format!(
                    "- [+{:.2}s][{}] {}: {}\n",
                    a.t_ms as f64 / 1000.0,
                    a.severity.as_str(),
                    a.kind.label(),
                    clean_summary
                ));
            }
        }

        // Collect salience-ranked event indices, then re-sort chronologically for readable replay.
        let mut anomaly_seqs: std::collections::BTreeSet<u64> = std::collections::BTreeSet::new();
        for a in anomalies {
            for &s in &a.evidence_seqs {
                anomaly_seqs.insert(s);
            }
            if let Some(c) = a.caused_by {
                anomaly_seqs.insert(c);
            }
        }

        let mut scored: Vec<(u32, usize, String)> = self
            .nodes
            .iter()
            .enumerate()
            .filter(|(_, n)| !matches!(n.kind, WatchEventKind::PointerMove { .. }))
            .map(|(idx, n)| {
                let mut score = node_salience(n, &anomaly_seqs);
                // Preserve tail context where bugs & user wrap-up occur.
                if idx + 8 >= self.nodes.len() {
                    score = score.saturating_add(25);
                }
                (score, idx, format_causal_line(n))
            })
            .collect();

        // Pick highest-salience lines that fit within remaining budget.
        scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        header.push_str("\nSalient Causal Timeline:\n");
        let header_chars = header.chars().count();
        let remaining_budget = max_chars.saturating_sub(header_chars.saturating_add(64));
        let mut chosen: Vec<(usize, String)> = Vec::new();
        let mut used_chars = 0usize;
        let mut omitted = 0usize;

        for (_, idx, line) in scored {
            let line_chars = line.chars().count() + 1;
            if used_chars + line_chars <= remaining_budget {
                used_chars += line_chars;
                chosen.push((idx, line));
            } else {
                omitted += 1;
            }
        }
        chosen.sort_by_key(|(idx, _)| *idx);

        let mut out = header;
        for (_, line) in chosen {
            out.push_str(&line);
            out.push('\n');
        }
        if omitted > 0 {
            out.push_str(&format!("... ({omitted} lower-salience events omitted)\n"));
        }
        truncate_chars(&out, max_chars)
    }

    fn update_dwell_on_move(
        &mut self,
        seq: u64,
        t_ms: u64,
        x: f32,
        y: f32,
        target: Option<String>,
    ) {
        let radius = self.dwell_radius_px * self.scale_factor.max(1.0);
        if let Some(mut active) = self.active_dwell.take() {
            let dist = ((x - active.x).powi(2) + (y - active.y).powi(2)).sqrt();
            if dist <= radius {
                active.last_t_ms = active.last_t_ms.max(t_ms);
                if active.target.is_none() {
                    active.target = target;
                }
                self.active_dwell = Some(active);
                return;
            }
            // Pointer actually left the dwell zone — emit true continuous dwell duration.
            let span_end = t_ms.max(active.last_t_ms);
            if span_end.saturating_sub(active.start_ms) >= MIN_RECORDED_DWELL_MS {
                self.push_dwell_span(DwellSpan {
                    anchor_seq: active.anchor_seq,
                    start_ms: active.start_ms,
                    end_ms: span_end,
                    x: active.x,
                    y: active.y,
                    target: active.target,
                    followed_by_click_seq: None,
                });
            }
        }
        self.active_dwell = Some(ActiveDwell {
            anchor_seq: seq,
            start_ms: t_ms,
            last_t_ms: t_ms,
            x,
            y,
            target,
        });
    }

    fn close_dwell_on_click(
        &mut self,
        click_seq: u64,
        t_ms: u64,
        x: f32,
        y: f32,
        target: Option<String>,
    ) {
        if let Some(active) = self.active_dwell.take() {
            let span_end = t_ms.max(active.last_t_ms);
            let radius = self.dwell_radius_px * self.scale_factor.max(1.0) * 2.0;
            let dist = ((x - active.x).powi(2) + (y - active.y).powi(2)).sqrt();
            let followed_by = (dist <= radius).then_some(click_seq);
            if span_end.saturating_sub(active.start_ms) >= MIN_RECORDED_DWELL_MS {
                self.push_dwell_span(DwellSpan {
                    anchor_seq: active.anchor_seq,
                    start_ms: active.start_ms,
                    end_ms: span_end,
                    x: active.x,
                    y: active.y,
                    target: active.target.or(target),
                    followed_by_click_seq: followed_by,
                });
            }
        }
    }

    fn push_dwell_span(&mut self, span: DwellSpan) {
        if self.dwell_spans.len() >= MAX_DWELL_SPANS {
            let drop_count = (MAX_DWELL_SPANS / 4).max(1);
            self.dwell_spans.drain(..drop_count);
        }
        self.dwell_spans.push(span);
    }

    fn enforce_capacity(&mut self) {
        if self.nodes.len() < self.max_events {
            return;
        }
        // Amortized O(1) batch eviction: drop up to max_events/8 oldest PointerMove nodes
        // in one single-pass retain, falling back to oldest FIFO batch if no PointerMoves remain.
        let batch = (self.max_events / 8).max(1);
        let mut to_drop = batch;
        let mut dropped_moves = 0usize;
        self.nodes.retain(|n| {
            if to_drop > 0 && matches!(n.kind, WatchEventKind::PointerMove { .. }) {
                to_drop -= 1;
                dropped_moves += 1;
                false
            } else {
                true
            }
        });
        if dropped_moves > 0 {
            self.evicted_pointer_moves = self.evicted_pointer_moves.saturating_add(dropped_moves);
            return;
        }
        let fifo_drop = batch.min(self.nodes.len());
        if fifo_drop > 0 {
            self.nodes.drain(..fifo_drop);
        }
    }

    fn infer_parent_for(&self, idx: usize) -> Option<(u64, CausalEdgeKind, f32)> {
        let node = &self.nodes[idx];
        let prev = &self.nodes[..idx];

        match &node.kind {
            WatchEventKind::NetworkRequest { .. } | WatchEventKind::NetworkError { .. } => {
                // Link via request initiation (`start_ms`), NEVER response completion!
                find_recent_discrete_action(prev, node.start_ms, 1_000)
                    .map(|(seq, dt)| (seq, CausalEdgeKind::TriggeredNetwork, decay_conf(dt, 1_000)))
            }
            WatchEventKind::DomMutation { .. }
            | WatchEventKind::StateDiff { .. }
            | WatchEventKind::RouteChange { .. } => {
                if let Some((seq, dt)) = find_recent_discrete_action(prev, node.start_ms, 600) {
                    return Some((seq, CausalEdgeKind::TriggeredEffect, decay_conf(dt, 600)));
                }
                // Check if a network request completed immediately before this UI/state change.
                prev.iter()
                    .rev()
                    .find(|p| {
                        matches!(p.kind, WatchEventKind::NetworkRequest { .. })
                            && node.start_ms >= p.end_ms
                            && node.start_ms.saturating_sub(p.end_ms) <= 250
                    })
                    .map(|p| {
                        let dt = node.start_ms.saturating_sub(p.end_ms);
                        (p.seq, CausalEdgeKind::TriggeredEffect, decay_conf(dt, 250))
                    })
            }
            WatchEventKind::ConsoleLog { level, .. } | WatchEventKind::AppLog { level, .. }
                if is_error_level(level) =>
            {
                // Prefer a failing network call that just completed; otherwise a discrete user action.
                if let Some(net) = prev.iter().rev().find(|p| {
                    is_failing_network(p)
                        && node.start_ms >= p.end_ms
                        && node.start_ms.saturating_sub(p.end_ms) <= 500
                }) {
                    let dt = node.start_ms.saturating_sub(net.end_ms);
                    return Some((net.seq, CausalEdgeKind::TriggeredError, decay_conf(dt, 500)));
                }
                find_recent_discrete_action(prev, node.start_ms, 1_200)
                    .map(|(seq, dt)| (seq, CausalEdgeKind::TriggeredError, decay_conf(dt, 1_200)))
            }
            WatchEventKind::FrameTiming { dt_ms } if !node.meta.is_idle_frame => {
                let budget = 1000.0 / self.refresh_hz.max(15.0);
                if *dt_ms >= (budget * 2.0).max(33.3) {
                    find_recent_discrete_action(prev, node.start_ms, 1_000).map(|(seq, dt)| {
                        (seq, CausalEdgeKind::TriggeredJank, decay_conf(dt, 1_000))
                    })
                } else {
                    None
                }
            }
            WatchEventKind::Custom { name, payload }
                if name.eq_ignore_ascii_case("long_task")
                    && long_task_duration_ms(payload).is_some_and(|d| d >= 100.0) =>
            {
                find_recent_discrete_action(prev, node.start_ms, 1_000)
                    .map(|(seq, dt)| (seq, CausalEdgeKind::TriggeredJank, decay_conf(dt, 1_000)))
            }
            WatchEventKind::VoiceTranscript { .. } => prev
                .iter()
                .rev()
                .find(|p| {
                    (p.is_discrete_user_action()
                        || matches!(p.kind, WatchEventKind::RegionHighlight { .. }))
                        && node.start_ms.abs_diff(p.start_ms) <= 1_500
                })
                .map(|p| {
                    let dt = node.start_ms.abs_diff(p.start_ms);
                    (
                        p.seq,
                        CausalEdgeKind::VoiceAnnotation,
                        decay_conf(dt, 1_500),
                    )
                }),
            WatchEventKind::Keyframe { .. } => {
                find_recent_discrete_action(prev, node.start_ms, 800)
                    .map(|(seq, dt)| (seq, CausalEdgeKind::VisualEvidence, decay_conf(dt, 800)))
            }
            _ => None,
        }
    }
}

pub(crate) fn is_error_level(level: &str) -> bool {
    let lc = level.trim().to_ascii_lowercase();
    matches!(
        lc.as_str(),
        "error" | "err" | "exception" | "fatal" | "critical"
    )
}

pub(crate) fn is_failing_network(node: &CausalNode) -> bool {
    match &node.kind {
        WatchEventKind::NetworkError { .. } => true,
        WatchEventKind::NetworkRequest {
            status: Some(s), ..
        } => *s >= 400,
        _ => false,
    }
}

pub(crate) fn long_task_duration_ms(payload: &Value) -> Option<f32> {
    payload
        .get("durationMs")
        .or_else(|| payload.get("duration_ms"))
        .and_then(Value::as_f64)
        .map(|v| v as f32)
}

fn find_recent_discrete_action(
    prev: &[CausalNode],
    child_start_ms: u64,
    window_ms: u64,
) -> Option<(u64, u64)> {
    prev.iter()
        .rev()
        .find(|p| {
            p.is_discrete_user_action()
                && child_start_ms >= p.start_ms
                && child_start_ms.saturating_sub(p.start_ms) <= window_ms
        })
        .map(|p| (p.seq, child_start_ms.saturating_sub(p.start_ms)))
}

fn decay_conf(delta_ms: u64, window_ms: u64) -> f32 {
    if window_ms == 0 {
        return 1.0;
    }
    let ratio = (delta_ms as f32 / window_ms as f32).clamp(0.0, 1.0);
    (1.0 - 0.5 * ratio).clamp(0.5, 1.0)
}

fn infer_span(t_ms: u64, kind: &WatchEventKind, audio_offset_ms: i64) -> (u64, u64) {
    match kind {
        WatchEventKind::NetworkRequest {
            duration_ms: Some(dur),
            ..
        } => (t_ms.saturating_sub(*dur), t_ms),
        WatchEventKind::VoiceTranscript {
            start_ms, end_ms, ..
        } => {
            let s = apply_signed_offset(*start_ms, audio_offset_ms);
            let e = apply_signed_offset(*end_ms, audio_offset_ms).max(s);
            (s, e)
        }
        WatchEventKind::FrameTiming { dt_ms } if dt_ms.is_finite() && *dt_ms > 0.0 => {
            let dur = dt_ms.round() as u64;
            (t_ms.saturating_sub(dur), t_ms)
        }
        WatchEventKind::Custom { name, payload } if name.eq_ignore_ascii_case("long_task") => {
            let dur = long_task_duration_ms(payload)
                .filter(|d| d.is_finite() && *d > 0.0)
                .map_or(0, |d| d.round() as u64);
            (t_ms.saturating_sub(dur), t_ms)
        }
        _ => (t_ms, t_ms),
    }
}

fn apply_signed_offset(ts: u64, offset_ms: i64) -> u64 {
    if offset_ms >= 0 {
        ts.saturating_add(offset_ms as u64)
    } else {
        ts.saturating_sub(offset_ms.unsigned_abs())
    }
}

fn percentile(sorted: &[f32], p: f32) -> f32 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() - 1) as f32 * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn node_salience(node: &CausalNode, anomaly_seqs: &std::collections::BTreeSet<u64>) -> u32 {
    let mut score: u32 = if anomaly_seqs.contains(&node.seq) {
        100
    } else {
        0
    };
    score += match &node.kind {
        WatchEventKind::NetworkError { .. } => 90,
        WatchEventKind::NetworkRequest {
            status: Some(s), ..
        } if *s >= 400 => 90,
        WatchEventKind::ConsoleLog { level, .. } | WatchEventKind::AppLog { level, .. }
            if is_error_level(level) =>
        {
            85
        }
        WatchEventKind::RegionHighlight { .. } => 80,
        WatchEventKind::VoiceTranscript { .. } => 75,
        WatchEventKind::PointerClick { .. } => 65,
        WatchEventKind::RouteChange { .. } => 60,
        WatchEventKind::NetworkRequest { .. } => 55,
        WatchEventKind::LayoutShift { .. } => 50,
        WatchEventKind::StateDiff { .. } => 45,
        WatchEventKind::KeyPress { .. } => 40,
        WatchEventKind::DomMutation { .. } => 35,
        WatchEventKind::Keyframe { .. } => 30,
        WatchEventKind::FrameTiming { .. } => 25,
        WatchEventKind::ConsoleLog { .. } | WatchEventKind::AppLog { .. } => 20,
        WatchEventKind::Scroll { .. } => 10,
        WatchEventKind::PointerMove { .. } => 1,
        WatchEventKind::Custom { .. } => 30,
    };
    score
}

fn format_causal_line(node: &CausalNode) -> String {
    let parent = node
        .caused_by
        .map(|p| format!(" <- #{p}"))
        .unwrap_or_default();
    let ts = format!(
        "[+{:.2}s #{:>3}{parent}]",
        node.start_ms as f64 / 1000.0,
        node.seq
    );
    match &node.kind {
        WatchEventKind::PointerClick {
            x,
            y,
            button,
            target,
        } => format!(
            "{ts} CLICK {button} @ ({x:.0},{y:.0}) {}",
            target.as_deref().unwrap_or("")
        ),
        WatchEventKind::KeyPress {
            key,
            modifiers,
            redacted,
        } => {
            let k = if *redacted {
                "[REDACTED]"
            } else {
                key.as_str()
            };
            if modifiers.is_empty() {
                format!("{ts} KEY {k}")
            } else {
                format!("{ts} KEY {}+{k}", modifiers.join("+"))
            }
        }
        WatchEventKind::NetworkRequest {
            method,
            url,
            status,
            duration_ms,
        } => format!(
            "{ts} NET {method} {} -> {} ({}ms)",
            truncate_chars(&redact_sensitive_telemetry(url), 160),
            status.map_or_else(|| "pending".to_owned(), |s| s.to_string()),
            duration_ms.unwrap_or(node.duration_ms())
        ),
        WatchEventKind::NetworkError {
            method,
            url,
            message,
        } => format!(
            "{ts} NET_ERR {method} {}: {}",
            truncate_chars(&redact_sensitive_telemetry(url), 160),
            truncate_chars(&redact_sensitive_telemetry(message), 100)
        ),
        WatchEventKind::ConsoleLog { level, message } => {
            format!(
                "{ts} CONSOLE [{level}] {}",
                truncate_chars(&redact_sensitive_telemetry(message), 120)
            )
        }
        WatchEventKind::AppLog {
            level,
            source,
            message,
        } => format!(
            "{ts} LOG [{level}] {source}: {}",
            truncate_chars(&redact_sensitive_telemetry(message), 120)
        ),
        WatchEventKind::DomMutation {
            summary,
            node_count,
        } => format!(
            "{ts} DOM (n={node_count}) {}",
            truncate_chars(&redact_sensitive_telemetry(summary), 100)
        ),
        WatchEventKind::StateDiff { path, .. } => {
            format!("{ts} STATE {}", truncate_chars(path, 120))
        }
        WatchEventKind::RouteChange { from, to } => format!(
            "{ts} ROUTE {} -> {}",
            truncate_chars(&redact_sensitive_telemetry(from), 120),
            truncate_chars(&redact_sensitive_telemetry(to), 120)
        ),
        WatchEventKind::FrameTiming { dt_ms } => format!(
            "{ts} FRAME {dt_ms:.1}ms{}",
            if node.meta.is_idle_frame {
                " (idle)"
            } else {
                ""
            }
        ),
        WatchEventKind::LayoutShift { score, selector } => {
            format!("{ts} CLS +{score:.3} {}", selector.as_deref().unwrap_or(""))
        }
        WatchEventKind::Keyframe {
            label, png_path, ..
        } => format!(
            "{ts} KEYFRAME {} ({})",
            truncate_chars(label, 80),
            png_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("frame.png")
        ),
        WatchEventKind::RegionHighlight {
            x_pt,
            y_pt,
            width_pt,
            height_pt,
            note,
            ..
        } => format!(
            "{ts} BOX {width_pt:.0}x{height_pt:.0}@({x_pt:.0},{y_pt:.0}) {}",
            truncate_chars(
                &redact_sensitive_telemetry(note.as_deref().unwrap_or("")),
                120
            )
        ),
        WatchEventKind::VoiceTranscript {
            start_ms,
            end_ms,
            text,
            ..
        } => format!(
            "{ts} VOICE [{:.1}s..{:.1}s] \"{}\"",
            *start_ms as f64 / 1000.0,
            *end_ms as f64 / 1000.0,
            truncate_chars(&redact_sensitive_telemetry(text), 140)
        ),
        WatchEventKind::Scroll { dx, dy } => format!("{ts} SCROLL ({dx:.1},{dy:.1})"),
        WatchEventKind::PointerMove { x, y } => format!("{ts} MOVE ({x:.0},{y:.0})"),
        WatchEventKind::Custom { name, .. } => format!("{ts} CUSTOM {name}"),
    }
}

pub(crate) fn truncate_chars(input: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(input.len().min(max_chars));
    let mut count = 0usize;
    for ch in input.chars() {
        if count >= max_chars {
            break;
        }
        if ch == '\n' || ch == '\t' || !ch.is_control() {
            out.push(ch);
            count += 1;
        }
    }
    out
}

/// Redacts URL query-parameter secrets, `Bearer` credentials, and well-known API/secret token
/// prefixes from telemetry text before embedding into LLM prompt digests.
#[must_use]
pub fn redact_sensitive_telemetry(input: &str) -> String {
    let step1 = redact_query_secrets(input);
    let step2 = redact_bearer_tokens(&step1);
    redact_known_secret_prefixes(&step2)
}

fn redact_query_secrets(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'?' {
            // Scan query string up to whitespace, quote, fragment, or closing delimiter.
            let q_start = i + 1;
            let mut q_end = q_start;
            while q_end < bytes.len()
                && !matches!(
                    bytes[q_end],
                    b' ' | b'\t' | b'\n' | b'\r' | b'"' | b'\'' | b')' | b']' | b'>' | b'#'
                )
            {
                q_end += 1;
            }
            if q_end > q_start {
                out.push('?');
                let query = &input[q_start..q_end];
                for (idx, pair) in query.split('&').enumerate() {
                    if idx > 0 {
                        out.push('&');
                    }
                    if let Some((k, _v)) = pair.split_once('=') {
                        if is_sensitive_query_key(k) {
                            out.push_str(k);
                            out.push_str("=[REDACTED]");
                        } else {
                            out.push_str(pair);
                        }
                    } else {
                        out.push_str(pair);
                    }
                }
                i = q_end;
                continue;
            }
        }
        let Some(ch) = input[i..].chars().next() else {
            break;
        };
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn is_sensitive_query_key(key: &str) -> bool {
    let lc = key.trim().to_ascii_lowercase();
    matches!(
        lc.as_str(),
        "token"
            | "access_token"
            | "refresh_token"
            | "id_token"
            | "auth"
            | "authorization"
            | "api_key"
            | "apikey"
            | "key"
            | "secret"
            | "client_secret"
            | "password"
            | "passwd"
            | "pwd"
            | "sig"
            | "signature"
            | "jwt"
            | "session"
            | "session_id"
            | "cookie"
            | "code"
            | "credential"
            | "bearer"
    ) || lc.ends_with("_token")
        || lc.ends_with("_secret")
        || lc.ends_with("_key")
        || lc.contains("password")
}

fn redact_bearer_tokens(input: &str) -> String {
    let lower = input.to_ascii_lowercase();
    let bytes = input.as_bytes();
    let lower_bytes = lower.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if i + 7 <= lower_bytes.len()
            && &lower_bytes[i..i + 7] == b"bearer "
            && (i == 0 || !lower_bytes[i - 1].is_ascii_alphanumeric())
        {
            out.push_str(&input[i..i + 7]);
            let mut j = i + 7;
            while j < bytes.len() && bytes[j] == b' ' {
                out.push(' ');
                j += 1;
            }
            let tok_start = j;
            while j < bytes.len()
                && !matches!(
                    bytes[j],
                    b' ' | b'\t' | b'\n' | b'\r' | b'"' | b'\'' | b',' | b';' | b')' | b']' | b'}'
                )
            {
                j += 1;
            }
            if j > tok_start {
                out.push_str("[REDACTED]");
                i = j;
                continue;
            }
            i = tok_start;
            continue;
        }
        let Some(ch) = input[i..].chars().next() else {
            break;
        };
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn redact_known_secret_prefixes(input: &str) -> String {
    const PREFIXES: &[&str] = &[
        "github_pat_",
        "ghp_",
        "gho_",
        "sk_live_",
        "sk_test_",
        "xoxb-",
        "xoxp-",
        "AIza",
        "AKIA",
        "sk-",
    ];
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let left_boundary =
            i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
        let mut matched = None;
        if left_boundary {
            for &pfx in PREFIXES {
                if input[i..].starts_with(pfx) {
                    let rest_start = i + pfx.len();
                    let mut j = rest_start;
                    while j < bytes.len()
                        && (bytes[j].is_ascii_alphanumeric() || matches!(bytes[j], b'_' | b'-'))
                    {
                        j += 1;
                    }
                    if j - rest_start >= 12 {
                        matched = Some((pfx, j));
                        break;
                    }
                }
            }
        }
        if let Some((_pfx, end)) = matched {
            out.push_str("[REDACTED_SECRET]");
            i = end;
            continue;
        }
        let Some(ch) = input[i..].chars().next() else {
            break;
        };
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}
