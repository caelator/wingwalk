use crate::Result;
#[cfg(feature = "egui")]
use crate::config::WatchConfig;
use crate::repair::now_ms;
use crate::sandbox::sanitize_text;
use crate::subject::{AppEvent, WatchAttachment};
use crate::vision::VisualAttachment;
use crate::voice::{SpeechSpan, VoiceCaptureResult, VoiceSegment};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static SESSION_NONCE: AtomicU64 = AtomicU64::new(1);

/// Single field mutation extracted by [`compute_json_diff`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StateFieldChange {
    pub path: String,
    /// `"added"`, `"removed"`, or `"changed"`.
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
}

/// One chronologically ordered event recorded during a **Watch Me** session.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WatchEvent {
    pub seq: u64,
    pub t_ms: u64,
    #[serde(flatten)]
    pub kind: WatchEventKind,
}

/// Typed user action, system response, performance metric, or voice narration event.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(
    tag = "type",
    rename_all = "snake_case",
    rename_all_fields = "camelCase"
)]
pub enum WatchEventKind {
    SessionStart {
        surface: String,
        viewport_w: f32,
        viewport_h: f32,
        scale_factor: f32,
        target: String,
    },
    PointerClick {
        x: f32,
        y: f32,
        button: String,
        #[serde(default)]
        modifiers: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_text: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_selector: Option<String>,
        #[serde(default)]
        double_click: bool,
    },
    PointerDrag {
        x0: f32,
        y0: f32,
        x1: f32,
        y1: f32,
        distance_px: f32,
        duration_ms: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_text: Option<String>,
    },
    PointerPath {
        /// Downsampled `[t_ms, x, y]` points.
        samples: Vec<[f32; 3]>,
        total_distance_px: f32,
        avg_velocity_px_s: f32,
        max_velocity_px_s: f32,
    },
    PointerDwell {
        x: f32,
        y: f32,
        dwell_ms: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_text: Option<String>,
    },
    Scroll {
        dx: f32,
        dy: f32,
        x: f32,
        y: f32,
    },
    KeyPress {
        key: String,
        #[serde(default)]
        modifiers: Vec<String>,
        #[serde(default)]
        repeat: bool,
    },
    TextInput {
        text: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_hint: Option<String>,
    },
    FocusChange {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        from: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        to: Option<String>,
    },
    ViewportResize {
        width: f32,
        height: f32,
        scale_factor: f32,
    },
    FrameSpike {
        dt_ms: f32,
        fps: f32,
        severity: String,
    },
    StateDiff {
        changes: Vec<StateFieldChange>,
    },
    UiTextDiff {
        #[serde(default)]
        added: Vec<String>,
        #[serde(default)]
        removed: Vec<String>,
    },
    AppLog {
        level: String,
        source: String,
        message: String,
    },
    NetworkCall {
        method: String,
        url: String,
        status: u16,
        duration_ms: u64,
        ok: bool,
        #[serde(default)]
        req_bytes: usize,
        #[serde(default)]
        resp_bytes: usize,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error_snippet: Option<String>,
    },
    DomMutation {
        added_nodes: u32,
        removed_nodes: u32,
        attr_changes: u32,
        text_changes: u32,
        summary: String,
    },
    LayoutShift {
        value: f32,
        #[serde(default)]
        sources: Vec<String>,
    },
    LongTask {
        duration_ms: f32,
        name: String,
    },
    RouteChange {
        from: String,
        to: String,
    },
    Keyframe {
        label: String,
        png_path: PathBuf,
        width_px: u32,
        height_px: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        changed_ratio_pct: Option<f32>,
    },
    RegionHighlight {
        x: f32,
        y: f32,
        width: f32,
        height: f32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        crop_png_path: Option<PathBuf>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        annotated_full_png_path: Option<PathBuf>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        region_summary: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_selector: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_text: Option<String>,
    },
    VoiceTranscript {
        start_ms: u64,
        end_ms: u64,
        text: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        confidence: Option<f32>,
        #[serde(default = "default_true")]
        is_final: bool,
    },
    VoiceActivity {
        start_ms: u64,
        end_ms: u64,
        peak_db: f32,
    },
}

const fn default_true() -> bool {
    true
}

impl WatchEventKind {
    /// Returns true if this event represents a direct user input action.
    #[must_use]
    pub const fn is_user_action(&self) -> bool {
        matches!(
            self,
            Self::PointerClick { .. }
                | Self::PointerDrag { .. }
                | Self::KeyPress { .. }
                | Self::TextInput { .. }
                | Self::Scroll { .. }
        )
    }

    /// Returns true if this event represents an observed system/UI response.
    #[must_use]
    pub const fn is_system_response(&self) -> bool {
        matches!(
            self,
            Self::StateDiff { .. }
                | Self::UiTextDiff { .. }
                | Self::AppLog { .. }
                | Self::NetworkCall { .. }
                | Self::DomMutation { .. }
                | Self::LayoutShift { .. }
                | Self::LongTask { .. }
                | Self::RouteChange { .. }
                | Self::FrameSpike { .. }
        )
    }
}

/// Categorized causal or UX anomaly detected from a [`WatchSession`] timeline.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnomalyKind {
    DeadClick,
    RageClick,
    ActionTriggeredError,
    SlowResponseJank,
    HesitationHotspot,
    LayoutInstability,
}

impl AnomalyKind {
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

/// Single detected anomaly linked back to the exact [`WatchEvent::seq`] IDs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DetectedAnomaly {
    pub kind: AnomalyKind,
    pub t_ms: u64,
    /// `"info"`, `"warn"`, or `"critical"`.
    pub severity: String,
    pub summary: String,
    #[serde(default)]
    pub related_event_seqs: Vec<u64>,
}

/// Aggregated quantitative telemetry across a completed **Watch Me** session.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WatchMetricsSummary {
    pub duration_ms: u64,
    pub total_events: usize,
    pub total_frames: usize,
    pub p50_frame_ms: f32,
    pub p95_frame_ms: f32,
    pub p99_frame_ms: f32,
    pub max_frame_ms: f32,
    pub avg_fps: f32,
    pub jank_frame_count: usize,
    pub freeze_frame_count: usize,
    pub pointer_distance_px: f32,
    pub avg_pointer_velocity_px_s: f32,
    pub max_pointer_velocity_px_s: f32,
    pub hesitation_count: usize,
    pub click_count: usize,
    pub drag_count: usize,
    pub key_press_count: usize,
    pub text_input_count: usize,
    pub scroll_count: usize,
    pub state_diff_count: usize,
    pub ui_text_diff_count: usize,
    pub app_log_count: usize,
    pub error_log_count: usize,
    pub network_call_count: usize,
    pub network_error_count: usize,
    pub dom_mutation_count: usize,
    pub cumulative_layout_shift: f32,
    pub long_task_count: usize,
    pub keyframe_count: usize,
    #[serde(default)]
    pub region_highlight_count: usize,
    pub voice_segment_count: usize,
    pub voice_activity_count: usize,
    pub speech_duration_ms: u64,
}

/// Finalized **Watch Me** bundle persisted to disk and fed into the AI council.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WatchBundle {
    pub session_id: String,
    pub surface: String,
    pub target: String,
    pub viewport_w: f32,
    pub viewport_h: f32,
    pub scale_factor: f32,
    pub duration_ms: u64,
    pub user_note: String,
    pub full_transcript: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stt_engine: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stt_warning: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audio_wav_path: Option<PathBuf>,
    #[serde(default)]
    pub keyframe_paths: Vec<PathBuf>,
    #[serde(default)]
    pub visual_captures: Vec<VisualAttachment>,
    pub metrics: WatchMetricsSummary,
    #[serde(default)]
    pub anomalies: Vec<DetectedAnomaly>,
    #[serde(default)]
    pub events: Vec<WatchEvent>,
}

/// Computes a bounded recursive diff between two JSON snapshots (`before` -> `after`).
#[must_use]
pub fn compute_json_diff(
    before: &Value,
    after: &Value,
    max_changes: usize,
) -> Vec<StateFieldChange> {
    let mut out = Vec::new();
    diff_json_inner("", before, after, max_changes.max(1), &mut out);
    out
}

fn diff_json_inner(
    prefix: &str,
    before: &Value,
    after: &Value,
    max_changes: usize,
    out: &mut Vec<StateFieldChange>,
) {
    if out.len() >= max_changes || before == after {
        return;
    }

    match (before, after) {
        (Value::Object(b_map), Value::Object(a_map)) => {
            for (k, bv) in b_map {
                if out.len() >= max_changes {
                    return;
                }
                let path = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                match a_map.get(k) {
                    None => out.push(StateFieldChange {
                        path,
                        kind: "removed".to_owned(),
                        before: Some(short_json(bv)),
                        after: None,
                    }),
                    Some(av) => diff_json_inner(&path, bv, av, max_changes, out),
                }
            }
            for (k, av) in a_map {
                if out.len() >= max_changes {
                    return;
                }
                if !b_map.contains_key(k) {
                    let path = if prefix.is_empty() {
                        k.clone()
                    } else {
                        format!("{prefix}.{k}")
                    };
                    out.push(StateFieldChange {
                        path,
                        kind: "added".to_owned(),
                        before: None,
                        after: Some(short_json(av)),
                    });
                }
            }
        }
        (Value::Array(b_arr), Value::Array(a_arr)) => {
            if b_arr.len() != a_arr.len() && b_arr.len().max(a_arr.len()) > 12 {
                let path = if prefix.is_empty() {
                    "$".to_owned()
                } else {
                    prefix.to_owned()
                };
                out.push(StateFieldChange {
                    path,
                    kind: "changed".to_owned(),
                    before: Some(format!("[len={}]", b_arr.len())),
                    after: Some(format!("[len={}]", a_arr.len())),
                });
                return;
            }
            let shared = b_arr.len().min(a_arr.len());
            for idx in 0..shared {
                if out.len() >= max_changes {
                    return;
                }
                let path = format!("{prefix}[{idx}]");
                diff_json_inner(&path, &b_arr[idx], &a_arr[idx], max_changes, out);
            }
            for (idx, item) in b_arr.iter().enumerate().skip(shared) {
                if out.len() >= max_changes {
                    return;
                }
                out.push(StateFieldChange {
                    path: format!("{prefix}[{idx}]"),
                    kind: "removed".to_owned(),
                    before: Some(short_json(item)),
                    after: None,
                });
            }
            for (idx, item) in a_arr.iter().enumerate().skip(shared) {
                if out.len() >= max_changes {
                    return;
                }
                out.push(StateFieldChange {
                    path: format!("{prefix}[{idx}]"),
                    kind: "added".to_owned(),
                    before: None,
                    after: Some(short_json(item)),
                });
            }
        }
        _ => {
            let path = if prefix.is_empty() {
                "$".to_owned()
            } else {
                prefix.to_owned()
            };
            out.push(StateFieldChange {
                path,
                kind: "changed".to_owned(),
                before: Some(short_json(before)),
                after: Some(short_json(after)),
            });
        }
    }
}

fn short_json(val: &Value) -> String {
    let s = match val {
        Value::String(st) => st.clone(),
        other => other.to_string(),
    };
    sanitize_text(&s, 120)
}

/// Computes percentage of pixels (`0.0..=100.0`) whose RGB channels shifted by more than `18`
/// between two equal-sized RGBA8 buffers.
#[must_use]
pub fn compute_rgba_change_ratio(before: &[u8], after: &[u8]) -> Option<f32> {
    if before.len() != after.len() || before.len() < 4 || !before.len().is_multiple_of(4) {
        return None;
    }
    let total = (before.len() / 4) as u64;
    let mut changed = 0_u64;
    for (bp, ap) in before.chunks_exact(4).zip(after.chunks_exact(4)) {
        let diff = bp[0].abs_diff(ap[0]) as u16
            + bp[1].abs_diff(ap[1]) as u16
            + bp[2].abs_diff(ap[2]) as u16;
        if diff > 18 {
            changed += 1;
        }
    }
    Some((changed as f32 / total as f32) * 100.0)
}

/// Live mutable **Watch Me** session accumulator.
#[derive(Clone, Debug)]
pub struct WatchSession {
    session_id: String,
    surface: String,
    target: String,
    viewport_w: f32,
    viewport_h: f32,
    scale_factor: f32,
    next_seq: u64,
    events: Vec<WatchEvent>,
    frame_dts_ms: Vec<f32>,
    last_app_context: Option<Value>,
    seen_app_event_keys: BTreeSet<String>,
    last_ui_texts: Option<BTreeSet<String>>,
    audio_wav_path: Option<PathBuf>,
    full_transcript: String,
    stt_engine: Option<String>,
    stt_warning: Option<String>,
    user_note: String,
    keyframe_paths: Vec<PathBuf>,
    visual_captures: Vec<VisualAttachment>,
    speech_duration_ms: u64,
    last_t_ms: u64,
}

impl WatchSession {
    /// Starts a new Watch Me recording session.
    #[must_use]
    pub fn start(
        surface: impl Into<String>,
        target: impl Into<String>,
        viewport_w: f32,
        viewport_h: f32,
        scale_factor: f32,
    ) -> Self {
        let nonce = SESSION_NONCE.fetch_add(1, Ordering::Relaxed);
        let session_id = format!("watch-{}-{nonce}", now_ms());
        let surface_s = surface.into();
        let target_s = target.into();
        let mut session = Self {
            session_id,
            surface: surface_s.clone(),
            target: target_s.clone(),
            viewport_w,
            viewport_h,
            scale_factor,
            next_seq: 1,
            events: Vec::with_capacity(64),
            frame_dts_ms: Vec::with_capacity(256),
            last_app_context: None,
            seen_app_event_keys: BTreeSet::new(),
            last_ui_texts: None,
            audio_wav_path: None,
            full_transcript: String::new(),
            stt_engine: None,
            stt_warning: None,
            user_note: String::new(),
            keyframe_paths: Vec::new(),
            visual_captures: Vec::new(),
            speech_duration_ms: 0,
            last_t_ms: 0,
        };
        session.record_event(
            0,
            WatchEventKind::SessionStart {
                surface: surface_s,
                viewport_w,
                viewport_h,
                scale_factor,
                target: target_s,
            },
        );
        session
    }

    #[must_use]
    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    #[must_use]
    pub fn elapsed_ms(&self) -> u64 {
        self.last_t_ms
    }

    #[must_use]
    pub fn event_count(&self) -> usize {
        self.events.len()
    }

    #[must_use]
    pub fn action_count(&self) -> usize {
        self.events
            .iter()
            .filter(|e| e.kind.is_user_action())
            .count()
    }

    #[must_use]
    pub fn response_count(&self) -> usize {
        self.events
            .iter()
            .filter(|e| e.kind.is_system_response())
            .count()
    }

    #[must_use]
    pub fn box_count(&self) -> usize {
        self.events
            .iter()
            .filter(|e| matches!(e.kind, WatchEventKind::RegionHighlight { .. }))
            .count()
    }

    /// Appends a [`WatchEventKind`] at relative timestamp `t_ms` and returns its `seq`.
    pub fn record_event(&mut self, t_ms: u64, kind: WatchEventKind) -> u64 {
        let seq = self.next_seq;
        self.next_seq += 1;
        self.last_t_ms = self.last_t_ms.max(t_ms);
        if let WatchEventKind::Keyframe { ref png_path, .. } = kind
            && !self.keyframe_paths.contains(png_path)
        {
            self.keyframe_paths.push(png_path.clone());
        }
        self.events.push(WatchEvent { seq, t_ms, kind });
        seq
    }

    /// Records a frame duration sample in milliseconds; emits [`WatchEventKind::FrameSpike`] when `dt_ms >= 33.3`.
    pub fn record_frame_dt(&mut self, t_ms: u64, dt_ms: f32) {
        if !dt_ms.is_finite() || dt_ms <= 0.0 {
            return;
        }
        self.last_t_ms = self.last_t_ms.max(t_ms);
        self.frame_dts_ms.push(dt_ms);
        if dt_ms >= 33.3 {
            let severity = if dt_ms >= 100.0 { "freeze" } else { "jank" };
            let fps = (1000.0 / dt_ms).min(240.0);
            self.record_event(
                t_ms,
                WatchEventKind::FrameSpike {
                    dt_ms,
                    fps,
                    severity: severity.to_owned(),
                },
            );
        }
    }

    /// Diffs `ctx` against the previous observed JSON snapshot and emits [`WatchEventKind::StateDiff`].
    pub fn observe_app_context(&mut self, t_ms: u64, ctx: &Value) {
        if let Some(ref prev) = self.last_app_context {
            let changes = compute_json_diff(prev, ctx, 24);
            if !changes.is_empty() {
                self.record_event(t_ms, WatchEventKind::StateDiff { changes });
            }
        }
        self.last_app_context = Some(ctx.clone());
    }

    /// Seeds initial [`AppEvent`]s without emitting historical logs as newly triggered events.
    pub fn seed_existing_app_events(&mut self, events: &[AppEvent]) {
        for ev in events {
            self.seen_app_event_keys.insert(app_event_key(ev));
        }
    }

    /// Emits [`WatchEventKind::AppLog`] for any newly seen [`AppEvent`]s.
    pub fn observe_app_events(&mut self, t_ms: u64, events: &[AppEvent]) {
        for ev in events {
            let key = app_event_key(ev);
            if self.seen_app_event_keys.insert(key) {
                self.record_event(
                    t_ms,
                    WatchEventKind::AppLog {
                        level: ev.level.clone(),
                        source: ev.source.clone(),
                        message: ev.message.clone(),
                    },
                );
            }
        }
    }

    /// Diffs visible UI text strings against the previous frame and emits [`WatchEventKind::UiTextDiff`].
    pub fn observe_ui_texts(&mut self, t_ms: u64, texts: &[String]) {
        let current: BTreeSet<String> = texts
            .iter()
            .map(|t| t.trim())
            .filter(|t| !t.is_empty())
            .map(|t| sanitize_text(t, 120))
            .collect();
        if let Some(ref prev) = self.last_ui_texts {
            let added: Vec<String> = current.difference(prev).take(16).cloned().collect();
            let removed: Vec<String> = prev.difference(&current).take(16).cloned().collect();
            if !added.is_empty() || !removed.is_empty() {
                self.record_event(t_ms, WatchEventKind::UiTextDiff { added, removed });
            }
        }
        self.last_ui_texts = Some(current);
    }

    /// Attaches a completed local microphone capture + VAD [`SpeechSpan`]s.
    pub fn attach_voice_capture(&mut self, cap: &VoiceCaptureResult) {
        self.audio_wav_path = Some(cap.wav_path.clone());
        self.attach_speech_spans(&cap.speech_spans);
    }

    /// Appends VAD [`SpeechSpan`]s as [`WatchEventKind::VoiceActivity`] events.
    pub fn attach_speech_spans(&mut self, spans: &[SpeechSpan]) {
        for sp in spans {
            self.speech_duration_ms = self
                .speech_duration_ms
                .saturating_add(sp.end_ms.saturating_sub(sp.start_ms));
            self.record_event(
                sp.start_ms,
                WatchEventKind::VoiceActivity {
                    start_ms: sp.start_ms,
                    end_ms: sp.end_ms,
                    peak_db: sp.peak_db,
                },
            );
        }
    }

    /// Attaches timestamped speech-to-text [`VoiceSegment`]s so they interleave chronologically on finalize.
    pub fn attach_voice_segments(
        &mut self,
        segments: &[VoiceSegment],
        full_text: Option<&str>,
        engine: Option<&str>,
        warning: Option<&str>,
    ) {
        if let Some(eng) = engine {
            self.stt_engine = Some(eng.to_owned());
        }
        if let Some(warn) = warning {
            self.stt_warning = Some(warn.to_owned());
        }
        for seg in segments {
            let cleaned = seg.text.trim();
            if cleaned.is_empty() {
                continue;
            }
            self.record_event(
                seg.start_ms,
                WatchEventKind::VoiceTranscript {
                    start_ms: seg.start_ms,
                    end_ms: seg.end_ms,
                    text: cleaned.to_owned(),
                    confidence: seg.confidence,
                    is_final: seg.is_final,
                },
            );
        }
        if let Some(ft) = full_text {
            let trimmed = ft.trim();
            if !trimmed.is_empty() {
                self.full_transcript = trimmed.to_owned();
            }
        }
        if self.full_transcript.is_empty() && !segments.is_empty() {
            self.full_transcript = segments
                .iter()
                .map(|s| s.text.trim())
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join(" ");
        }
    }

    /// Records a saved PNG keyframe into the timeline.
    pub fn record_keyframe(
        &mut self,
        t_ms: u64,
        label: impl Into<String>,
        png_path: PathBuf,
        width_px: u32,
        height_px: u32,
        changed_ratio_pct: Option<f32>,
    ) -> u64 {
        self.record_event(
            t_ms,
            WatchEventKind::Keyframe {
                label: label.into(),
                png_path,
                width_px,
                height_px,
                changed_ratio_pct,
            },
        )
    }

    /// Attaches a bounded Select-Area screen box (plus optional 2x Retina [`VisualAttachment`])
    /// directly into the active Watch Me timeline without interrupting recording or voice narration.
    #[allow(clippy::too_many_arguments)]
    pub fn record_region_highlight(
        &mut self,
        t_ms: u64,
        x: f32,
        y: f32,
        width: f32,
        height: f32,
        visual: Option<VisualAttachment>,
        target_selector: Option<String>,
        target_text: Option<String>,
    ) -> u64 {
        let (crop_png_path, annotated_full_png_path, region_summary) = if let Some(att) = visual {
            let crop = att.crop_png_path.clone();
            let full = att.annotated_full_png_path.clone();
            let summary = att.region_summary.clone();
            if !self.keyframe_paths.contains(&crop) {
                self.keyframe_paths.push(crop.clone());
            }
            if !self.keyframe_paths.contains(&full) {
                self.keyframe_paths.push(full.clone());
            }
            self.visual_captures.push(att);
            (Some(crop), Some(full), Some(summary))
        } else {
            (None, None, None)
        };
        self.record_event(
            t_ms,
            WatchEventKind::RegionHighlight {
                x,
                y,
                width,
                height,
                crop_png_path,
                annotated_full_png_path,
                region_summary,
                target_selector,
                target_text,
            },
        )
    }

    pub fn set_user_note(&mut self, note: impl Into<String>) {
        self.user_note = note.into();
    }

    /// Finalizes the session: sorts events chronologically, aggregates metrics, and runs causal anomaly detection.
    #[must_use]
    pub fn finalize(mut self, end_t_ms: u64) -> WatchBundle {
        let duration_ms = self.last_t_ms.max(end_t_ms);
        self.events.sort_by_key(|e| (e.t_ms, e.seq));

        let metrics = compute_metrics(
            &self.events,
            &self.frame_dts_ms,
            duration_ms,
            self.speech_duration_ms,
        );
        let anomalies = detect_anomalies(&self.events);

        WatchBundle {
            session_id: self.session_id,
            surface: self.surface,
            target: self.target,
            viewport_w: self.viewport_w,
            viewport_h: self.viewport_h,
            scale_factor: self.scale_factor,
            duration_ms,
            user_note: self.user_note,
            full_transcript: self.full_transcript,
            stt_engine: self.stt_engine,
            stt_warning: self.stt_warning,
            audio_wav_path: self.audio_wav_path,
            keyframe_paths: self.keyframe_paths,
            visual_captures: self.visual_captures,
            metrics,
            anomalies,
            events: self.events,
        }
    }
}

fn app_event_key(ev: &AppEvent) -> String {
    format!(
        "{}:{}:{}:{}",
        ev.timestamp_ms, ev.level, ev.source, ev.message
    )
}

fn compute_metrics(
    events: &[WatchEvent],
    frame_dts_ms: &[f32],
    duration_ms: u64,
    speech_duration_ms: u64,
) -> WatchMetricsSummary {
    let mut m = WatchMetricsSummary {
        duration_ms,
        total_events: events.len(),
        speech_duration_ms,
        ..Default::default()
    };

    if !frame_dts_ms.is_empty() {
        let mut sorted: Vec<f32> = frame_dts_ms
            .iter()
            .copied()
            .filter(|x| x.is_finite() && *x > 0.0)
            .collect();
        sorted.sort_by(f32::total_cmp);
        m.total_frames = sorted.len();
        if !sorted.is_empty() {
            m.p50_frame_ms = percentile(&sorted, 0.50);
            m.p95_frame_ms = percentile(&sorted, 0.95);
            m.p99_frame_ms = percentile(&sorted, 0.99);
            m.max_frame_ms = *sorted.last().unwrap_or(&0.0);
            let sum: f32 = sorted.iter().sum();
            let mean_dt = sum / sorted.len() as f32;
            if mean_dt > 0.0 {
                m.avg_fps = (1000.0 / mean_dt).min(240.0);
            }
            for &dt in &sorted {
                if dt >= 33.3 {
                    m.jank_frame_count += 1;
                }
                if dt >= 100.0 {
                    m.freeze_frame_count += 1;
                }
            }
        }
    }

    let mut vel_sum = 0.0_f32;
    let mut vel_count = 0_usize;

    for ev in events {
        match &ev.kind {
            WatchEventKind::PointerClick { .. } => m.click_count += 1,
            WatchEventKind::PointerDrag { distance_px, .. } => {
                m.drag_count += 1;
                m.pointer_distance_px += *distance_px;
            }
            WatchEventKind::PointerPath {
                total_distance_px,
                avg_velocity_px_s,
                max_velocity_px_s,
                ..
            } => {
                m.pointer_distance_px += *total_distance_px;
                if *avg_velocity_px_s > 0.0 {
                    vel_sum += *avg_velocity_px_s;
                    vel_count += 1;
                }
                if *max_velocity_px_s > m.max_pointer_velocity_px_s {
                    m.max_pointer_velocity_px_s = *max_velocity_px_s;
                }
            }
            WatchEventKind::PointerDwell { .. } => m.hesitation_count += 1,
            WatchEventKind::Scroll { .. } => m.scroll_count += 1,
            WatchEventKind::KeyPress { .. } => m.key_press_count += 1,
            WatchEventKind::TextInput { .. } => m.text_input_count += 1,
            WatchEventKind::StateDiff { .. } => m.state_diff_count += 1,
            WatchEventKind::UiTextDiff { .. } => m.ui_text_diff_count += 1,
            WatchEventKind::AppLog { level, .. } => {
                m.app_log_count += 1;
                if level.eq_ignore_ascii_case("error") || level.eq_ignore_ascii_case("warn") {
                    m.error_log_count += 1;
                }
            }
            WatchEventKind::NetworkCall { ok, status, .. } => {
                m.network_call_count += 1;
                if !*ok || *status >= 400 {
                    m.network_error_count += 1;
                }
            }
            WatchEventKind::DomMutation { .. } => m.dom_mutation_count += 1,
            WatchEventKind::LayoutShift { value, .. } => {
                m.cumulative_layout_shift += (*value).max(0.0);
            }
            WatchEventKind::LongTask { .. } => m.long_task_count += 1,
            WatchEventKind::Keyframe { .. } => m.keyframe_count += 1,
            WatchEventKind::RegionHighlight { .. } => m.region_highlight_count += 1,
            WatchEventKind::VoiceTranscript { .. } => m.voice_segment_count += 1,
            WatchEventKind::VoiceActivity { .. } => m.voice_activity_count += 1,
            _ => {}
        }
    }

    if vel_count > 0 {
        m.avg_pointer_velocity_px_s = vel_sum / vel_count as f32;
    }

    m
}

fn percentile(sorted: &[f32], p: f32) -> f32 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() - 1) as f32 * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

/// Runs deterministic causal anomaly detection across chronologically sorted [`WatchEvent`]s.
#[must_use]
pub fn detect_anomalies(events: &[WatchEvent]) -> Vec<DetectedAnomaly> {
    let mut anomalies = Vec::new();

    // 1. DeadClick: PointerClick with no meaningful system/UI response within 600ms.
    for (idx, ev) in events.iter().enumerate() {
        if let WatchEventKind::PointerClick {
            x,
            y,
            target_text,
            target_selector,
            ..
        } = &ev.kind
        {
            let window_end = ev.t_ms.saturating_add(600);
            let mut has_response = false;
            for later in &events[idx + 1..] {
                if later.t_ms > window_end {
                    break;
                }
                match &later.kind {
                    WatchEventKind::StateDiff { .. }
                    | WatchEventKind::UiTextDiff { .. }
                    | WatchEventKind::NetworkCall { .. }
                    | WatchEventKind::DomMutation { .. }
                    | WatchEventKind::RouteChange { .. }
                    | WatchEventKind::AppLog { .. } => {
                        has_response = true;
                        break;
                    }
                    WatchEventKind::Keyframe {
                        changed_ratio_pct: Some(r),
                        ..
                    } if *r >= 0.2 => {
                        has_response = true;
                        break;
                    }
                    _ => {}
                }
            }
            if !has_response {
                let target_desc = target_text
                    .as_deref()
                    .or(target_selector.as_deref())
                    .unwrap_or("element");
                anomalies.push(DetectedAnomaly {
                    kind: AnomalyKind::DeadClick,
                    t_ms: ev.t_ms,
                    severity: "warn".to_owned(),
                    summary: format!(
                        "Dead click on {target_desc} at ({x:.0}, {y:.0}): no state/UI/network response within 600ms"
                    ),
                    related_event_seqs: vec![ev.seq],
                });
            }
        }
    }

    // 2. RageClick: 3+ clicks within <= 24px distance inside 1500ms window (deduped per burst).
    let clicks: Vec<(u64, u64, f32, f32)> = events
        .iter()
        .filter_map(|e| match e.kind {
            WatchEventKind::PointerClick { x, y, .. } => Some((e.seq, e.t_ms, x, y)),
            _ => None,
        })
        .collect();
    let mut i = 0;
    while i < clicks.len() {
        let (seq0, t0, x0, y0) = clicks[i];
        let mut burst = vec![seq0];
        let mut j = i + 1;
        while j < clicks.len() {
            let (seqj, tj, xj, yj) = clicks[j];
            if tj > t0.saturating_add(1500) {
                break;
            }
            let dist = ((xj - x0).powi(2) + (yj - y0).powi(2)).sqrt();
            if dist <= 24.0 {
                burst.push(seqj);
            }
            j += 1;
        }
        if burst.len() >= 3 {
            anomalies.push(DetectedAnomaly {
                kind: AnomalyKind::RageClick,
                t_ms: t0,
                severity: "critical".to_owned(),
                summary: format!(
                    "Rage click: {} rapid clicks near ({x0:.0}, {y0:.0}) within 1.5s",
                    burst.len()
                ),
                related_event_seqs: burst.clone(),
            });
            i += burst.len();
        } else {
            i += 1;
        }
    }

    // 3. ActionTriggeredError: AppLog(error/warn) or NetworkCall(!ok or >=400) within 1200ms after user action.
    for (idx, ev) in events.iter().enumerate() {
        let is_err = match &ev.kind {
            WatchEventKind::AppLog { level, .. } => {
                level.eq_ignore_ascii_case("error") || level.eq_ignore_ascii_case("warn")
            }
            WatchEventKind::NetworkCall { ok, status, .. } => !*ok || *status >= 400,
            _ => false,
        };
        if !is_err {
            continue;
        }
        let trigger = events[..idx]
            .iter()
            .rev()
            .find(|prev| ev.t_ms.saturating_sub(prev.t_ms) <= 1200 && prev.kind.is_user_action());
        if let Some(act) = trigger {
            let err_desc = match &ev.kind {
                WatchEventKind::AppLog {
                    level,
                    source,
                    message,
                } => format!("[{level}] {source}: {}", sanitize_text(message, 100)),
                WatchEventKind::NetworkCall {
                    method,
                    url,
                    status,
                    ..
                } => format!("{method} {url} -> HTTP {status}"),
                _ => "error".to_owned(),
            };
            anomalies.push(DetectedAnomaly {
                kind: AnomalyKind::ActionTriggeredError,
                t_ms: ev.t_ms,
                severity: "critical".to_owned(),
                summary: format!(
                    "{err_desc} occurred {}ms after user action #{}",
                    ev.t_ms.saturating_sub(act.t_ms),
                    act.seq
                ),
                related_event_seqs: vec![act.seq, ev.seq],
            });
        }
    }

    // 4. SlowResponseJank: FrameSpike >= 100ms, LongTask >= 100ms, or NetworkCall >= 1500ms within 1000ms after action.
    for (idx, ev) in events.iter().enumerate() {
        let slow_desc = match &ev.kind {
            WatchEventKind::FrameSpike { dt_ms, .. } if *dt_ms >= 100.0 => {
                Some(format!("Frame freeze {dt_ms:.1}ms"))
            }
            WatchEventKind::LongTask { duration_ms, name } if *duration_ms >= 100.0 => {
                Some(format!("Long task `{name}` {duration_ms:.1}ms"))
            }
            WatchEventKind::NetworkCall {
                method,
                url,
                duration_ms,
                ..
            } if *duration_ms >= 1500 => {
                Some(format!("Slow request {method} {url} ({duration_ms}ms)"))
            }
            _ => None,
        };
        let Some(desc) = slow_desc else {
            continue;
        };
        if let Some(act) = events[..idx]
            .iter()
            .rev()
            .find(|prev| ev.t_ms.saturating_sub(prev.t_ms) <= 1000 && prev.kind.is_user_action())
        {
            anomalies.push(DetectedAnomaly {
                kind: AnomalyKind::SlowResponseJank,
                t_ms: ev.t_ms,
                severity: "warn".to_owned(),
                summary: format!("{desc} right after user action #{}", act.seq),
                related_event_seqs: vec![act.seq, ev.seq],
            });
        }
    }

    // 5. HesitationHotspot: PointerDwell >= 800ms.
    for ev in events {
        if let WatchEventKind::PointerDwell {
            x,
            y,
            dwell_ms,
            target_text,
        } = &ev.kind
            && *dwell_ms >= 800
        {
            let target_desc = target_text.as_deref().unwrap_or("region");
            anomalies.push(DetectedAnomaly {
                kind: AnomalyKind::HesitationHotspot,
                t_ms: ev.t_ms,
                severity: "info".to_owned(),
                summary: format!(
                    "User hesitated {dwell_ms}ms over {target_desc} at ({x:.0}, {y:.0})"
                ),
                related_event_seqs: vec![ev.seq],
            });
        }
    }

    // 6. LayoutInstability: cumulative CLS >= 0.10.
    let mut cls_total = 0.0_f32;
    let mut cls_seqs = Vec::new();
    let mut cls_last_t = 0_u64;
    for ev in events {
        if let WatchEventKind::LayoutShift { value, .. } = &ev.kind {
            cls_total += (*value).max(0.0);
            cls_seqs.push(ev.seq);
            cls_last_t = ev.t_ms;
        }
    }
    if cls_total >= 0.10 {
        anomalies.push(DetectedAnomaly {
            kind: AnomalyKind::LayoutInstability,
            t_ms: cls_last_t,
            severity: "warn".to_owned(),
            summary: format!("Cumulative Layout Shift (CLS) = {cls_total:.3} (>= 0.10 threshold)"),
            related_event_seqs: cls_seqs,
        });
    }

    anomalies
}

impl WatchBundle {
    /// Formats a bounded causal timeline + spoken explanation + metrics digest strictly `<= max_chars`.
    #[must_use]
    pub fn render_prompt_digest(&self, max_chars: usize) -> String {
        if max_chars == 0 {
            return String::new();
        }
        let mut out = String::new();
        out.push_str(&format!(
            "Session: {} | Surface: {} | Target: {} | Viewport: {:.0}x{:.0}@{:.1}x | Duration: {:.2}s\n",
            self.session_id,
            self.surface,
            self.target,
            self.viewport_w,
            self.viewport_h,
            self.scale_factor,
            self.duration_ms as f64 / 1000.0
        ));
        out.push_str(&format!(
            "Metrics: clicks={} drags={} keys={} text={} scrolls={} | state_diffs={} ui_diffs={} net={} (err={}) logs={} (err={}) dom={} cls={:.3} | fps_avg={:.1} p95_dt={:.1}ms jank={} freeze={} | ptr_dist={:.0}px dwell={} | keyframes={} boxes={} voice_segs={}\n",
            self.metrics.click_count,
            self.metrics.drag_count,
            self.metrics.key_press_count,
            self.metrics.text_input_count,
            self.metrics.scroll_count,
            self.metrics.state_diff_count,
            self.metrics.ui_text_diff_count,
            self.metrics.network_call_count,
            self.metrics.network_error_count,
            self.metrics.app_log_count,
            self.metrics.error_log_count,
            self.metrics.dom_mutation_count,
            self.metrics.cumulative_layout_shift,
            self.metrics.avg_fps,
            self.metrics.p95_frame_ms,
            self.metrics.jank_frame_count,
            self.metrics.freeze_frame_count,
            self.metrics.pointer_distance_px,
            self.metrics.hesitation_count,
            self.metrics.keyframe_count,
            self.metrics.region_highlight_count,
            self.metrics.voice_segment_count,
        ));

        if !self.anomalies.is_empty() {
            out.push_str("\nDetected Causal Anomalies:\n");
            for a in self.anomalies.iter().take(12) {
                out.push_str(&format!(
                    "- [+{:.2}s][{}] {}: {}\n",
                    a.t_ms as f64 / 1000.0,
                    a.severity,
                    a.kind.label(),
                    a.summary
                ));
            }
        }

        let spoken = if !self.user_note.trim().is_empty() {
            self.user_note.trim()
        } else {
            self.full_transcript.trim()
        };
        if !spoken.is_empty() {
            out.push_str("\nIn User's Own Words:\n");
            out.push_str(&sanitize_text(spoken, 1500));
            out.push('\n');
        }

        out.push_str("\nChronological Causal Timeline:\n");
        let budget_for_timeline = max_chars.saturating_sub(out.len() + 256);
        let mut timeline = String::new();
        let mut omitted = 0_usize;

        for ev in &self.events {
            let line = format_timeline_line(ev);
            if line.is_empty() {
                continue;
            }
            if timeline.len() + line.len() + 1 > budget_for_timeline {
                omitted += 1;
                continue;
            }
            timeline.push_str(&line);
            timeline.push('\n');
        }
        out.push_str(&timeline);
        if omitted > 0 {
            out.push_str(&format!(
                "... ({omitted} additional events omitted; inspect session.json for full trace)\n"
            ));
        }

        if let Some(ref wav) = self.audio_wav_path {
            out.push_str(&format!("Audio WAV: {}\n", wav.display()));
        }
        if !self.keyframe_paths.is_empty() {
            out.push_str("Keyframes:\n");
            for kf in self.keyframe_paths.iter().take(12) {
                let candidate = format!("- {}\n", kf.display());
                if out.len() + candidate.len() > max_chars {
                    break;
                }
                out.push_str(&candidate);
            }
        }

        if out.chars().count() > max_chars {
            sanitize_text(&out, max_chars)
        } else {
            out
        }
    }

    /// Saves `session.json` and `digest.md` inside `base_dir/<session_id>/`, pruning older sessions beyond 20.
    pub fn save_to_dir(&self, base_dir: &Path) -> Result<PathBuf> {
        let dir = base_dir.join(&self.session_id);
        fs::create_dir_all(&dir)?;
        let json_path = dir.join("session.json");
        let digest_path = dir.join("digest.md");
        fs::write(&json_path, serde_json::to_vec_pretty(self)?)?;
        let _ = crate::sandbox::set_private_file_permissions(&json_path);
        fs::write(&digest_path, self.render_prompt_digest(24_000))?;
        let _ = crate::sandbox::set_private_file_permissions(&digest_path);
        prune_old_watch_dirs(base_dir, 20);
        Ok(json_path)
    }

    /// Builds a [`WatchAttachment`] ready to embed on [`crate::subject::CalloutSubject`].
    #[must_use]
    pub fn to_attachment(&self, bundle_json_path: PathBuf) -> WatchAttachment {
        let transcript = if !self.user_note.trim().is_empty() {
            self.user_note.trim().to_owned()
        } else {
            self.full_transcript.clone()
        };
        WatchAttachment {
            session_id: self.session_id.clone(),
            bundle_json_path,
            audio_wav_path: self.audio_wav_path.clone(),
            keyframe_paths: self.keyframe_paths.clone(),
            transcript,
            timeline_digest: self.render_prompt_digest(6_000),
            duration_ms: self.duration_ms,
            event_count: self.events.len(),
            anomaly_summary: self
                .anomalies
                .iter()
                .map(|a| format!("[{}] {}: {}", a.severity, a.kind.label(), a.summary))
                .collect(),
        }
    }

    /// Converts recorded user interactions into a deterministic [`crate::video::ActionScript`]
    /// for headless GPU repro replay.
    #[cfg(feature = "vision-video")]
    #[must_use]
    pub fn to_action_script(&self) -> crate::video::ActionScript {
        use crate::video::{ActionScript, Target, UiAction};
        let mut script = ActionScript::new();
        let mut last_t = 0_u64;

        for ev in &self.events {
            let gap = ev.t_ms.saturating_sub(last_t);
            match &ev.kind {
                WatchEventKind::PointerClick { x, y, .. } => {
                    if gap >= 40 {
                        script.actions.push(UiAction::Wait { ms: gap.min(2000) });
                    }
                    script.actions.push(UiAction::Click {
                        target: Target::Point(*x, *y),
                    });
                    last_t = ev.t_ms;
                }
                WatchEventKind::PointerDrag {
                    x0,
                    y0,
                    x1,
                    y1,
                    duration_ms,
                    ..
                } => {
                    if gap >= 40 {
                        script.actions.push(UiAction::Wait { ms: gap.min(2000) });
                    }
                    script.actions.push(UiAction::Drag {
                        from: Target::Point(*x0, *y0),
                        to: Target::Point(*x1, *y1),
                        duration_ms: (*duration_ms).max(80),
                    });
                    last_t = ev.t_ms;
                }
                WatchEventKind::TextInput { text, .. } => {
                    if !text.is_empty() {
                        if gap >= 40 {
                            script.actions.push(UiAction::Wait { ms: gap.min(1500) });
                        }
                        script.actions.push(UiAction::TypeText {
                            text: text.clone(),
                            char_delay_ms: 30,
                        });
                        last_t = ev.t_ms;
                    }
                }
                WatchEventKind::KeyPress { key, modifiers, .. } => {
                    let shift = modifiers.iter().any(|m| m.eq_ignore_ascii_case("shift"));
                    let command = modifiers.iter().any(|m| {
                        m.eq_ignore_ascii_case("cmd")
                            || m.eq_ignore_ascii_case("ctrl")
                            || m.eq_ignore_ascii_case("command")
                    });
                    if gap >= 40 {
                        script.actions.push(UiAction::Wait { ms: gap.min(1500) });
                    }
                    script.actions.push(UiAction::KeyPress {
                        key: key.clone(),
                        shift,
                        command,
                    });
                    last_t = ev.t_ms;
                }
                WatchEventKind::Scroll { dx, dy, .. } => {
                    script.actions.push(UiAction::Scroll {
                        delta_x: *dx,
                        delta_y: *dy,
                    });
                    last_t = ev.t_ms;
                }
                _ => {}
            }
        }
        script
    }
}

fn format_timeline_line(ev: &WatchEvent) -> String {
    let ts = format!("[+{:.2}s #{:>3}]", ev.t_ms as f64 / 1000.0, ev.seq);
    match &ev.kind {
        WatchEventKind::SessionStart {
            surface,
            viewport_w,
            viewport_h,
            target,
            ..
        } => format!("{ts} START {surface} ({viewport_w:.0}x{viewport_h:.0}) target={target}"),
        WatchEventKind::PointerClick {
            x,
            y,
            button,
            target_text,
            target_selector,
            double_click,
            ..
        } => {
            let tgt = target_text
                .as_deref()
                .or(target_selector.as_deref())
                .unwrap_or("");
            let dbl = if *double_click { " (2x)" } else { "" };
            format!("{ts} CLICK {button}{dbl} @ ({x:.0},{y:.0}) {tgt}")
        }
        WatchEventKind::PointerDrag {
            x0,
            y0,
            x1,
            y1,
            distance_px,
            duration_ms,
            ..
        } => format!(
            "{ts} DRAG ({x0:.0},{y0:.0})->({x1:.0},{y1:.0}) {distance_px:.0}px in {duration_ms}ms"
        ),
        WatchEventKind::PointerPath {
            samples,
            total_distance_px,
            avg_velocity_px_s,
            ..
        } => format!(
            "{ts} MOVE {} pts, {total_distance_px:.0}px ({avg_velocity_px_s:.0} px/s)",
            samples.len()
        ),
        WatchEventKind::PointerDwell {
            x,
            y,
            dwell_ms,
            target_text,
        } => format!(
            "{ts} DWELL {dwell_ms}ms @ ({x:.0},{y:.0}) {}",
            target_text.as_deref().unwrap_or("")
        ),
        WatchEventKind::Scroll { dx, dy, x, y } => {
            format!("{ts} SCROLL ({dx:.1},{dy:.1}) @ ({x:.0},{y:.0})")
        }
        WatchEventKind::KeyPress {
            key,
            modifiers,
            repeat,
        } => {
            let mods = if modifiers.is_empty() {
                String::new()
            } else {
                format!("{}+", modifiers.join("+"))
            };
            format!(
                "{ts} KEY {mods}{key}{}",
                if *repeat { " (repeat)" } else { "" }
            )
        }
        WatchEventKind::TextInput { text, target_hint } => format!(
            "{ts} TYPE {:?} {}",
            sanitize_text(text, 80),
            target_hint.as_deref().unwrap_or("")
        ),
        WatchEventKind::FocusChange { from, to } => format!(
            "{ts} FOCUS {} -> {}",
            from.as_deref().unwrap_or("none"),
            to.as_deref().unwrap_or("none")
        ),
        WatchEventKind::ViewportResize {
            width,
            height,
            scale_factor,
        } => format!("{ts} RESIZE {width:.0}x{height:.0}@{scale_factor:.1}x"),
        WatchEventKind::FrameSpike {
            dt_ms,
            fps,
            severity,
        } => format!(
            "{ts} FRAME_{} {dt_ms:.1}ms ({fps:.1} fps)",
            severity.to_uppercase()
        ),
        WatchEventKind::StateDiff { changes } => {
            let summary: Vec<String> = changes
                .iter()
                .take(4)
                .map(|c| match c.kind.as_str() {
                    "added" => format!("+{}={}", c.path, c.after.as_deref().unwrap_or("")),
                    "removed" => format!("-{}", c.path),
                    _ => format!(
                        "{}: {}->{}",
                        c.path,
                        c.before.as_deref().unwrap_or(""),
                        c.after.as_deref().unwrap_or("")
                    ),
                })
                .collect();
            format!("{ts} STATE_DIFF [{}]", summary.join("; "))
        }
        WatchEventKind::UiTextDiff { added, removed } => {
            format!(
                "{ts} UI_TEXT +{} -{} {:?}",
                added.len(),
                removed.len(),
                added.iter().take(3).collect::<Vec<_>>()
            )
        }
        WatchEventKind::AppLog {
            level,
            source,
            message,
        } => format!(
            "{ts} LOG [{level}] {source}: {}",
            sanitize_text(message, 140)
        ),
        WatchEventKind::NetworkCall {
            method,
            url,
            status,
            duration_ms,
            error_snippet,
            ..
        } => format!(
            "{ts} NET {method} {url} -> {status} ({duration_ms}ms){}",
            error_snippet
                .as_deref()
                .map(|e| format!(" err={}", sanitize_text(e, 60)))
                .unwrap_or_default()
        ),
        WatchEventKind::DomMutation {
            added_nodes,
            removed_nodes,
            attr_changes,
            text_changes,
            summary,
        } => format!(
            "{ts} DOM +{added_nodes}/-{removed_nodes} attr={attr_changes} txt={text_changes} {summary}"
        ),
        WatchEventKind::LayoutShift { value, sources } => {
            format!("{ts} CLS +{value:.3} {}", sources.join(", "))
        }
        WatchEventKind::LongTask { duration_ms, name } => {
            format!("{ts} LONG_TASK `{name}` {duration_ms:.1}ms")
        }
        WatchEventKind::RouteChange { from, to } => format!("{ts} ROUTE {from} -> {to}"),
        WatchEventKind::Keyframe {
            label,
            png_path,
            changed_ratio_pct,
            ..
        } => format!(
            "{ts} KEYFRAME {label}{} ({})",
            changed_ratio_pct
                .map(|r| format!(" Δ{r:.1}%"))
                .unwrap_or_default(),
            png_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("frame.png")
        ),
        WatchEventKind::RegionHighlight {
            x,
            y,
            width,
            height,
            crop_png_path,
            target_selector,
            target_text,
            ..
        } => {
            let target_info = target_text
                .as_deref()
                .or(target_selector.as_deref())
                .unwrap_or("");
            let crop_info = crop_png_path
                .as_ref()
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str())
                .map(|n| format!(" [{n}]"))
                .unwrap_or_default();
            format!("{ts} BOX_CAPTURE {width:.0}x{height:.0} @ ({x:.0},{y:.0}) {target_info}{crop_info}")
        }
        WatchEventKind::VoiceTranscript {
            start_ms,
            end_ms,
            text,
            ..
        } => format!(
            "{ts} VOICE [{:.1}s..{:.1}s] \"{}\"",
            *start_ms as f64 / 1000.0,
            *end_ms as f64 / 1000.0,
            sanitize_text(text, 160)
        ),
        WatchEventKind::VoiceActivity {
            start_ms,
            end_ms,
            peak_db,
        } => format!(
            "{ts} MIC_VAD [{:.1}s..{:.1}s] peak={peak_db:.1}dB",
            *start_ms as f64 / 1000.0,
            *end_ms as f64 / 1000.0
        ),
    }
}

fn prune_old_watch_dirs(dir: &Path, keep_newest: usize) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut dirs: Vec<(std::time::SystemTime, PathBuf)> = entries
        .filter_map(|e| e.ok())
        .filter(|e| e.path().is_dir())
        .filter_map(|e| {
            let modified = e.metadata().ok()?.modified().ok()?;
            Some((modified, e.path()))
        })
        .collect();
    if dirs.len() <= keep_newest {
        return;
    }
    dirs.sort_by(|a, b| b.0.cmp(&a.0));
    for (_, path) in dirs.into_iter().skip(keep_newest) {
        let _ = fs::remove_dir_all(path);
    }
}

/// Live `egui` frame observer powering Wingwalk's in-app **Watch Me** flight recorder.
#[cfg(feature = "egui")]
pub struct EguiWatchObserver {
    session: WatchSession,
    config: WatchConfig,
    started_at: std::time::Instant,
    drag_start: Option<(u64, egui::Pos2)>,
    path_samples: Vec<[f32; 3]>,
    last_pointer_pos: Option<egui::Pos2>,
    last_pointer_move_ms: u64,
    dwell_reported_for_pos: bool,
    last_viewport_size: Option<(f32, f32, f32)>,
    last_keyframe_ms: u64,
    last_keyframe_rgba: Option<Vec<u8>>,
    last_click_ms: Option<u64>,
    last_click_pos: Option<egui::Pos2>,
    keyframes_taken: usize,
    pending_keyframe_label: Option<String>,
}

#[cfg(feature = "egui")]
impl std::fmt::Debug for EguiWatchObserver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EguiWatchObserver")
            .field("session_id", &self.session.session_id)
            .field("events", &self.session.events.len())
            .field("keyframes_taken", &self.keyframes_taken)
            .finish()
    }
}

#[cfg(feature = "egui")]
impl EguiWatchObserver {
    /// Starts observing an `egui::Context`.
    #[must_use]
    pub fn start(ctx: &egui::Context, target: impl Into<String>, config: WatchConfig) -> Self {
        let screen = ctx.screen_rect();
        let scale = ctx.pixels_per_point();
        let session = WatchSession::start("egui", target, screen.width(), screen.height(), scale);
        let pending_keyframe_label = config.auto_keyframes.then(|| "start".to_owned());
        Self {
            session,
            config,
            started_at: std::time::Instant::now(),
            drag_start: None,
            path_samples: Vec::new(),
            last_pointer_pos: None,
            last_pointer_move_ms: 0,
            dwell_reported_for_pos: false,
            last_viewport_size: Some((screen.width(), screen.height(), scale)),
            last_keyframe_ms: 0,
            last_keyframe_rgba: None,
            last_click_ms: None,
            last_click_pos: None,
            keyframes_taken: 0,
            pending_keyframe_label,
        }
    }

    #[must_use]
    pub fn session_mut(&mut self) -> &mut WatchSession {
        &mut self.session
    }

    #[must_use]
    pub fn session(&self) -> &WatchSession {
        &self.session
    }

    #[must_use]
    pub fn elapsed_ms(&self) -> u64 {
        self.started_at.elapsed().as_millis() as u64
    }

    /// Requests a manual keyframe screenshot on the next frame.
    pub fn request_keyframe(&mut self, label: impl Into<String>) {
        if self.keyframes_taken < self.config.max_keyframes {
            self.pending_keyframe_label = Some(label.into());
        }
    }

    /// Observes one frame of `egui` input, frame duration, app context diffs, and new app events,
    /// returning an optional keyframe screenshot request label for the caller to trigger via
    /// `ViewportCommand::Screenshot`.
    pub fn observe_frame(
        &mut self,
        ctx: &egui::Context,
        ignore_rect: Option<egui::Rect>,
        app_context: &Value,
        app_events: &[AppEvent],
    ) -> Option<String> {
        let t_ms = self.elapsed_ms();

        // 1. Frame timing & viewport size
        let (stable_dt, screen, scale, events_snapshot) = ctx.input(|i| {
            (
                i.stable_dt,
                i.screen_rect(),
                ctx.pixels_per_point(),
                i.events.clone(),
            )
        });
        if stable_dt > 0.0 {
            self.session.record_frame_dt(t_ms, stable_dt * 1000.0);
        }
        if let Some((pw, ph, ps)) = self.last_viewport_size
            && ((pw - screen.width()).abs() > 0.5
                || (ph - screen.height()).abs() > 0.5
                || (ps - scale).abs() > 0.01)
        {
            self.session.record_event(
                t_ms,
                WatchEventKind::ViewportResize {
                    width: screen.width(),
                    height: screen.height(),
                    scale_factor: scale,
                },
            );
            self.last_viewport_size = Some((screen.width(), screen.height(), scale));
        }

        // 2. Process input events (filtering out clicks inside Wingwalk's own recording pill)
        let mut trigger_keyframe: Option<String> = None;

        for ev in &events_snapshot {
            match ev {
                egui::Event::PointerMoved(pos) => {
                    let should_sample = match self.last_pointer_pos {
                        None => true,
                        Some(prev) => {
                            prev.distance(*pos) >= 14.0
                                || t_ms.saturating_sub(self.last_pointer_move_ms) >= 120
                        }
                    };
                    if should_sample {
                        self.last_pointer_pos = Some(*pos);
                        self.last_pointer_move_ms = t_ms;
                        self.dwell_reported_for_pos = false;
                        self.path_samples.push([t_ms as f32, pos.x, pos.y]);
                        if self.path_samples.len() >= 18 {
                            self.flush_pointer_path(t_ms);
                        }
                    }
                }
                egui::Event::PointerButton {
                    pos,
                    button,
                    pressed: true,
                    modifiers,
                } => {
                    if ignore_rect.is_some_and(|r| r.contains(*pos)) {
                        continue;
                    }
                    self.flush_pointer_path(t_ms);
                    self.drag_start = Some((t_ms, *pos));
                    let btn_name = format!("{button:?}").to_ascii_lowercase();
                    let double_click = self.last_click_ms.is_some_and(|lt| {
                        t_ms.saturating_sub(lt) <= 380
                            && self
                                .last_click_pos
                                .is_some_and(|lp| lp.distance(*pos) <= 12.0)
                    });
                    self.last_click_ms = Some(t_ms);
                    self.last_click_pos = Some(*pos);

                    self.session.record_event(
                        t_ms,
                        WatchEventKind::PointerClick {
                            x: pos.x,
                            y: pos.y,
                            button: btn_name,
                            modifiers: modifier_names(*modifiers),
                            target_text: None,
                            target_selector: None,
                            double_click,
                        },
                    );
                    if self.config.auto_keyframes && trigger_keyframe.is_none() {
                        trigger_keyframe = Some("click".to_owned());
                    }
                }
                egui::Event::PointerButton {
                    pos,
                    pressed: false,
                    ..
                } => {
                    if let Some((t0, p0)) = self.drag_start.take() {
                        let dist = p0.distance(*pos);
                        if dist >= 10.0 && !ignore_rect.is_some_and(|r| r.contains(p0)) {
                            self.session.record_event(
                                t_ms,
                                WatchEventKind::PointerDrag {
                                    x0: p0.x,
                                    y0: p0.y,
                                    x1: pos.x,
                                    y1: pos.y,
                                    distance_px: dist,
                                    duration_ms: t_ms.saturating_sub(t0),
                                    target_text: None,
                                },
                            );
                        }
                    }
                }
                egui::Event::MouseWheel { delta, .. } => {
                    let pos = self.last_pointer_pos.unwrap_or(egui::Pos2::ZERO);
                    self.session.record_event(
                        t_ms,
                        WatchEventKind::Scroll {
                            dx: delta.x,
                            dy: delta.y,
                            x: pos.x,
                            y: pos.y,
                        },
                    );
                }
                egui::Event::Key {
                    key,
                    pressed: true,
                    repeat,
                    modifiers,
                    ..
                } => {
                    self.session.record_event(
                        t_ms,
                        WatchEventKind::KeyPress {
                            key: format!("{key:?}"),
                            modifiers: modifier_names(*modifiers),
                            repeat: *repeat,
                        },
                    );
                }
                egui::Event::Text(txt) if !txt.is_empty() => {
                    self.session.record_event(
                        t_ms,
                        WatchEventKind::TextInput {
                            text: txt.clone(),
                            target_hint: None,
                        },
                    );
                }
                _ => {}
            }
        }

        // 3. Dwell / hesitation detection
        if let Some(pos) = self.last_pointer_pos
            && !self.dwell_reported_for_pos
            && !ignore_rect.is_some_and(|r| r.contains(pos))
        {
            let dwell = t_ms.saturating_sub(self.last_pointer_move_ms);
            if dwell >= self.config.dwell_threshold_ms {
                self.dwell_reported_for_pos = true;
                self.session.record_event(
                    t_ms,
                    WatchEventKind::PointerDwell {
                        x: pos.x,
                        y: pos.y,
                        dwell_ms: dwell,
                        target_text: None,
                    },
                );
            }
        }

        // 4. Observe app context state diffs & runtime logs
        let before_diffs = self.session.response_count();
        self.session.observe_app_context(t_ms, app_context);
        self.session.observe_app_events(t_ms, app_events);
        if self.config.auto_keyframes
            && self.session.response_count() > before_diffs
            && trigger_keyframe.is_none()
        {
            trigger_keyframe = Some("state_change".to_owned());
        }

        // 5. Decide whether to capture a throttled Retina keyframe
        let pending = self.pending_keyframe_label.take().or(trigger_keyframe);
        if let Some(label) = pending
            && self.keyframes_taken < self.config.max_keyframes
            && (self.keyframes_taken == 0
                || t_ms.saturating_sub(self.last_keyframe_ms)
                    >= self.config.keyframe_min_interval_ms)
        {
            self.last_keyframe_ms = t_ms;
            return Some(label);
        }
        None
    }

    /// Saves a screenshot frame captured for a pending keyframe request and computes pixel delta %.
    pub fn record_screenshot_frame(
        &mut self,
        label: &str,
        width_px: u32,
        height_px: u32,
        rgba: Vec<u8>,
        out_dir: &Path,
    ) {
        let t_ms = self.elapsed_ms();
        let delta_pct = self
            .last_keyframe_rgba
            .as_deref()
            .and_then(|prev| compute_rgba_change_ratio(prev, &rgba));
        self.last_keyframe_rgba = Some(rgba.clone());

        let dir = out_dir.join(&self.session.session_id);
        if fs::create_dir_all(&dir).is_ok() {
            self.keyframes_taken += 1;
            let filename = format!("kf-{:02}-{label}.png", self.keyframes_taken);
            let path = dir.join(filename);
            if image::save_buffer(&path, &rgba, width_px, height_px, image::ColorType::Rgba8)
                .is_ok()
            {
                let _ = crate::sandbox::set_private_file_permissions(&path);
                self.session
                    .record_keyframe(t_ms, label, path, width_px, height_px, delta_pct);
            }
        }
    }

    fn flush_pointer_path(&mut self, _t_ms: u64) {
        if self.path_samples.len() < 2 {
            return;
        }
        let samples = std::mem::take(&mut self.path_samples);
        let mut total_dist = 0.0_f32;
        let mut max_vel = 0.0_f32;
        for pair in samples.windows(2) {
            let dt_s = ((pair[1][0] - pair[0][0]) / 1000.0).max(0.001);
            let dx = pair[1][1] - pair[0][1];
            let dy = pair[1][2] - pair[0][2];
            let dist = (dx * dx + dy * dy).sqrt();
            total_dist += dist;
            let vel = dist / dt_s;
            if vel > max_vel {
                max_vel = vel;
            }
        }
        let total_dt_s =
            ((samples.last().unwrap()[0] - samples.first().unwrap()[0]) / 1000.0).max(0.001);
        let avg_vel = total_dist / total_dt_s;
        let ts = samples.last().unwrap()[0].max(0.0) as u64;
        self.session.record_event(
            ts,
            WatchEventKind::PointerPath {
                samples,
                total_distance_px: total_dist,
                avg_velocity_px_s: avg_vel,
                max_velocity_px_s: max_vel,
            },
        );
    }

    /// Finalizes the live observer into a [`WatchBundle`].
    #[must_use]
    pub fn finish(mut self) -> WatchBundle {
        let t_ms = self.elapsed_ms();
        self.flush_pointer_path(t_ms);
        self.session.finalize(t_ms)
    }
}

#[cfg(feature = "egui")]
fn modifier_names(m: egui::Modifiers) -> Vec<String> {
    let mut out = Vec::new();
    if m.command {
        out.push("cmd".to_owned());
    }
    if m.ctrl && !m.command {
        out.push("ctrl".to_owned());
    }
    if m.alt {
        out.push("alt".to_owned());
    }
    if m.shift {
        out.push("shift".to_owned());
    }
    out
}

/// Canonical `SpeechSpan` import re-check (unused-import guard if compiled without voice consumers).
#[allow(dead_code)]
fn _speech_span_marker(_: &SpeechSpan) {}
