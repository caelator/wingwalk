#![forbid(unsafe_code)]

use crate::council::Severity;
use crate::surface::VisualAttachment;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::PathBuf;

/// Causal Watch Me timeline event with monotonic sequence number and session-relative timestamp.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WatchEvent {
    pub seq: u64,
    pub t_ms: u64,
    #[serde(flatten)]
    pub kind: WatchEventKind,
}

/// Strongly-typed causal action/response event emitted by native `egui`, browser extension, or widget.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WatchEventKind {
    PointerClick {
        x: f32,
        y: f32,
        button: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target: Option<String>,
    },
    PointerMove {
        x: f32,
        y: f32,
    },
    KeyPress {
        key: String,
        #[serde(default)]
        modifiers: Vec<String>,
        #[serde(default)]
        redacted: bool,
    },
    Scroll {
        dx: f32,
        dy: f32,
    },
    RouteChange {
        from: String,
        to: String,
    },
    DomMutation {
        summary: String,
        node_count: usize,
    },
    NetworkRequest {
        method: String,
        url: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        status: Option<u16>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        duration_ms: Option<u64>,
    },
    NetworkError {
        method: String,
        url: String,
        message: String,
    },
    ConsoleLog {
        level: String,
        message: String,
    },
    AppLog {
        level: String,
        source: String,
        message: String,
    },
    StateDiff {
        path: String,
        before: Value,
        after: Value,
    },
    FrameTiming {
        dt_ms: f32,
    },
    LayoutShift {
        score: f32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        selector: Option<String>,
    },
    Keyframe {
        label: String,
        png_path: PathBuf,
        width_px: u32,
        height_px: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        changed_ratio_pct: Option<u16>,
    },
    RegionHighlight {
        x_pt: f32,
        y_pt: f32,
        width_pt: f32,
        height_pt: f32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        visual: Option<VisualAttachment>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        note: Option<String>,
    },
    VoiceTranscript {
        start_ms: u64,
        end_ms: u64,
        text: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        confidence: Option<f32>,
        #[serde(default)]
        is_final: bool,
    },
    Custom {
        name: String,
        payload: Value,
    },
}

/// Automatically detected causal/UX anomaly categories in Watch Me sessions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnomalyKind {
    DeadClick,
    RageClick,
    FrameJank,
    LayoutShift,
    NetworkFailure,
    ConsoleError,
    AppError,
    Hesitation,
}

/// Concrete anomaly detected from a [`WatchEvent`] sequence.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DetectedAnomaly {
    pub kind: AnomalyKind,
    pub severity: Severity,
    pub t_ms: u64,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_seqs: Vec<u64>,
}
