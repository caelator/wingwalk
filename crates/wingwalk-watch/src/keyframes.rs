#![forbid(unsafe_code)]

use crate::anomalies::{CausalAnomaly, CausalAnomalyKind};
use crate::graph::WatchCausalGraph;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::PathBuf;
use wingwalk_protocol::{Severity, WatchEventKind};

/// Budget and proximity windows governing salience-based keyframe selection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyframeBudget {
    /// Hard maximum number of keyframes/crops returned for multimodal model attachment.
    pub max_keyframes: usize,
    /// Proximity window (ms) linking a keyframe to a detected anomaly.
    pub anomaly_window_ms: u64,
    /// Proximity window (ms) linking a keyframe to a voice narration span.
    pub voice_window_ms: u64,
}

impl Default for KeyframeBudget {
    fn default() -> Self {
        Self {
            max_keyframes: 4,
            anomaly_window_ms: 1_500,
            voice_window_ms: 1_500,
        }
    }
}

/// Primary reason a keyframe was selected into the multimodal budget.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyframeReason {
    RegionHighlight,
    AnomalyContext(CausalAnomalyKind),
    VoiceNarration,
    VisualChange,
    Baseline,
}

/// Deduplicated, budget-bounded keyframe ready for sandbox staging and multimodal dispatch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SelectedKeyframe {
    pub seq: u64,
    pub t_ms: u64,
    pub label: String,
    pub png_path: PathBuf,
    pub width_px: u32,
    pub height_px: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_sha256: Option<String>,
    pub reason: KeyframeReason,
    pub priority_score: u32,
}

#[derive(Clone, Debug)]
struct Candidate {
    seq: u64,
    t_ms: u64,
    label: String,
    png_path: PathBuf,
    width_px: u32,
    height_px: u32,
    changed_ratio_pct: u16,
    content_sha256: Option<String>,
    is_region_highlight: bool,
    dedup_key: String,
}

/// Selects up to `budget.max_keyframes` deduplicated keyframes prioritized around explicit
/// `RegionHighlight` captures, detected causal anomalies (covering distinct anomalies first),
/// voice narration spans, and visual change magnitude.
///
/// Guarantees:
/// - No two returned keyframes share the same `content_sha256` or normalized `png_path`
///   (eliminating duplicate crop/full double-staging).
/// - Output length is strictly `<= budget.max_keyframes`.
/// - Output is sorted chronologically by `(t_ms, seq)` for coherent multimodal replay.
#[must_use]
pub fn select_salient_keyframes(
    graph: &WatchCausalGraph,
    anomalies: &[CausalAnomaly],
    budget: KeyframeBudget,
) -> Vec<SelectedKeyframe> {
    if budget.max_keyframes == 0 {
        return Vec::new();
    }

    let mut raw_candidates: Vec<Candidate> = Vec::new();
    let mut voice_spans: Vec<(u64, u64)> = Vec::new();

    for node in graph.nodes() {
        match &node.kind {
            WatchEventKind::VoiceTranscript { .. } => {
                voice_spans.push((node.start_ms, node.end_ms));
            }
            WatchEventKind::Keyframe {
                label,
                png_path,
                width_px,
                height_px,
                changed_ratio_pct,
            } => {
                let dedup_key = dedup_key_for(node.meta.content_sha256.as_deref(), png_path);
                raw_candidates.push(Candidate {
                    seq: node.seq,
                    t_ms: node.start_ms,
                    label: label.clone(),
                    png_path: png_path.clone(),
                    width_px: *width_px,
                    height_px: *height_px,
                    changed_ratio_pct: changed_ratio_pct.unwrap_or(0),
                    content_sha256: node.meta.content_sha256.clone(),
                    is_region_highlight: false,
                    dedup_key,
                });
            }
            WatchEventKind::RegionHighlight {
                visual: Some(vis),
                note,
                ..
            } => {
                let base_label = note
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or("region-highlight");
                let crop_key =
                    dedup_key_for(node.meta.content_sha256.as_deref(), &vis.crop_png_path);
                raw_candidates.push(Candidate {
                    seq: node.seq,
                    t_ms: node.start_ms,
                    label: format!("{base_label}:crop"),
                    png_path: vis.crop_png_path.clone(),
                    width_px: vis.crop_width_px,
                    height_px: vis.crop_height_px,
                    changed_ratio_pct: 100,
                    content_sha256: node.meta.content_sha256.clone(),
                    is_region_highlight: true,
                    dedup_key: crop_key.clone(),
                });
                // Only add annotated_full_png_path if it is genuinely distinct from crop_png_path!
                let full_key = dedup_key_for(None, &vis.annotated_full_png_path);
                if vis.annotated_full_png_path != vis.crop_png_path && full_key != crop_key {
                    raw_candidates.push(Candidate {
                        seq: node.seq,
                        t_ms: node.start_ms,
                        label: format!("{base_label}:full"),
                        png_path: vis.annotated_full_png_path.clone(),
                        width_px: vis.full_width_px,
                        height_px: vis.full_height_px,
                        changed_ratio_pct: 50,
                        content_sha256: None,
                        is_region_highlight: true,
                        dedup_key: full_key,
                    });
                }
            }
            _ => {}
        }
    }

    if raw_candidates.is_empty() {
        return Vec::new();
    }

    // Deduplicate candidates before scoring, preferring region highlights and higher visual change.
    let mut deduped: Vec<Candidate> = Vec::new();
    let mut seen_keys: BTreeSet<String> = BTreeSet::new();
    let mut seen_paths: BTreeSet<PathBuf> = BTreeSet::new();
    raw_candidates.sort_by(|a, b| {
        b.is_region_highlight
            .cmp(&a.is_region_highlight)
            .then_with(|| b.changed_ratio_pct.cmp(&a.changed_ratio_pct))
            .then_with(|| a.t_ms.cmp(&b.t_ms))
            .then_with(|| a.seq.cmp(&b.seq))
    });
    for c in raw_candidates {
        if seen_keys.contains(&c.dedup_key) || seen_paths.contains(&c.png_path) {
            continue;
        }
        seen_keys.insert(c.dedup_key.clone());
        seen_paths.insert(c.png_path.clone());
        deduped.push(c);
    }

    // Score each deduplicated candidate and greedily cover distinct anomalies first.
    let mut selected: Vec<SelectedKeyframe> = Vec::new();
    let mut picked_indices: BTreeSet<usize> = BTreeSet::new();
    let mut covered_anomalies: BTreeSet<usize> = BTreeSet::new();

    // Pass 1: Explicit RegionHighlight captures (highest user intent).
    let mut region_indices: Vec<usize> = deduped
        .iter()
        .enumerate()
        .filter(|(_, c)| c.is_region_highlight)
        .map(|(i, _)| i)
        .collect();
    region_indices.sort_by_key(|&i| (deduped[i].t_ms, deduped[i].seq));
    for i in region_indices {
        if selected.len() >= budget.max_keyframes {
            break;
        }
        let c = &deduped[i];
        picked_indices.insert(i);
        mark_covered_anomalies(
            anomalies,
            c.t_ms,
            budget.anomaly_window_ms,
            &mut covered_anomalies,
        );
        selected.push(to_selected(c, KeyframeReason::RegionHighlight, 1_000));
    }

    // Pass 2: One closest keyframe per uncovered anomaly (Critical -> Warn -> Info).
    let mut anomaly_order: Vec<usize> = (0..anomalies.len()).collect();
    anomaly_order.sort_by(|&a, &b| {
        anomalies[b]
            .severity
            .cmp(&anomalies[a].severity)
            .then_with(|| anomalies[a].t_ms.cmp(&anomalies[b].t_ms))
    });
    for a_idx in anomaly_order {
        if selected.len() >= budget.max_keyframes {
            break;
        }
        if covered_anomalies.contains(&a_idx) {
            continue;
        }
        let anom = &anomalies[a_idx];
        let best = deduped
            .iter()
            .enumerate()
            .filter(|(i, _)| !picked_indices.contains(i))
            .filter_map(|(i, c)| {
                let dist = c.t_ms.abs_diff(anom.t_ms);
                (dist <= budget.anomaly_window_ms).then_some((i, dist))
            })
            .min_by_key(|&(i, dist)| (dist, deduped[i].seq));

        if let Some((i, dist)) = best {
            let c = &deduped[i];
            picked_indices.insert(i);
            mark_covered_anomalies(
                anomalies,
                c.t_ms,
                budget.anomaly_window_ms,
                &mut covered_anomalies,
            );
            let sev_bonus = match anom.severity {
                Severity::Critical => 900,
                Severity::Warn => 750,
                Severity::Info => 600,
            };
            let proximity = 100_u32
                .saturating_sub(((dist * 100) / budget.anomaly_window_ms.max(1)).min(100) as u32);
            selected.push(to_selected(
                c,
                KeyframeReason::AnomalyContext(anom.kind),
                sev_bonus + proximity,
            ));
        }
    }

    // Pass 3: Remaining slots ranked by voice narration overlap, visual delta, and baseline recency.
    if selected.len() < budget.max_keyframes {
        let mut remaining: Vec<(u32, KeyframeReason, usize)> = deduped
            .iter()
            .enumerate()
            .filter(|(i, _)| !picked_indices.contains(i))
            .map(|(i, c)| {
                let near_voice = voice_spans.iter().any(|&(vs, ve)| {
                    let s = vs.saturating_sub(budget.voice_window_ms);
                    let e = ve.saturating_add(budget.voice_window_ms);
                    c.t_ms >= s && c.t_ms <= e
                });
                if near_voice {
                    let score = 500 + u32::from(c.changed_ratio_pct.min(100));
                    (score, KeyframeReason::VoiceNarration, i)
                } else if c.changed_ratio_pct > 0 {
                    let score = 200 + u32::from(c.changed_ratio_pct.min(100));
                    (score, KeyframeReason::VisualChange, i)
                } else {
                    (100, KeyframeReason::Baseline, i)
                }
            })
            .collect();

        remaining.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| deduped[b.2].t_ms.cmp(&deduped[a.2].t_ms))
                .then_with(|| deduped[a.2].seq.cmp(&deduped[b.2].seq))
        });

        for (score, reason, i) in remaining {
            if selected.len() >= budget.max_keyframes {
                break;
            }
            picked_indices.insert(i);
            selected.push(to_selected(&deduped[i], reason, score));
        }
    }

    selected.sort_by_key(|k| (k.t_ms, k.seq));
    selected
}

fn mark_covered_anomalies(
    anomalies: &[CausalAnomaly],
    kf_t_ms: u64,
    window_ms: u64,
    covered: &mut BTreeSet<usize>,
) {
    for (idx, a) in anomalies.iter().enumerate() {
        if kf_t_ms.abs_diff(a.t_ms) <= window_ms {
            covered.insert(idx);
        }
    }
}

fn to_selected(c: &Candidate, reason: KeyframeReason, priority_score: u32) -> SelectedKeyframe {
    SelectedKeyframe {
        seq: c.seq,
        t_ms: c.t_ms,
        label: c.label.clone(),
        png_path: c.png_path.clone(),
        width_px: c.width_px,
        height_px: c.height_px,
        content_sha256: c.content_sha256.clone(),
        reason,
        priority_score,
    }
}

fn dedup_key_for(sha256: Option<&str>, path: &std::path::Path) -> String {
    if let Some(hash) = sha256.map(str::trim).filter(|s| !s.is_empty()) {
        format!("sha256:{}", hash.to_ascii_lowercase())
    } else {
        format!("path:{}", path.to_string_lossy())
    }
}
