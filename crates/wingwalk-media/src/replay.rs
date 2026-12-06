#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

/// Deterministic frame presentation timing preserved even when consecutive static frames are
/// deduplicated (fixing legacy `video.rs` `Mp4H264` dropping `delay_ms` during static holds).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FrameDelay {
    pub unique_frame_index: u32,
    pub pts_ms: u64,
    pub duration_ms: u64,
    pub cfr_repeat_count: u32,
}

/// Records deduplicated frame timings while guaranteeing CFR (`Mp4H264`) and VFR (`APNG`/`GIF`)
/// duration fidelity within `<= ±1 frame`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayTimeline {
    frame_interval_ms: u64,
    entries: Vec<FrameDelay>,
    total_rendered_frames: u32,
    total_duration_ms: u64,
}

impl ReplayTimeline {
    /// Creates a new timeline targeting `fps` frames per second.
    #[must_use]
    pub fn new(fps: u32) -> Self {
        let clamped_fps = fps.max(1);
        let frame_interval_ms = (1000 / u64::from(clamped_fps)).max(1);
        Self {
            frame_interval_ms,
            entries: Vec::new(),
            total_rendered_frames: 0,
            total_duration_ms: 0,
        }
    }

    /// Records a newly rendered frame: if `is_duplicate` is true and an entry exists, extends the
    /// previous frame's `duration_ms` and `cfr_repeat_count` instead of dropping time.
    pub fn push_frame(&mut self, is_duplicate: bool) -> u32 {
        self.total_rendered_frames = self.total_rendered_frames.saturating_add(1);
        if is_duplicate && let Some(last) = self.entries.last_mut() {
            last.duration_ms = last.duration_ms.saturating_add(self.frame_interval_ms);
            last.cfr_repeat_count = last.cfr_repeat_count.saturating_add(1);
            self.total_duration_ms = self
                .total_duration_ms
                .saturating_add(self.frame_interval_ms);
            return last.unique_frame_index;
        }
        let idx = self.entries.len() as u32;
        self.entries.push(FrameDelay {
            unique_frame_index: idx,
            pts_ms: self.total_duration_ms,
            duration_ms: self.frame_interval_ms,
            cfr_repeat_count: 1,
        });
        self.total_duration_ms = self
            .total_duration_ms
            .saturating_add(self.frame_interval_ms);
        idx
    }

    /// VFR entries (`pts_ms` + `duration_ms`) for APNG, GIF, or VFR MP4 muxers.
    #[must_use]
    pub fn entries(&self) -> &[FrameDelay] {
        &self.entries
    }

    /// Expands deduplicated entries into exact CFR frame indices for constant-frame-rate encoders
    /// (`ffmpeg -f rawvideo -r <fps>`) so static holds preserve exact playback duration.
    #[must_use]
    pub fn expand_cfr_indices(&self) -> Vec<u32> {
        let mut out = Vec::with_capacity(self.total_rendered_frames as usize);
        for e in &self.entries {
            for _ in 0..e.cfr_repeat_count {
                out.push(e.unique_frame_index);
            }
        }
        out
    }

    #[must_use]
    pub const fn total_rendered_frames(&self) -> u32 {
        self.total_rendered_frames
    }

    #[must_use]
    pub const fn unique_frames(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub const fn total_duration_ms(&self) -> u64 {
        self.total_duration_ms
    }
}
