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

const fn default_fps() -> u32 {
    30
}

const fn tick_to_ms(tick: u64, fps: u32) -> u64 {
    let f = if fps == 0 { 1 } else { fps as u64 };
    tick.saturating_mul(1000).saturating_add(f / 2) / f
}

/// Records deduplicated frame timings using exact rational tick-to-millisecond arithmetic
/// (`(tick * 1000 + fps/2) / fps`), guaranteeing CFR (`Mp4H264`) and VFR (`APNG`/`GIF`)
/// duration fidelity within `<= ±1 frame` even for non-divisor frame rates (24/30/60 fps).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayTimeline {
    #[serde(default = "default_fps")]
    fps: u32,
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
            fps: clamped_fps,
            frame_interval_ms,
            entries: Vec::new(),
            total_rendered_frames: 0,
            total_duration_ms: 0,
        }
    }

    /// Records a newly rendered frame: if `is_duplicate` is true and an entry exists, extends the
    /// previous frame's `duration_ms` and `cfr_repeat_count` instead of dropping time.
    pub fn push_frame(&mut self, is_duplicate: bool) -> u32 {
        let fps = if self.fps > 0 {
            self.fps
        } else {
            (1000 / self.frame_interval_ms.max(1)).max(1) as u32
        };
        let prev_tick = u64::from(self.total_rendered_frames);
        let next_tick = prev_tick.saturating_add(1);
        let next_ms = tick_to_ms(next_tick, fps);
        self.total_rendered_frames = self.total_rendered_frames.saturating_add(1);

        if is_duplicate && let Some(last) = self.entries.last_mut() {
            last.cfr_repeat_count = last.cfr_repeat_count.saturating_add(1);
            last.duration_ms = next_ms.saturating_sub(last.pts_ms);
            self.total_duration_ms = next_ms;
            return last.unique_frame_index;
        }
        let idx = u32::try_from(self.entries.len()).unwrap_or(u32::MAX);
        let pts_ms = tick_to_ms(prev_tick, fps);
        let duration_ms = next_ms.saturating_sub(pts_ms);
        self.entries.push(FrameDelay {
            unique_frame_index: idx,
            pts_ms,
            duration_ms,
            cfr_repeat_count: 1,
        });
        self.total_duration_ms = next_ms;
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
