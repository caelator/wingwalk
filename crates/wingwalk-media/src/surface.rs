#![forbid(unsafe_code)]

use crate::error::{MediaError, Result};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use wingwalk_protocol::{SurfaceKind, VisualAttachment};

/// Maximum single frame payload accepted across live surfaces (16 MiB).
pub const MAX_SURFACE_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Pixel layout stored in [`FramePlanes`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PixelFormat {
    Rgba8,
    Bgra8,
    Nv12 { y_stride: u32, uv_stride: u32 },
}

/// Alpha compositing convention for a frame.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlphaMode {
    #[default]
    Opaque,
    Straight,
    Premultiplied,
}

/// Immutable backing planes for a [`FrameHandle`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FramePlanes {
    Packed(Vec<u8>),
    Nv12 {
        y: Vec<u8>,
        uv: Vec<u8>,
        y_stride: u32,
        uv_stride: u32,
    },
}

impl FramePlanes {
    /// Total byte length across all planes.
    #[must_use]
    pub fn byte_len(&self) -> usize {
        match self {
            Self::Packed(b) => b.len(),
            Self::Nv12 { y, uv, .. } => y.len().saturating_add(uv.len()),
        }
    }

    /// Returns packed RGBA/BGRA slice if this frame uses packed storage.
    #[must_use]
    pub fn as_packed(&self) -> Option<&[u8]> {
        match self {
            Self::Packed(b) => Some(b.as_slice()),
            Self::Nv12 { .. } => None,
        }
    }
}

/// Zero-copy, `Arc`-shared frame handle exchanged between capture, GPU viewport, Watch Me, and export.
#[derive(Debug, PartialEq, Eq)]
pub struct FrameHandle {
    pub seq: u64,
    pub session_ms: u64,
    pub width: u32,
    pub height: u32,
    pub format: PixelFormat,
    pub alpha_mode: AlphaMode,
    pub planes: FramePlanes,
}

/// Two-plane NV12 (`Y` luma + interleaved `UV` chroma) buffer bundle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Nv12Planes {
    pub y: Vec<u8>,
    pub uv: Vec<u8>,
    pub y_stride: u32,
    pub uv_stride: u32,
}

impl FrameHandle {
    /// Constructs a validated tightly-packed RGBA8 [`FrameHandle`].
    pub fn new_rgba(
        seq: u64,
        session_ms: u64,
        width: u32,
        height: u32,
        alpha_mode: AlphaMode,
        rgba: Vec<u8>,
    ) -> Result<Self> {
        let expected = (width as usize)
            .checked_mul(height as usize)
            .and_then(|px| px.checked_mul(4))
            .ok_or(MediaError::InvalidFrameBuffer {
                width,
                height,
                expected_bytes: usize::MAX,
                actual_bytes: rgba.len(),
            })?;
        if width == 0 || height == 0 || rgba.len() != expected {
            return Err(MediaError::InvalidFrameBuffer {
                width,
                height,
                expected_bytes: expected,
                actual_bytes: rgba.len(),
            });
        }
        if rgba.len() > MAX_SURFACE_FRAME_BYTES {
            return Err(MediaError::FrameTooLarge {
                actual: rgba.len(),
                limit: MAX_SURFACE_FRAME_BYTES,
            });
        }
        Ok(Self {
            seq,
            session_ms,
            width,
            height,
            format: PixelFormat::Rgba8,
            alpha_mode,
            planes: FramePlanes::Packed(rgba),
        })
    }

    /// Constructs a validated NV12 two-plane (`Y` + interleaved `UV`) [`FrameHandle`].
    pub fn new_nv12(
        seq: u64,
        session_ms: u64,
        width: u32,
        height: u32,
        planes: Nv12Planes,
    ) -> Result<Self> {
        let Nv12Planes {
            y,
            uv,
            y_stride,
            uv_stride,
        } = planes;
        let min_uv_stride = width.div_ceil(2).saturating_mul(2);
        if width == 0 || height == 0 || y_stride < width || uv_stride < min_uv_stride {
            return Err(MediaError::InvalidFrameBuffer {
                width,
                height,
                expected_bytes: 0,
                actual_bytes: y.len().saturating_add(uv.len()),
            });
        }
        let Some(expected_y) = (y_stride as usize).checked_mul(height as usize) else {
            return Err(MediaError::InvalidFrameBuffer {
                width,
                height,
                expected_bytes: usize::MAX,
                actual_bytes: y.len().saturating_add(uv.len()),
            });
        };
        let Some(expected_uv) = (uv_stride as usize).checked_mul((height as usize).div_ceil(2))
        else {
            return Err(MediaError::InvalidFrameBuffer {
                width,
                height,
                expected_bytes: usize::MAX,
                actual_bytes: y.len().saturating_add(uv.len()),
            });
        };
        if y.len() < expected_y || uv.len() < expected_uv {
            return Err(MediaError::InvalidFrameBuffer {
                width,
                height,
                expected_bytes: expected_y.saturating_add(expected_uv),
                actual_bytes: y.len().saturating_add(uv.len()),
            });
        }
        let Some(total) = y.len().checked_add(uv.len()) else {
            return Err(MediaError::FrameTooLarge {
                actual: usize::MAX,
                limit: MAX_SURFACE_FRAME_BYTES,
            });
        };
        if total > MAX_SURFACE_FRAME_BYTES {
            return Err(MediaError::FrameTooLarge {
                actual: total,
                limit: MAX_SURFACE_FRAME_BYTES,
            });
        }
        Ok(Self {
            seq,
            session_ms,
            width,
            height,
            format: PixelFormat::Nv12 {
                y_stride,
                uv_stride,
            },
            alpha_mode: AlphaMode::Opaque,
            planes: FramePlanes::Nv12 {
                y,
                uv,
                y_stride,
                uv_stride,
            },
        })
    }
}

/// Lightweight telemetry snapshot produced by [`FrameSlot::telemetry`] with **0 bytes** of pixel copying.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SurfaceTelemetry {
    pub connected: bool,
    pub seq: u64,
    pub frames_received: u64,
    pub frames_dropped: u64,
    pub width: u32,
    pub height: u32,
    pub fps_x10: u32,
    #[serde(default)]
    pub last_frame_ms: u64,
    pub backend_label: String,
    pub last_error: Option<String>,
}

/// Callback invoked when a new frame arrives (e.g. wired to `egui::Context::request_repaint`).
pub type RepaintWaker = Arc<dyn Fn() + Send + Sync>;

/// Bounded 1-frame zero-copy overwrite slot with atomic metadata and true drop accounting.
///
/// Unlike legacy `LatestFrameSlot`, [`FrameSlot`] stores `Arc<FrameHandle>` (so UI consumption
/// clones only an 8-byte pointer, never 8 MiB of RGBA pixels), keeps `(width, height, seq, dropped)`
/// in atomics so `telemetry()` performs **0 pixel copies**, and only counts a frame as dropped when
/// a newer frame overwrites an unpresented previous frame (`prev_seq > presented_seq`).
#[derive(Clone)]
pub struct FrameSlot {
    slot: Arc<Mutex<Option<Arc<FrameHandle>>>>,
    waker: Arc<Mutex<Option<RepaintWaker>>>,
    recent_push_times: Arc<Mutex<VecDeque<Instant>>>,
    produced_seq: Arc<AtomicU64>,
    presented_seq: Arc<AtomicU64>,
    frames_received: Arc<AtomicU64>,
    frames_dropped: Arc<AtomicU64>,
    width: Arc<AtomicU32>,
    height: Arc<AtomicU32>,
    fps_x10: Arc<AtomicU32>,
    last_frame_ms: Arc<AtomicU64>,
    connected: Arc<AtomicBool>,
    backend_label: Arc<Mutex<String>>,
    last_error: Arc<Mutex<Option<String>>>,
}

impl Default for FrameSlot {
    fn default() -> Self {
        Self::new("unknown")
    }
}

impl FrameSlot {
    /// Creates an empty [`FrameSlot`].
    #[must_use]
    pub fn new(backend_label: impl Into<String>) -> Self {
        Self {
            slot: Arc::new(Mutex::new(None)),
            waker: Arc::new(Mutex::new(None)),
            recent_push_times: Arc::new(Mutex::new(VecDeque::with_capacity(64))),
            produced_seq: Arc::new(AtomicU64::new(0)),
            presented_seq: Arc::new(AtomicU64::new(0)),
            frames_received: Arc::new(AtomicU64::new(0)),
            frames_dropped: Arc::new(AtomicU64::new(0)),
            width: Arc::new(AtomicU32::new(0)),
            height: Arc::new(AtomicU32::new(0)),
            fps_x10: Arc::new(AtomicU32::new(0)),
            last_frame_ms: Arc::new(AtomicU64::new(0)),
            connected: Arc::new(AtomicBool::new(false)),
            backend_label: Arc::new(Mutex::new(backend_label.into())),
            last_error: Arc::new(Mutex::new(None)),
        }
    }

    /// Registers an event-driven UI repaint waker called whenever a new frame is published.
    pub fn set_repaint_waker(&self, waker: RepaintWaker) {
        *self.waker.lock().unwrap_or_else(|e| e.into_inner()) = Some(waker);
    }

    /// Invalidate pixels and per-source telemetry before another source can attach.
    pub fn clear(&self) {
        let mut slot = self.slot.lock().unwrap_or_else(|e| e.into_inner());
        *slot = None;
        self.recent_push_times
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        for field in [
            &self.produced_seq,
            &self.presented_seq,
            &self.frames_received,
            &self.frames_dropped,
            &self.last_frame_ms,
        ] {
            field.store(0, Ordering::Release);
        }
        for field in [&self.width, &self.height, &self.fps_x10] {
            field.store(0, Ordering::Release);
        }
        self.set_status(false, None);
    }

    /// Publishes a new immutable `Arc<FrameHandle>`, updating slot storage before releasing
    /// `produced_seq` so concurrent `latest_if_newer` readers never observe a stale `None`.
    pub fn push(&self, frame: Arc<FrameHandle>) {
        let new_seq = frame.seq;
        let width = frame.width;
        let height = frame.height;

        {
            let mut guard = self.slot.lock().unwrap_or_else(|e| e.into_inner());
            *guard = Some(frame);
        }

        self.width.store(width, Ordering::Relaxed);
        self.height.store(height, Ordering::Relaxed);
        self.frames_received.fetch_add(1, Ordering::Relaxed);
        self.last_frame_ms
            .store(wingwalk_core::now_ms(), Ordering::Relaxed);
        self.connected.store(true, Ordering::Relaxed);
        self.record_fps_sample(Instant::now());

        let prev_seq = self.produced_seq.swap(new_seq, Ordering::AcqRel);
        let presented = self.presented_seq.load(Ordering::Acquire);
        if prev_seq > 0 && prev_seq > presented {
            self.frames_dropped.fetch_add(1, Ordering::Relaxed);
        }

        if let Some(waker) = self.waker.lock().unwrap_or_else(|e| e.into_inner()).clone() {
            waker();
        }
    }

    /// Returns `Some(Arc<FrameHandle>)` only if a frame newer than `last_seq` is available,
    /// marking it presented so subsequent pushes do not falsely count it as dropped.
    #[must_use]
    pub fn latest_if_newer(&self, last_seq: u64) -> Option<Arc<FrameHandle>> {
        if self.produced_seq.load(Ordering::Acquire) <= last_seq {
            return None;
        }
        let frame = {
            let guard = self.slot.lock().unwrap_or_else(|e| e.into_inner());
            guard.as_ref().filter(|f| f.seq > last_seq).cloned()
        };
        if let Some(ref f) = frame {
            self.presented_seq.fetch_max(f.seq, Ordering::AcqRel);
        }
        frame
    }

    /// Returns an `Arc` reference to the latest frame without copying pixel bytes.
    #[must_use]
    pub fn latest_ref(&self) -> Option<Arc<FrameHandle>> {
        self.slot
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .cloned()
    }

    /// Sets connection status and optional error string.
    pub fn set_status(&self, connected: bool, err: Option<String>) {
        self.connected.store(connected, Ordering::Relaxed);
        if !connected {
            self.fps_x10.store(0, Ordering::Relaxed);
        }
        let mut guard = self.last_error.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(msg) = err {
            *guard = Some(msg);
        } else if connected {
            *guard = None;
        }
    }

    /// Reads telemetry strictly from atomics and lightweight metadata (0 pixel bytes cloned),
    /// decaying `fps_x10` to `0` when disconnected or idle for more than 2 seconds.
    #[must_use]
    pub fn telemetry(&self) -> SurfaceTelemetry {
        let connected = self.connected.load(Ordering::Relaxed);
        let fps_x10 = if !connected {
            self.fps_x10.store(0, Ordering::Relaxed);
            0
        } else {
            let idle = {
                let times = self
                    .recent_push_times
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                times
                    .back()
                    .is_none_or(|t| Instant::now().duration_since(*t) > Duration::from_secs(2))
            };
            if idle {
                self.fps_x10.store(0, Ordering::Relaxed);
                0
            } else {
                self.fps_x10.load(Ordering::Relaxed)
            }
        };
        SurfaceTelemetry {
            connected,
            seq: self.produced_seq.load(Ordering::Acquire),
            frames_received: self.frames_received.load(Ordering::Relaxed),
            frames_dropped: self.frames_dropped.load(Ordering::Relaxed),
            width: self.width.load(Ordering::Relaxed),
            height: self.height.load(Ordering::Relaxed),
            fps_x10,
            last_frame_ms: self.last_frame_ms.load(Ordering::Relaxed),
            backend_label: self
                .backend_label
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
            last_error: self
                .last_error
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
        }
    }

    fn record_fps_sample(&self, now: Instant) {
        let mut times = self
            .recent_push_times
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        times.push_back(now);
        while times
            .front()
            .is_some_and(|t| now.duration_since(*t) > Duration::from_secs(2))
        {
            times.pop_front();
        }
        let fps_x10 = if times.len() >= 2 {
            let span = now.duration_since(times[0]).as_secs_f32().max(0.05);
            (((times.len() - 1) as f32 / span) * 10.0).round() as u32
        } else {
            0
        };
        self.fps_x10.store(fps_x10, Ordering::Relaxed);
    }
}

/// Capabilities advertised by a [`CaptureSource`] / [`LiveSurface`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SurfaceCapabilities {
    pub supports_pointer_input: bool,
    pub supports_keyboard_input: bool,
    pub supports_video_backdrop: bool,
    pub supports_dom_telemetry: bool,
    pub supports_pty_stream: bool,
}

/// Normalized policy-gated input event dispatched to a [`LiveSurface`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SurfaceInputEvent {
    ClickNorm { nx: f32, ny: f32 },
    Scroll { dx: f32, dy: f32 },
    KeyPress { key: String },
    TypeText { text: String, submit: bool },
    Navigate { url: String },
    CtrlC,
}

/// Unified read-only capture source across all 6 live surface types.
pub trait CaptureSource: Send + Sync {
    fn label(&self) -> &str;
    fn kind(&self) -> SurfaceKind;
    fn capabilities(&self) -> SurfaceCapabilities;
    fn frame_slot(&self) -> &FrameSlot;

    fn latest_frame(&self) -> Option<Arc<FrameHandle>> {
        self.frame_slot().latest_ref()
    }

    fn telemetry(&self) -> SurfaceTelemetry {
        self.frame_slot().telemetry()
    }
}

/// Interactive live surface extending [`CaptureSource`] with gated input and snapshot export.
pub trait LiveSurface: CaptureSource {
    fn send_input(&self, event: SurfaceInputEvent) -> Result<()>;
    fn snapshot_region(
        &self,
        region_norm: Option<[f32; 4]>,
        out_dir: &Path,
    ) -> Result<VisualAttachment>;
    fn shutdown(&self, deadline: Duration);
}
