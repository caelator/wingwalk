#![forbid(unsafe_code)]

//! Clean-room generic HTTP device stream surface & pluggable [`DeviceMediaAdapter`] trait.
//!
//! Contains ZERO hardcoded TV/Plex/YouTube/gateway domain logic: vendor-specific status parsers or
//! video-backdrop resolvers register externally via [`DeviceMediaAdapter`].

use crate::error::{Result, TransportError};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use wingwalk_media::{
    CaptureSource, FrameHandle, FrameSlot, SurfaceCapabilities, SurfaceTelemetry,
};
use wingwalk_protocol::SurfaceKind;

/// Vendor-neutral video mirror descriptor returned by an optional [`DeviceMediaAdapter`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlaybackMirrorSpec {
    pub media_key: String,
    pub stream_url: String,
    pub seekable: bool,
    pub paused: bool,
    pub position_ms: u64,
    pub duration_ms: u64,
    pub playback_rate: f32,
    pub title: String,
}

/// Pluggable adapter trait decoupling domain-specific device/media status schemas from Wingwalk's
/// core generic device stream transport.
pub trait DeviceMediaAdapter: Send + Sync {
    /// Stable identifier for logging/config selection (e.g. `"generic-noop"`).
    fn adapter_id(&self) -> &str;

    /// Optionally extracts a [`PlaybackMirrorSpec`] from a device's runtime status JSON.
    fn parse_playback(&self, status_json: &str) -> Option<PlaybackMirrorSpec>;
}

/// Default clean-room no-op adapter (no proprietary media-OS assumptions).
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopDeviceMediaAdapter;

impl DeviceMediaAdapter for NoopDeviceMediaAdapter {
    fn adapter_id(&self) -> &str {
        "noop"
    }

    fn parse_playback(&self, _status_json: &str) -> Option<PlaybackMirrorSpec> {
        None
    }
}

/// Validates an HTTP/HTTPS device stream endpoint URL against CRLF/control-char injection.
pub fn validate_device_http_url(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(TransportError::InvalidUrl("URL must be non-empty".into()));
    }
    if trimmed.bytes().any(|b| b.is_ascii_control()) {
        return Err(TransportError::InvalidUrl(
            "URL contains disallowed ASCII control characters (CRLF injection blocked)".into(),
        ));
    }
    let lower = trimmed.to_ascii_lowercase();
    let rest = if let Some(r) = lower.strip_prefix("https://") {
        r
    } else if let Some(r) = lower.strip_prefix("http://") {
        r
    } else {
        return Err(TransportError::InvalidUrl(
            "device stream URL must use http:// or https://".into(),
        ));
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(TransportError::InvalidUrl(
            "device stream URL missing host or contains embedded credentials".into(),
        ));
    }
    Ok(trimmed.to_owned())
}

/// Clean-room generic device stream surface implementing [`CaptureSource`] with lock-free
/// zero-clone `stats()` (`0 B` of pixel memory cloned per telemetry call).
pub struct DeviceSurface {
    label: String,
    frame_url: String,
    slot: FrameSlot,
    adapter: Arc<dyn DeviceMediaAdapter>,
}

impl DeviceSurface {
    /// Creates a new [`DeviceSurface`] validated against CRLF/control-char injection.
    pub fn new(
        label: impl Into<String>,
        frame_url: &str,
        adapter: Arc<dyn DeviceMediaAdapter>,
    ) -> Result<Self> {
        let valid_url = validate_device_http_url(frame_url)?;
        let label = label.into();
        let slot = FrameSlot::new(format!("device:{} ({})", adapter.adapter_id(), valid_url));
        Ok(Self {
            label,
            frame_url: valid_url,
            slot,
            adapter,
        })
    }

    #[must_use]
    pub fn frame_url(&self) -> &str {
        &self.frame_url
    }

    #[must_use]
    pub fn adapter(&self) -> &dyn DeviceMediaAdapter {
        self.adapter.as_ref()
    }

    /// Publishes an immutable zero-copy `Arc<FrameHandle>` into the underlying [`FrameSlot`].
    pub fn publish_frame(&self, frame: Arc<FrameHandle>) {
        self.slot.push(frame);
    }

    /// Returns lock-free atomic telemetry (**0 pixel bytes cloned**).
    #[must_use]
    pub fn stats(&self) -> SurfaceTelemetry {
        self.slot.telemetry()
    }
}

impl CaptureSource for DeviceSurface {
    fn label(&self) -> &str {
        &self.label
    }

    fn kind(&self) -> SurfaceKind {
        SurfaceKind::DeviceStream
    }

    fn capabilities(&self) -> SurfaceCapabilities {
        SurfaceCapabilities {
            supports_pointer_input: false,
            supports_keyboard_input: true,
            supports_video_backdrop: self.adapter.adapter_id() != "noop",
            supports_dom_telemetry: false,
            supports_pty_stream: false,
        }
    }

    fn frame_slot(&self) -> &FrameSlot {
        &self.slot
    }
}
