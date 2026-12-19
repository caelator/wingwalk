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

/// Validates an HTTP/HTTPS device stream endpoint URL against CRLF/whitespace/non-ASCII injection,
/// invalid authority/port forms, and cloud-metadata / link-local SSRF targets.
pub fn validate_device_http_url(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(TransportError::InvalidUrl("URL must be non-empty".into()));
    }
    if trimmed
        .bytes()
        .any(|b| !b.is_ascii() || b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(TransportError::InvalidUrl(
            "URL contains disallowed control, whitespace, or non-ASCII characters".into(),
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

    let (host, port_opt) = parse_authority_host_port(authority)?;
    if let Some(port) = port_opt
        && port == 0
    {
        return Err(TransportError::InvalidUrl(
            "device stream URL port must be in 1..=65535".into(),
        ));
    }
    validate_device_host(host)?;

    Ok(trimmed.to_owned())
}

fn parse_authority_host_port(authority: &str) -> Result<(&str, Option<u16>)> {
    if let Some(rest) = authority.strip_prefix('[') {
        let Some(end_bracket) = rest.find(']') else {
            return Err(TransportError::InvalidUrl(
                "unclosed IPv6 bracket in URL authority".into(),
            ));
        };
        let host = &rest[..end_bracket];
        if host.is_empty() {
            return Err(TransportError::InvalidUrl(
                "empty IPv6 literal in URL authority".into(),
            ));
        }
        let after = &rest[end_bracket + 1..];
        let port = if after.is_empty() {
            None
        } else if let Some(p_str) = after.strip_prefix(':') {
            if p_str.is_empty() || !p_str.bytes().all(|b| b.is_ascii_digit()) {
                return Err(TransportError::InvalidUrl("invalid URL port".into()));
            }
            let p = p_str
                .parse::<u16>()
                .map_err(|_| TransportError::InvalidUrl("URL port out of u16 range".into()))?;
            Some(p)
        } else {
            return Err(TransportError::InvalidUrl(
                "unexpected characters after IPv6 authority bracket".into(),
            ));
        };
        return Ok((host, port));
    }

    if authority.contains(']') {
        return Err(TransportError::InvalidUrl(
            "unexpected `]` in URL authority".into(),
        ));
    }

    match authority.rsplit_once(':') {
        Some((host, p_str)) => {
            if host.is_empty() || host.contains(':') {
                return Err(TransportError::InvalidUrl(
                    "missing host or unbracketed IPv6 literal".into(),
                ));
            }
            if p_str.is_empty() || !p_str.bytes().all(|b| b.is_ascii_digit()) {
                return Err(TransportError::InvalidUrl("invalid URL port".into()));
            }
            let p = p_str
                .parse::<u16>()
                .map_err(|_| TransportError::InvalidUrl("URL port out of u16 range".into()))?;
            Ok((host, Some(p)))
        }
        None => Ok((authority, None)),
    }
}

fn validate_device_host(host: &str) -> Result<()> {
    let bare = host.trim_end_matches('.');
    if bare.is_empty() || bare.len() > 253 {
        return Err(TransportError::InvalidUrl("invalid URL host".into()));
    }
    if is_blocked_metadata_hostname(bare) {
        return Err(TransportError::InvalidUrl(format!(
            "blocked cloud metadata host `{bare}`"
        )));
    }

    if let Ok(ip) = bare.parse::<std::net::IpAddr>() {
        check_allowed_device_ip(ip)?;
        return Ok(());
    }

    // Reject obfuscated decimal/hex/octal IPv4 literals (e.g. `2852039166`, `0xa9fea9fe`, `0251.0376.0251.0376`).
    if let Some(v4) = parse_noncanonical_ipv4(bare) {
        check_allowed_device_ip(std::net::IpAddr::V4(v4))?;
        return Err(TransportError::InvalidUrl(format!(
            "non-canonical numeric IPv4 literal `{bare}` is disallowed"
        )));
    }

    // Standard DNS hostname validation (labels of `[a-z0-9-]`, no leading/trailing hyphen).
    for label in bare.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(TransportError::InvalidUrl(format!(
                "invalid hostname `{bare}`"
            )));
        }
    }
    Ok(())
}

fn check_allowed_device_ip(ip: std::net::IpAddr) -> Result<()> {
    match ip {
        std::net::IpAddr::V4(v4) => {
            if is_blocked_device_ipv4(v4) {
                return Err(TransportError::InvalidUrl(format!(
                    "blocked link-local/metadata/unspecified IPv4 `{v4}`"
                )));
            }
        }
        std::net::IpAddr::V6(v6) => {
            if is_blocked_device_ipv6(v6) {
                return Err(TransportError::InvalidUrl(format!(
                    "blocked link-local/metadata/unspecified IPv6 `{v6}`"
                )));
            }
        }
    }
    Ok(())
}

fn is_blocked_device_ipv4(v4: std::net::Ipv4Addr) -> bool {
    let o = v4.octets();
    // 169.254.0.0/16 (AWS/GCP/Azure link-local IMDS), 100.100.100.200 (Alibaba IMDS), 0.0.0.0/8.
    (o[0] == 169 && o[1] == 254) || o == [100, 100, 100, 200] || o[0] == 0
}

fn is_blocked_metadata_hostname(host: &str) -> bool {
    let bare = host.trim_end_matches('.');
    matches!(
        bare,
        "metadata"
            | "metadata.google.internal"
            | "metadata.goog"
            | "instance-data"
            | "metadata.aws.internal"
            | "metadata.azure.internal"
            | "internal.cloudapp.net"
    ) || bare.ends_with(".metadata.google.internal")
        || bare.ends_with(".metadata.goog")
        || bare.ends_with(".instance-data")
        || bare.ends_with(".metadata.aws.internal")
        || bare.ends_with(".metadata.azure.internal")
        || bare.ends_with(".internal.cloudapp.net")
}

fn is_blocked_device_ipv6(v6: std::net::Ipv6Addr) -> bool {
    if v6.is_unspecified() {
        return true;
    }
    let segs = v6.segments();
    // Link-local fe80::/10 and deprecated site-local fec0::/10.
    if (segs[0] & 0xffc0) == 0xfe80 || (segs[0] & 0xffc0) == 0xfec0 {
        return true;
    }
    // fd00:ec2::254 AWS IPv6 IMDS
    if segs == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254] {
        return true;
    }
    // IPv4-mapped (::ffff:a.b.c.d) — block when embedded IPv4 is link-local/metadata/unspecified.
    if let Some(v4) = v6.to_ipv4_mapped()
        && is_blocked_device_ipv4(v4)
    {
        return true;
    }
    // Deprecated IPv4-compatible ::a.b.c.d (unconditional, preserving ::1 loopback).
    if segs[0..6] == [0; 6] && !(segs[6] == 0 && segs[7] == 1) {
        return true;
    }
    // IPv4-translated ::ffff:0:a.b.c.d (RFC 2765).
    if segs[0..6] == [0, 0, 0, 0, 0xffff, 0] {
        return true;
    }
    // NAT64 well-known prefix 64:ff9b::/96 and local-use 64:ff9b:1::/48.
    if segs[0] == 0x0064 && segs[1] == 0xff9b && (segs[2..6] == [0; 4] || segs[2] == 0x0001) {
        return true;
    }
    // 6to4 prefix 2002::/16.
    if segs[0] == 0x2002 {
        return true;
    }
    // Teredo prefix 2001::/32.
    if segs[0] == 0x2001 && segs[1] == 0x0000 {
        return true;
    }
    false
}

fn parse_noncanonical_ipv4(host: &str) -> Option<std::net::Ipv4Addr> {
    let parts: Vec<&str> = host.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }
    let mut vals: Vec<u32> = Vec::with_capacity(parts.len());
    for p in &parts {
        let val = if let Some(hex) = p.strip_prefix("0x").or_else(|| p.strip_prefix("0X")) {
            if hex.is_empty() {
                return None;
            }
            u32::from_str_radix(hex, 16).ok()?
        } else if p.len() > 1 && p.starts_with('0') && p.bytes().all(|b| (b'0'..=b'7').contains(&b))
        {
            u32::from_str_radix(p, 8).ok()?
        } else if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) {
            p.parse::<u32>().ok()?
        } else {
            return None;
        };
        vals.push(val);
    }
    let ip_u32 = match vals.as_slice() {
        [a] => *a,
        [a, b] if *a <= 0xff && *b <= 0xff_ffff => (a << 24) | b,
        [a, b, c] if *a <= 0xff && *b <= 0xff && *c <= 0xffff => (a << 24) | (b << 16) | c,
        [a, b, c, d] if *a <= 0xff && *b <= 0xff && *c <= 0xff && *d <= 0xff => {
            (a << 24) | (b << 16) | (c << 8) | d
        }
        _ => return None,
    };
    Some(std::net::Ipv4Addr::from(ip_u32))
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
