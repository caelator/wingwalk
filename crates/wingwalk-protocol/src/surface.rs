#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Active live surface kind across Studio, HUD, Bridge, and Extension.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SurfaceKind {
    #[default]
    Browser,
    DeviceStream,
    Sandbox,
    SshVideo,
    SshTerminal,
    LocalDesktop,
}

impl SurfaceKind {
    /// Stable lowercase identifier for wire serialization and UI routing.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Browser => "browser",
            Self::DeviceStream => "device_stream",
            Self::Sandbox => "sandbox",
            Self::SshVideo => "ssh_video",
            Self::SshTerminal => "ssh_terminal",
            Self::LocalDesktop => "local_desktop",
        }
    }
}

/// Logical-point marquee rectangle drawn by the user, plus viewport HiDPI scale factor.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SelectionRegion {
    pub x_pt: f32,
    pub y_pt: f32,
    pub width_pt: f32,
    pub height_pt: f32,
    pub scale_factor: f32,
}

impl SelectionRegion {
    /// Creates a new [`SelectionRegion`] in logical UI points.
    #[must_use]
    pub const fn new(
        x_pt: f32,
        y_pt: f32,
        width_pt: f32,
        height_pt: f32,
        scale_factor: f32,
    ) -> Self {
        Self {
            x_pt,
            y_pt,
            width_pt,
            height_pt,
            scale_factor,
        }
    }

    /// Converts this logical-point selection into clamped physical pixel coordinates
    /// `(x, y, w, h)` inside a framebuffer of `frame_w × frame_h` pixels.
    #[must_use]
    pub fn pixel_rect(&self, frame_w: u32, frame_h: u32) -> (u32, u32, u32, u32) {
        if frame_w == 0 || frame_h == 0 {
            return (0, 0, 0, 0);
        }
        let s = if self.scale_factor.is_finite() && self.scale_factor > 0.0 {
            self.scale_factor
        } else {
            1.0
        };
        let x0 = (self.x_pt * s).round().clamp(0.0, (frame_w - 1) as f32) as u32;
        let y0 = (self.y_pt * s).round().clamp(0.0, (frame_h - 1) as f32) as u32;
        let x1 = ((self.x_pt + self.width_pt) * s)
            .round()
            .clamp((x0 + 1) as f32, frame_w as f32) as u32;
        let y1 = ((self.y_pt + self.height_pt) * s)
            .round()
            .clamp((y0 + 1) as f32, frame_h as f32) as u32;
        (x0, y0, x1.saturating_sub(x0), y1.saturating_sub(y0))
    }
}

/// Visual capture metadata attached to a callout or repair session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VisualAttachment {
    pub crop_png_path: PathBuf,
    pub annotated_full_png_path: PathBuf,
    pub crop_width_px: u32,
    pub crop_height_px: u32,
    pub full_width_px: u32,
    pub full_height_px: u32,
    pub region_summary: String,
}
