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
            f64::from(self.scale_factor)
        } else {
            1.0
        };
        let x_pt = if self.x_pt.is_finite() {
            f64::from(self.x_pt)
        } else {
            0.0
        };
        let y_pt = if self.y_pt.is_finite() {
            f64::from(self.y_pt)
        } else {
            0.0
        };
        let w_pt = if self.width_pt.is_finite() {
            f64::from(self.width_pt).max(0.0)
        } else {
            0.0
        };
        let h_pt = if self.height_pt.is_finite() {
            f64::from(self.height_pt).max(0.0)
        } else {
            0.0
        };
        let max_x0 = f64::from(frame_w - 1);
        let max_y0 = f64::from(frame_h - 1);
        let x0 = (x_pt * s).round().clamp(0.0, max_x0) as u32;
        let y0 = (y_pt * s).round().clamp(0.0, max_y0) as u32;
        let min_x1 = x0.saturating_add(1).min(frame_w);
        let min_y1 = y0.saturating_add(1).min(frame_h);
        let x1 = ((x_pt + w_pt) * s)
            .round()
            .clamp(f64::from(min_x1), f64::from(frame_w)) as u32;
        let y1 = ((y_pt + h_pt) * s)
            .round()
            .clamp(f64::from(min_y1), f64::from(frame_h)) as u32;
        (x0, y0, x1.saturating_sub(x0), y1.saturating_sub(y0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pixel_rect_handles_u32_max_and_non_finite_coords_without_overflow() {
        let r = SelectionRegion::new(f32::MAX, f32::MAX, 100.0, 100.0, 2.0);
        let (x, y, w, h) = r.pixel_rect(u32::MAX, u32::MAX);
        assert_eq!(x, u32::MAX - 1);
        assert_eq!(y, u32::MAX - 1);
        assert_eq!((w, h), (1, 1));

        let nan_r = SelectionRegion::new(f32::NAN, f32::NEG_INFINITY, f32::NAN, -5.0, f32::NAN);
        assert_eq!(nan_r.pixel_rect(100, 100), (0, 0, 1, 1));
        assert_eq!(nan_r.pixel_rect(0, 100), (0, 0, 0, 0));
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
