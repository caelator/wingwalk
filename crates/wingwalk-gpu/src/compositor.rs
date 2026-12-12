#![forbid(unsafe_code)]

use crate::error::{GpuError, Result};
use wingwalk_media::AlphaMode;

const MAX_CPU_COMPOSITOR_DIM: u32 = 16_384;
const MAX_CPU_COMPOSITOR_BYTES: usize = 64 * 1024 * 1024;

/// Pure safe Rust BT.709 video-range NV12 -> RGBA8 converter matching `NV12_COMPOSITOR_WGSL`.
pub fn nv12_to_rgba_cpu(
    width: u32,
    height: u32,
    y_plane: &[u8],
    y_stride: u32,
    uv_plane: &[u8],
    uv_stride: u32,
) -> Result<Vec<u8>> {
    let min_uv_stride = width.div_ceil(2).saturating_mul(2);
    if width == 0
        || height == 0
        || width > MAX_CPU_COMPOSITOR_DIM
        || height > MAX_CPU_COMPOSITOR_DIM
        || y_stride < width
        || uv_stride < min_uv_stride
    {
        return Err(GpuError::InvalidDimensions { width, height });
    }
    let Some(out_bytes) = (width as usize)
        .checked_mul(height as usize)
        .and_then(|px| px.checked_mul(4))
    else {
        return Err(GpuError::InvalidDimensions { width, height });
    };
    if out_bytes > MAX_CPU_COMPOSITOR_BYTES {
        return Err(GpuError::InvalidDimensions { width, height });
    }
    let Some(y_req) = (y_stride as usize).checked_mul(height as usize) else {
        return Err(GpuError::InvalidDimensions { width, height });
    };
    let uv_rows = (height as usize).div_ceil(2);
    let Some(uv_req) = (uv_stride as usize).checked_mul(uv_rows) else {
        return Err(GpuError::InvalidDimensions { width, height });
    };
    if y_plane.len() < y_req || uv_plane.len() < uv_req {
        return Err(GpuError::InvalidNv12(format!(
            "planes too small for {width}x{height} (y={} < {y_req}, uv={} < {uv_req})",
            y_plane.len(),
            uv_plane.len()
        )));
    }

    let mut out = vec![0u8; out_bytes];
    for row in 0..height as usize {
        let y_row_off = row * (y_stride as usize);
        let uv_row_off = (row / 2) * (uv_stride as usize);
        for col in 0..width as usize {
            let y_raw = f32::from(y_plane[y_row_off + col]) / 255.0;
            let uv_col = col & !1;
            let cb_raw = f32::from(uv_plane[uv_row_off + uv_col]) / 255.0;
            let cr_raw = f32::from(uv_plane[uv_row_off + uv_col + 1]) / 255.0;

            let y = ((y_raw - 16.0 / 255.0) * (255.0 / 219.0)).clamp(0.0, 1.0);
            let cb = (cb_raw - 128.0 / 255.0) * (255.0 / 224.0);
            let cr = (cr_raw - 128.0 / 255.0) * (255.0 / 224.0);

            let r = (y + 1.5748 * cr).clamp(0.0, 1.0);
            let g = (y - 0.187_324 * cb - 0.468_124 * cr).clamp(0.0, 1.0);
            let b = (y + 1.8556 * cb).clamp(0.0, 1.0);

            let dst = (row * (width as usize) + col) * 4;
            out[dst] = (r * 255.0).round() as u8;
            out[dst + 1] = (g * 255.0).round() as u8;
            out[dst + 2] = (b * 255.0).round() as u8;
            out[dst + 3] = 255;
        }
    }
    Ok(out)
}

/// CPU fallback compositor blending an optional aspect-fitted RGBA video backdrop beneath an OSD layer.
/// Supports both `Straight` and `Premultiplied` OSD alpha modes, matching `RGBA_COMPOSITOR_WGSL`.
#[must_use]
pub fn composite_video_and_osd_cpu(
    osd_w: u32,
    osd_h: u32,
    osd_rgba: &[u8],
    osd_alpha_mode: AlphaMode,
    video: Option<(u32, u32, &[u8])>,
) -> Vec<u8> {
    let Some(pixel_count) = (osd_w as usize).checked_mul(osd_h as usize) else {
        return Vec::new();
    };
    let expected = pixel_count.saturating_mul(4);
    if pixel_count == 0 || osd_rgba.len() != expected {
        return Vec::new();
    }

    let mut out = vec![0u8; expected];
    for px in out.chunks_exact_mut(4) {
        px[3] = 255;
    }

    if let Some((vw, vh, vrgba)) = video
        && vw > 0
        && vh > 0
        && vrgba.len() >= (vw as usize).saturating_mul(vh as usize).saturating_mul(4)
    {
        if vw == osd_w && vh == osd_h && vrgba.len() == out.len() {
            out.copy_from_slice(vrgba);
            for px in out.chunks_exact_mut(4) {
                px[3] = 255;
            }
        } else {
            let scale = (osd_w as f32 / vw as f32).min(osd_h as f32 / vh as f32);
            let dst_w = ((vw as f32 * scale).round() as u32).clamp(1, osd_w);
            let dst_h = ((vh as f32 * scale).round() as u32).clamp(1, osd_h);
            let dst_x = (osd_w - dst_w) / 2;
            let dst_y = (osd_h - dst_h) / 2;
            let src_x_map: Vec<usize> = (0..dst_w)
                .map(|dx| (((dx as u64 * vw as u64) / dst_w as u64) as usize).min(vw as usize - 1))
                .collect();
            for dy in 0..dst_h {
                let sy = (((dy as u64 * vh as u64) / dst_h as u64) as usize).min(vh as usize - 1);
                let src_row = sy * (vw as usize) * 4;
                let dst_row = ((dst_y + dy) as usize * (osd_w as usize) + dst_x as usize) * 4;
                for (dx, &sx) in src_x_map.iter().enumerate() {
                    let s = src_row + sx * 4;
                    let d = dst_row + dx * 4;
                    out[d] = vrgba[s];
                    out[d + 1] = vrgba[s + 1];
                    out[d + 2] = vrgba[s + 2];
                    out[d + 3] = 255;
                }
            }
        }
    }

    for (dst_px, src_px) in out.chunks_exact_mut(4).zip(osd_rgba.chunks_exact(4)) {
        let a = src_px[3];
        if a == 0 {
            continue;
        }
        if a == 255 {
            dst_px[0] = src_px[0];
            dst_px[1] = src_px[1];
            dst_px[2] = src_px[2];
            dst_px[3] = 255;
            continue;
        }
        let a16 = u16::from(a);
        let inv = 255 - a16;
        match osd_alpha_mode {
            AlphaMode::Premultiplied => {
                // Direct Porter-Duff source-over: out = src_premul + dst * (1 - a)
                dst_px[0] = ((u16::from(src_px[0]) * 255 + u16::from(dst_px[0]) * inv + 127) / 255)
                    .min(255) as u8;
                dst_px[1] = ((u16::from(src_px[1]) * 255 + u16::from(dst_px[1]) * inv + 127) / 255)
                    .min(255) as u8;
                dst_px[2] = ((u16::from(src_px[2]) * 255 + u16::from(dst_px[2]) * inv + 127) / 255)
                    .min(255) as u8;
            }
            AlphaMode::Opaque | AlphaMode::Straight => {
                dst_px[0] =
                    ((u16::from(src_px[0]) * a16 + u16::from(dst_px[0]) * inv + 127) / 255) as u8;
                dst_px[1] =
                    ((u16::from(src_px[1]) * a16 + u16::from(dst_px[1]) * inv + 127) / 255) as u8;
                dst_px[2] =
                    ((u16::from(src_px[2]) * a16 + u16::from(dst_px[2]) * inv + 127) / 255) as u8;
            }
        }
        dst_px[3] = 255;
    }

    out
}
