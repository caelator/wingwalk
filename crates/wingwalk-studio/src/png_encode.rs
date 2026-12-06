#![forbid(unsafe_code)]

//! Minimal zero-dependency RFC 1950/1951 PNG encoder & [`FrameHandle`] region cropper.
//!
//! Encodes `Rgba8`, `Bgra8`, and `Nv12` frames to standards-compliant 8-bit RGBA PNG images
//! using uncompressed deflate stored blocks + Adler-32 + IEEE CRC-32 so live Studio viewport
//! frames and region crops require zero additional crates.io dependencies.

use wingwalk_media::{FrameHandle, FramePlanes, PixelFormat};
use wingwalk_platform::crc32_ieee;
use wingwalk_protocol::SelectionRegion;

const PNG_SIGNATURE: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
const MAX_STORED_BLOCK: usize = 65_535;
const ADLER_MOD: u32 = 65_521;

/// Encodes a tightly packed `width × height` RGBA8 buffer to valid PNG bytes.
pub fn encode_rgba_to_png(width: u32, height: u32, rgba: &[u8]) -> Result<Vec<u8>, String> {
    if width == 0 || height == 0 {
        return Err("PNG dimensions must be non-zero".into());
    }
    let row_bytes = (width as usize)
        .checked_mul(4)
        .ok_or_else(|| "PNG row width overflow".to_owned())?;
    let expected = row_bytes
        .checked_mul(height as usize)
        .ok_or_else(|| "PNG buffer size overflow".to_owned())?;
    if rgba.len() != expected {
        return Err(format!(
            "RGBA buffer length mismatch: expected {expected}, got {}",
            rgba.len()
        ));
    }

    // Build raw scanlines: 1 filter byte (0 = None) + `row_bytes` per row.
    let raw_len = (row_bytes + 1)
        .checked_mul(height as usize)
        .ok_or_else(|| "PNG raw scanline overflow".to_owned())?;
    let mut raw = Vec::with_capacity(raw_len);
    for row in 0..height as usize {
        raw.push(0u8);
        let start = row * row_bytes;
        raw.extend_from_slice(&rgba[start..start + row_bytes]);
    }

    let zlib = wrap_zlib_stored(&raw);
    let mut out = Vec::with_capacity(8 + 25 + 12 + zlib.len() + 12);
    out.extend_from_slice(PNG_SIGNATURE);

    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&width.to_be_bytes());
    ihdr[4..8].copy_from_slice(&height.to_be_bytes());
    ihdr[8] = 8; // 8-bit depth
    ihdr[9] = 6; // RGBA color type
    ihdr[10] = 0; // deflate compression
    ihdr[11] = 0; // adaptive filter method
    ihdr[12] = 0; // non-interlaced
    write_png_chunk(&mut out, b"IHDR", &ihdr);
    write_png_chunk(&mut out, b"IDAT", &zlib);
    write_png_chunk(&mut out, b"IEND", &[]);
    Ok(out)
}

/// Converts any [`FrameHandle`] (`Rgba8`, `Bgra8`, or `Nv12`) into tightly-packed RGBA8 bytes.
pub fn frame_to_rgba(frame: &FrameHandle) -> Result<Vec<u8>, String> {
    let w = frame.width as usize;
    let h = frame.height as usize;
    if w == 0 || h == 0 {
        return Err("empty frame dimensions".into());
    }
    match (&frame.format, &frame.planes) {
        (PixelFormat::Rgba8, FramePlanes::Packed(buf)) => Ok(buf.clone()),
        (PixelFormat::Bgra8, FramePlanes::Packed(buf)) => {
            let mut rgba = Vec::with_capacity(buf.len());
            for px in buf.chunks_exact(4) {
                rgba.extend_from_slice(&[px[2], px[1], px[0], px[3]]);
            }
            Ok(rgba)
        }
        (
            PixelFormat::Nv12 { .. },
            FramePlanes::Nv12 {
                y,
                uv,
                y_stride,
                uv_stride,
            },
        ) => {
            let ys = *y_stride as usize;
            let uvs = *uv_stride as usize;
            let mut rgba = Vec::with_capacity(w * h * 4);
            for row in 0..h {
                let y_row = row * ys;
                let uv_row = (row / 2) * uvs;
                for col in 0..w {
                    let y_val = f32::from(*y.get(y_row + col).unwrap_or(&16));
                    let uv_idx = uv_row + (col & !1);
                    let u_val = f32::from(*uv.get(uv_idx).unwrap_or(&128)) - 128.0;
                    let v_val = f32::from(*uv.get(uv_idx + 1).unwrap_or(&128)) - 128.0;
                    let r = (y_val + 1.402 * v_val).clamp(0.0, 255.0) as u8;
                    let g = (y_val - 0.344_136 * u_val - 0.714_136 * v_val).clamp(0.0, 255.0) as u8;
                    let b = (y_val + 1.772 * u_val).clamp(0.0, 255.0) as u8;
                    rgba.extend_from_slice(&[r, g, b, 255]);
                }
            }
            Ok(rgba)
        }
        _ => Err("unsupported frame format/planes combination".into()),
    }
}

/// Encodes an entire [`FrameHandle`] directly to PNG bytes.
pub fn encode_frame_to_png(frame: &FrameHandle) -> Result<Vec<u8>, String> {
    if frame.format == PixelFormat::Rgba8
        && let FramePlanes::Packed(ref buf) = frame.planes
    {
        return encode_rgba_to_png(frame.width, frame.height, buf);
    }
    let rgba = frame_to_rgba(frame)?;
    encode_rgba_to_png(frame.width, frame.height, &rgba)
}

/// Crops `region` out of `frame` using [`SelectionRegion::pixel_rect`] and encodes the crop as PNG.
pub fn crop_frame_to_png(
    frame: &FrameHandle,
    region: &SelectionRegion,
) -> Result<(Vec<u8>, u32, u32), String> {
    let (x0, y0, cw, ch) = region.pixel_rect(frame.width, frame.height);
    if cw == 0 || ch == 0 {
        return Err("cropped selection region is empty".into());
    }
    let full_rgba = frame_to_rgba(frame)?;
    let full_w = frame.width as usize;
    let mut crop = Vec::with_capacity((cw as usize) * (ch as usize) * 4);
    for row in y0..(y0 + ch) {
        let row_start = (row as usize) * full_w * 4 + (x0 as usize) * 4;
        let row_end = row_start + (cw as usize) * 4;
        crop.extend_from_slice(&full_rgba[row_start..row_end]);
    }
    let png = encode_rgba_to_png(cw, ch, &crop)?;
    Ok((png, cw, ch))
}

fn write_png_chunk(out: &mut Vec<u8>, chunk_type: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    let crc_start = out.len();
    out.extend_from_slice(chunk_type);
    out.extend_from_slice(data);
    let crc = crc32_ieee(&out[crc_start..]);
    out.extend_from_slice(&crc.to_be_bytes());
}

fn wrap_zlib_stored(raw: &[u8]) -> Vec<u8> {
    let block_count = raw.len().div_ceil(MAX_STORED_BLOCK).max(1);
    let mut z = Vec::with_capacity(2 + raw.len() + block_count * 5 + 4);
    // Standard zlib header: CMF=0x78 (deflate, 32K window), FLG=0x01 (FCHECK makes (0x7801 % 31 == 0)).
    z.push(0x78);
    z.push(0x01);

    if raw.is_empty() {
        z.push(0x01); // final stored block
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&(!0u16).to_le_bytes());
    } else {
        let mut offset = 0;
        while offset < raw.len() {
            let end = (offset + MAX_STORED_BLOCK).min(raw.len());
            let is_final = end == raw.len();
            let block_len = (end - offset) as u16;
            z.push(if is_final { 0x01 } else { 0x00 });
            z.extend_from_slice(&block_len.to_le_bytes());
            z.extend_from_slice(&(!block_len).to_le_bytes());
            z.extend_from_slice(&raw[offset..end]);
            offset = end;
        }
    }

    let adler = adler32(raw);
    z.extend_from_slice(&adler.to_be_bytes());
    z
}

fn adler32(data: &[u8]) -> u32 {
    let mut s1: u32 = 1;
    let mut s2: u32 = 0;
    for &b in data {
        s1 = (s1 + u32::from(b)) % ADLER_MOD;
        s2 = (s2 + s1) % ADLER_MOD;
    }
    (s2 << 16) | s1
}

#[cfg(test)]
mod tests {
    use super::*;
    use wingwalk_media::AlphaMode;

    #[test]
    fn encodes_rgba_and_crops_region_to_valid_png() {
        let mut rgba = Vec::with_capacity(4 * 4 * 4);
        for y in 0..4u8 {
            for x in 0..4u8 {
                rgba.extend_from_slice(&[x * 60, y * 60, 128, 255]);
            }
        }
        let frame = FrameHandle::new_rgba(7, 100, 4, 4, AlphaMode::Opaque, rgba).unwrap();
        let png = encode_frame_to_png(&frame).unwrap();
        assert!(png.starts_with(PNG_SIGNATURE));
        assert_eq!(&png[12..16], b"IHDR");
        assert_eq!(u32::from_be_bytes(png[16..20].try_into().unwrap()), 4);
        assert_eq!(u32::from_be_bytes(png[20..24].try_into().unwrap()), 4);
        assert!(png.ends_with(b"IEND\xae\x42\x60\x82"));

        let (crop_png, cw, ch) =
            crop_frame_to_png(&frame, &SelectionRegion::new(1.0, 1.0, 2.0, 2.0, 1.0)).unwrap();
        assert_eq!((cw, ch), (2, 2));
        assert!(crop_png.starts_with(PNG_SIGNATURE));
        assert_eq!(u32::from_be_bytes(crop_png[16..20].try_into().unwrap()), 2);
        assert_eq!(u32::from_be_bytes(crop_png[20..24].try_into().unwrap()), 2);
    }
}
