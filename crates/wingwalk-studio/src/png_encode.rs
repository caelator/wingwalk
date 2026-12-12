#![forbid(unsafe_code)]

//! Minimal RFC 1950/1951 PNG encoder, encoded-image region cropper, and [`FrameHandle`] cropper.
//!
//! Encodes `Rgba8`, `Bgra8`, and `Nv12` frames to standards-compliant 8-bit RGBA PNG images
//! using uncompressed deflate stored blocks + deferred-modulo Adler-32 (`NMAX = 5552`) + IEEE
//! CRC-32, and decodes/crops JPEG/PNG browser helper frames via `image`.

use std::io::Cursor;
use wingwalk_media::{FrameHandle, FramePlanes, PixelFormat};
use wingwalk_platform::crc32_ieee;
use wingwalk_protocol::SelectionRegion;

const PNG_SIGNATURE: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
const MAX_STORED_BLOCK: usize = 65_535;
const ADLER_MOD: u32 = 65_521;
/// Largest number of bytes that can be summed into `s1`/`s2` before `u32` overflow (RFC 1950).
const ADLER_NMAX: usize = 5_552;
/// Defensive pixel cap for decoded encoded-image crops (64 megapixels).
const MAX_DECODED_PIXELS: u64 = 64 * 1024 * 1024;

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
    let raw_len = row_bytes
        .checked_add(1)
        .and_then(|r| r.checked_mul(height as usize))
        .ok_or_else(|| "PNG raw scanline overflow".to_owned())?;
    let mut raw = Vec::with_capacity(raw_len);
    for row in 0..height as usize {
        raw.push(0u8);
        let start = row * row_bytes;
        raw.extend_from_slice(&rgba[start..start + row_bytes]);
    }

    let zlib = wrap_zlib_stored(&raw)?;
    if zlib.len() > u32::MAX as usize {
        return Err("PNG IDAT chunk exceeds 4 GiB PNG specification limit".into());
    }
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
    write_png_chunk(&mut out, b"IHDR", &ihdr)?;
    write_png_chunk(&mut out, b"IDAT", &zlib)?;
    write_png_chunk(&mut out, b"IEND", &[])?;
    Ok(out)
}

/// Converts any [`FrameHandle`] (`Rgba8`, `Bgra8`, or `Nv12`) into tightly-packed RGBA8 bytes.
pub fn frame_to_rgba(frame: &FrameHandle) -> Result<Vec<u8>, String> {
    let w = frame.width as usize;
    let h = frame.height as usize;
    if w == 0 || h == 0 {
        return Err("empty frame dimensions".into());
    }
    let expected = w
        .checked_mul(h)
        .and_then(|n| n.checked_mul(4))
        .ok_or_else(|| "frame dimensions overflow".to_owned())?;

    match (&frame.format, &frame.planes) {
        (PixelFormat::Rgba8, FramePlanes::Packed(buf)) => {
            if buf.len() != expected {
                return Err(format!(
                    "RGBA frame length mismatch: expected {expected}, got {}",
                    buf.len()
                ));
            }
            Ok(buf.clone())
        }
        (PixelFormat::Bgra8, FramePlanes::Packed(buf)) => {
            if buf.len() != expected {
                return Err(format!(
                    "BGRA frame length mismatch: expected {expected}, got {}",
                    buf.len()
                ));
            }
            let mut rgba = Vec::with_capacity(expected);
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
            let mut rgba = Vec::with_capacity(expected);
            for row in 0..h {
                let y_row = row.saturating_mul(ys);
                let uv_row = (row / 2).saturating_mul(uvs);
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

// Stored deflate blocks make the encoded length predictable before allocating a crop.
fn check_crop_budget(width: u32, height: u32, region: &SelectionRegion) -> Result<(), String> {
    let (_, _, w, h) = region.pixel_rect(width, height);
    let raw = (u64::from(w) * 4 + 1).saturating_mul(u64::from(h));
    let blocks = raw.div_ceil(MAX_STORED_BLOCK as u64);
    // Signature, IHDR, IDAT framing, IEND, zlib header and checksum.
    let overhead = 8 + 25 + 12 + 12 + 6 + 5 * blocks;
    if raw.saturating_add(overhead) > crate::actor::MAX_MEDIA_STORE_BYTES as u64 {
        return Err("capture exceeds the media limit. Select a smaller area".into());
    }
    Ok(())
}

/// Crops `region` out of a raw RGBA8 buffer of `full_w × full_h` pixels and encodes to PNG.
pub fn crop_rgba_to_png(
    full_w: u32,
    full_h: u32,
    full_rgba: &[u8],
    region: &SelectionRegion,
) -> Result<(Vec<u8>, u32, u32), String> {
    let (x0, y0, cw, ch) = region.pixel_rect(full_w, full_h);
    if cw == 0 || ch == 0 {
        return Err("cropped selection region is empty".into());
    }
    let crop_len = (cw as usize)
        .checked_mul(ch as usize)
        .and_then(|n| n.checked_mul(4))
        .ok_or_else(|| "crop buffer size overflow".to_owned())?;
    let row_stride = (full_w as usize)
        .checked_mul(4)
        .ok_or_else(|| "frame stride overflow".to_owned())?;
    let mut crop = Vec::with_capacity(crop_len);
    for row in y0..y0.saturating_add(ch) {
        let row_start = (row as usize)
            .checked_mul(row_stride)
            .and_then(|base| {
                (x0 as usize)
                    .checked_mul(4)
                    .and_then(|x| base.checked_add(x))
            })
            .ok_or_else(|| "crop row offset overflow".to_owned())?;
        let row_end = (cw as usize)
            .checked_mul(4)
            .and_then(|w| row_start.checked_add(w))
            .ok_or_else(|| "crop row end overflow".to_owned())?;
        let slice = full_rgba
            .get(row_start..row_end)
            .ok_or_else(|| "crop region exceeds source RGBA buffer".to_owned())?;
        crop.extend_from_slice(slice);
    }
    let png = encode_rgba_to_png(cw, ch, &crop)?;
    Ok((png, cw, ch))
}

/// Crops `region` out of `frame` using [`SelectionRegion::pixel_rect`] and encodes the crop as PNG.
pub fn crop_frame_to_png(
    frame: &FrameHandle,
    region: &SelectionRegion,
) -> Result<(Vec<u8>, u32, u32), String> {
    check_crop_budget(frame.width, frame.height, region)?;
    if frame.format == PixelFormat::Rgba8
        && let FramePlanes::Packed(ref buf) = frame.planes
    {
        return crop_rgba_to_png(frame.width, frame.height, buf, region);
    }
    let full_rgba = frame_to_rgba(frame)?;
    crop_rgba_to_png(frame.width, frame.height, &full_rgba, region)
}

/// Decodes a JPEG or PNG encoded frame (`encoded_frame` from `wingwalk-helper browser`), crops
/// `region`, and re-encodes the cropped rectangle as PNG with exact output pixel dimensions.
pub fn crop_encoded_image_to_png(
    encoded_bytes: &[u8],
    region: &SelectionRegion,
) -> Result<(Vec<u8>, u32, u32), String> {
    let reader = image::ImageReader::new(Cursor::new(encoded_bytes))
        .with_guessed_format()
        .map_err(|e| format!("failed reading encoded frame header: {e}"))?;
    let (w, h) = reader
        .into_dimensions()
        .map_err(|e| format!("failed reading encoded frame dimensions: {e}"))?;
    if w == 0 || h == 0 || u64::from(w).saturating_mul(u64::from(h)) > MAX_DECODED_PIXELS {
        return Err(format!("encoded frame dimensions {w}x{h} out of bounds"));
    }
    check_crop_budget(w, h, region)?;
    let decoded = image::load_from_memory(encoded_bytes)
        .map_err(|e| format!("failed decoding encoded surface frame: {e}"))?
        .to_rgba8();
    crop_rgba_to_png(decoded.width(), decoded.height(), decoded.as_raw(), region)
}

/// Reads pixel dimensions `(width, height)` from a JPEG or PNG byte slice without full decode.
#[must_use]
pub fn encoded_image_dimensions(encoded_bytes: &[u8]) -> Option<(u32, u32)> {
    let reader = image::ImageReader::new(Cursor::new(encoded_bytes))
        .with_guessed_format()
        .ok()?;
    let (w, h) = reader.into_dimensions().ok()?;
    (w > 0 && h > 0).then_some((w, h))
}

fn write_png_chunk(out: &mut Vec<u8>, chunk_type: &[u8; 4], data: &[u8]) -> Result<(), String> {
    let len = u32::try_from(data.len()).map_err(|_| "PNG chunk exceeds u32 length".to_owned())?;
    out.extend_from_slice(&len.to_be_bytes());
    let crc_start = out.len();
    out.extend_from_slice(chunk_type);
    out.extend_from_slice(data);
    let crc = crc32_ieee(&out[crc_start..]);
    out.extend_from_slice(&crc.to_be_bytes());
    Ok(())
}

fn wrap_zlib_stored(raw: &[u8]) -> Result<Vec<u8>, String> {
    let block_count = raw.len().div_ceil(MAX_STORED_BLOCK).max(1);
    let cap = 2usize
        .checked_add(raw.len())
        .and_then(|v| block_count.checked_mul(5).and_then(|b| v.checked_add(b)))
        .and_then(|v| v.checked_add(4))
        .ok_or_else(|| "zlib buffer size overflow".to_owned())?;
    let mut z = Vec::with_capacity(cap);
    // Standard zlib header: CMF=0x78 (deflate, 32K window), FLG=0x01 (FCHECK: 0x7801 % 31 == 0).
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
    Ok(z)
}

/// Deferred-modulo RFC 1950 Adler-32 (`NMAX = 5552` avoids per-byte integer division).
fn adler32(data: &[u8]) -> u32 {
    let mut s1: u32 = 1;
    let mut s2: u32 = 0;
    for chunk in data.chunks(ADLER_NMAX) {
        for &b in chunk {
            s1 += u32::from(b);
            s2 += s1;
        }
        s1 %= ADLER_MOD;
        s2 %= ADLER_MOD;
    }
    (s2 << 16) | s1
}

#[cfg(test)]
mod tests {
    use super::*;
    use wingwalk_media::AlphaMode;

    #[test]
    fn capture_budget_includes_png_overhead_and_uses_the_clipped_selection() {
        let region = SelectionRegion::new(0.0, 0.0, 4096.0, 4096.0, 1.0);
        assert!(check_crop_budget(4096, 4096, &region).is_err());
        assert!(check_crop_budget(3840, 2160, &region).is_ok());
        let small = SelectionRegion::new(0.0, 0.0, 100.0, 100.0, 1.0);
        assert!(check_crop_budget(7680, 4320, &small).is_ok());
    }

    #[test]
    fn encodes_rgba_and_crops_region_and_encoded_jpeg_to_valid_png() {
        let mut rgba = Vec::with_capacity(4 * 4 * 4);
        for y in 0..4u8 {
            for x in 0..4u8 {
                rgba.extend_from_slice(&[x * 60, y * 60, 128, 255]);
            }
        }
        let frame = FrameHandle::new_rgba(7, 100, 4, 4, AlphaMode::Opaque, rgba).unwrap();
        let png = encode_frame_to_png(&frame).unwrap();
        assert!(png.starts_with(PNG_SIGNATURE));
        assert_eq!(encoded_image_dimensions(&png), Some((4, 4)));
        assert!(png.ends_with(b"IEND\xae\x42\x60\x82"));

        let (crop_png, cw, ch) =
            crop_frame_to_png(&frame, &SelectionRegion::new(1.0, 1.0, 2.0, 2.0, 1.0)).unwrap();
        assert_eq!((cw, ch), (2, 2));
        assert_eq!(encoded_image_dimensions(&crop_png), Some((2, 2)));

        // Also verify encoded-image crop path (used for JPEG/PNG browser helper frames).
        let (enc_crop, ew, eh) =
            crop_encoded_image_to_png(&png, &SelectionRegion::new(0.0, 0.0, 3.0, 2.0, 1.0))
                .unwrap();
        assert_eq!((ew, eh), (3, 2));
        assert_eq!(encoded_image_dimensions(&enc_crop), Some((3, 2)));

        // Verify deferred-modulo Adler-32 matches classic byte-wise Adler-32 across > NMAX bytes.
        let big = vec![0xABu8; ADLER_NMAX * 2 + 37];
        let mut s1 = 1u32;
        let mut s2 = 0u32;
        for &b in &big {
            s1 = (s1 + u32::from(b)) % ADLER_MOD;
            s2 = (s2 + s1) % ADLER_MOD;
        }
        assert_eq!(adler32(&big), (s2 << 16) | s1);
    }
}
