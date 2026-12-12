#![forbid(unsafe_code)]

//! GPU graphics, WGSL shader compositing, and async readback crate (`L3`) for Wingwalk.

pub mod compositor;
pub mod context;
pub mod error;
pub mod readback;
pub mod shaders;

pub use compositor::{composite_video_and_osd_cpu, nv12_to_rgba_cpu};
pub use context::GpuContext;
pub use error::{GpuError, Result};
pub use readback::{ReadbackRing, aligned_rgba_row_bytes};
pub use shaders::{NV12_COMPOSITOR_WGSL, RGBA_COMPOSITOR_WGSL};

#[cfg(test)]
mod tests {
    use super::*;
    use wingwalk_media::AlphaMode;

    #[test]
    fn readback_row_alignment_respects_256_byte_wgpu_boundary() {
        assert_eq!(aligned_rgba_row_bytes(1), 256);
        assert_eq!(aligned_rgba_row_bytes(64), 256);
        assert_eq!(aligned_rgba_row_bytes(65), 512);
        assert_eq!(aligned_rgba_row_bytes(1920), 7680);
        assert_eq!(
            aligned_rgba_row_bytes(1920) % wgpu::COPY_BYTES_PER_ROW_ALIGNMENT,
            0
        );
    }

    #[test]
    fn nv12_cpu_bt709_maps_black_and_white_accurately() {
        // Video-range black: Y=16, Cb=128, Cr=128 -> RGB(0,0,0)
        let black = nv12_to_rgba_cpu(2, 2, &[16, 16, 16, 16], 2, &[128, 128], 2).unwrap();
        assert_eq!(&black[0..4], &[0, 0, 0, 255]);

        // Video-range white: Y=235, Cb=128, Cr=128 -> RGB(255,255,255)
        let white = nv12_to_rgba_cpu(2, 2, &[235, 235, 235, 235], 2, &[128, 128], 2).unwrap();
        assert_eq!(&white[0..4], &[255, 255, 255, 255]);

        // Odd width=1 with uv_stride=1 must fail cleanly instead of panicking OOB
        assert!(nv12_to_rgba_cpu(1, 1, &[16], 1, &[128], 1).is_err());
        // Odd width=3 requires uv_stride >= 4 (2 interleaved CbCr pairs)
        assert!(nv12_to_rgba_cpu(3, 2, &[16; 6], 3, &[128; 3], 3).is_err());
        let odd_ok = nv12_to_rgba_cpu(3, 2, &[235; 6], 3, &[128, 128, 128, 128], 4).unwrap();
        assert_eq!(odd_ok.len(), 3 * 2 * 4);
        assert_eq!(&odd_ok[8..12], &[255, 255, 255, 255]);
    }

    #[test]
    fn cpu_fallback_compositor_blends_straight_and_premultiplied_osd() {
        // Opaque blue video backdrop (0, 0, 200, 255)
        let video = [0u8, 0, 200, 255];
        // 50% red straight OSD (200, 0, 0, 128)
        let osd_straight = [200u8, 0, 0, 128];
        let out = composite_video_and_osd_cpu(
            1,
            1,
            &osd_straight,
            AlphaMode::Straight,
            Some((1, 1, &video)),
        );
        assert!((i16::from(out[0]) - 100).abs() <= 2);
        assert_eq!(out[1], 0);
        assert!((i16::from(out[2]) - 100).abs() <= 2);
        assert_eq!(out[3], 255);

        // Equivalent premultiplied OSD (100, 0, 0, 128)
        let osd_premul = [100u8, 0, 0, 128];
        let out_p = composite_video_and_osd_cpu(
            1,
            1,
            &osd_premul,
            AlphaMode::Premultiplied,
            Some((1, 1, &video)),
        );
        assert!((i16::from(out_p[0]) - 100).abs() <= 2);
        assert!((i16::from(out_p[2]) - 100).abs() <= 2);
    }

    #[test]
    fn wgsl_compositor_shaders_parse_and_validate_via_wgpu_naga() {
        // On hosts with a Metal/Vulkan/DX12 adapter (e.g. macOS arm64), validate both WGSL
        // shaders directly through wgpu's naga compiler + error scope.
        if let Ok(ctx) = GpuContext::new_headless(wgpu::PowerPreference::LowPower) {
            ctx.compile_wgsl("nv12_compositor", NV12_COMPOSITOR_WGSL)
                .expect("NV12_COMPOSITOR_WGSL must pass naga validation");
            ctx.compile_wgsl("rgba_compositor", RGBA_COMPOSITOR_WGSL)
                .expect("RGBA_COMPOSITOR_WGSL must pass naga validation");

            // Confirm ReadbackRing allocates 2 slots cleanly and rejects out-of-range slots
            let mut ring =
                ReadbackRing::new(ctx.clone(), 128, 64).expect("ReadbackRing allocation");
            assert_eq!(ring.dimensions(), (128, 64));
            assert_eq!(ring.padded_row_bytes(), 512);
            assert!(ring.read_slot_rgba(2).is_err());
            assert!(ring.read_slot_rgba(0).is_err());
            // Oversized 16384x16384 RGBA8 (1 GiB) exceeds default 256 MiB max_buffer_size
            if ctx.device().limits().max_buffer_size < 16_384_u64 * 16_384_u64 * 4 {
                assert!(ReadbackRing::new(ctx, 16_384, 16_384).is_err());
            }
        }
    }
}
