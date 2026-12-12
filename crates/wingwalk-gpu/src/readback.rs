#![forbid(unsafe_code)]

use crate::context::GpuContext;
use crate::error::{GpuError, Result};

/// Computes 256-byte `wgpu::COPY_BYTES_PER_ROW_ALIGNMENT`-aligned row pitch for RGBA8 textures.
#[must_use]
pub const fn aligned_rgba_row_bytes(width_px: u32) -> u32 {
    let unpadded = width_px.saturating_mul(4);
    let align = wgpu::COPY_BYTES_PER_ROW_ALIGNMENT;
    unpadded.div_ceil(align).saturating_mul(align)
}

/// Double-buffered (`2`-slot) async GPU-to-CPU staging ring buffer.
///
/// Allows frame `N+1` GPU texture copy to execute concurrently while CPU unpads and hashes/encodes
/// frame `N` from the alternate staging buffer, eliminating single-buffer pipeline stalls.
pub struct ReadbackRing {
    ctx: GpuContext,
    width_px: u32,
    height_px: u32,
    padded_row: u32,
    buffers: [wgpu::Buffer; 2],
    write_idx: usize,
    in_flight: [bool; 2],
}

impl ReadbackRing {
    /// Allocates a 2-slot `COPY_DST | MAP_READ` staging ring for `width_px × height_px` RGBA8.
    pub fn new(ctx: GpuContext, width_px: u32, height_px: u32) -> Result<Self> {
        if width_px == 0 || height_px == 0 || width_px > 16_384 || height_px > 16_384 {
            return Err(GpuError::InvalidDimensions {
                width: width_px,
                height: height_px,
            });
        }
        let padded_row = aligned_rgba_row_bytes(width_px);
        let size = u64::from(padded_row).saturating_mul(u64::from(height_px));
        let max_buf = ctx.device().limits().max_buffer_size;
        if size == 0 || size > max_buf {
            return Err(GpuError::InvalidDimensions {
                width: width_px,
                height: height_px,
            });
        }
        let mk = |label: &'static str| {
            ctx.device().create_buffer(&wgpu::BufferDescriptor {
                label: Some(label),
                size,
                usage: wgpu::BufferUsages::COPY_DST | wgpu::BufferUsages::MAP_READ,
                mapped_at_creation: false,
            })
        };
        let buffers = [
            mk("wingwalk_readback_slot_0"),
            mk("wingwalk_readback_slot_1"),
        ];
        Ok(Self {
            ctx,
            width_px,
            height_px,
            padded_row,
            buffers,
            write_idx: 0,
            in_flight: [false, false],
        })
    }

    #[must_use]
    pub const fn dimensions(&self) -> (u32, u32) {
        (self.width_px, self.height_px)
    }

    #[must_use]
    pub const fn padded_row_bytes(&self) -> u32 {
        self.padded_row
    }

    /// Encodes a `copy_texture_to_buffer` into the current write slot and returns the slot index,
    /// failing closed if that slot is still in flight.
    pub fn encode_copy(
        &mut self,
        encoder: &mut wgpu::CommandEncoder,
        texture: &wgpu::Texture,
    ) -> Result<usize> {
        let slot = self.write_idx;
        if self.in_flight[slot] {
            return Err(GpuError::BufferMap(format!(
                "readback slot {slot} is still in flight; read it before overwriting"
            )));
        }
        encoder.copy_texture_to_buffer(
            wgpu::TexelCopyTextureInfo {
                texture,
                mip_level: 0,
                origin: wgpu::Origin3d::ZERO,
                aspect: wgpu::TextureAspect::All,
            },
            wgpu::TexelCopyBufferInfo {
                buffer: &self.buffers[slot],
                layout: wgpu::TexelCopyBufferLayout {
                    offset: 0,
                    bytes_per_row: Some(self.padded_row),
                    rows_per_image: Some(self.height_px),
                },
            },
            wgpu::Extent3d {
                width: self.width_px,
                height: self.height_px,
                depth_or_array_layers: 1,
            },
        );
        self.in_flight[slot] = true;
        self.write_idx = (slot + 1) % self.buffers.len();
        Ok(slot)
    }

    /// Maps and unpads a previously submitted slot into tightly-packed RGBA8 pixels.
    pub fn read_slot_rgba(&mut self, slot: usize) -> Result<Vec<u8>> {
        if slot >= self.buffers.len() {
            return Err(GpuError::BufferMap(format!(
                "invalid readback slot index {slot} (expected 0..{})",
                self.buffers.len()
            )));
        }
        if !self.in_flight[slot] {
            return Err(GpuError::BufferMap(format!(
                "readback slot {slot} not in flight"
            )));
        }
        let buf = &self.buffers[slot];
        let slice = buf.slice(..);
        let (tx, rx) = std::sync::mpsc::channel();
        slice.map_async(wgpu::MapMode::Read, move |res| {
            let _ = tx.send(res);
        });
        self.ctx.device().poll(wgpu::Maintain::Wait);
        let map_res = rx
            .recv()
            .map_err(|e| GpuError::BufferMap(format!("channel closed: {e}")))
            .and_then(|inner| inner.map_err(|e| GpuError::BufferMap(e.to_string())));
        if let Err(err) = map_res {
            self.in_flight[slot] = false;
            return Err(err);
        }

        let unpadded = (self.width_px as usize) * 4;
        let padded = self.padded_row as usize;
        let mapped = slice.get_mapped_range();
        let mut rgba = Vec::with_capacity(unpadded * (self.height_px as usize));
        for row in 0..self.height_px as usize {
            let start = row * padded;
            rgba.extend_from_slice(&mapped[start..start + unpadded]);
        }
        drop(mapped);
        buf.unmap();
        self.in_flight[slot] = false;
        Ok(rgba)
    }
}
