use crate::{Error, Result};
use image::ImageEncoder;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};

/// Logical point-space region selected by the user with the "Select Area" marquee tool.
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
    /// Creates a normalized selection region from logical points and display scale factor.
    #[must_use]
    pub fn new(x_pt: f32, y_pt: f32, width_pt: f32, height_pt: f32, scale_factor: f32) -> Self {
        Self {
            x_pt: x_pt.max(0.0),
            y_pt: y_pt.max(0.0),
            width_pt: width_pt.max(1.0),
            height_pt: height_pt.max(1.0),
            scale_factor: if scale_factor.is_finite() && scale_factor > 0.0 {
                scale_factor
            } else {
                1.0
            },
        }
    }

    /// Converts the logical region into clamped physical pixel bounds `(x, y, w, h)`.
    #[must_use]
    pub fn to_pixel_rect(&self, img_w: u32, img_h: u32) -> (u32, u32, u32, u32) {
        if img_w == 0 || img_h == 0 {
            return (0, 0, 0, 0);
        }
        let x0 = (self.x_pt * self.scale_factor).floor().max(0.0) as u32;
        let y0 = (self.y_pt * self.scale_factor).floor().max(0.0) as u32;
        let x0 = x0.min(img_w - 1);
        let y0 = y0.min(img_h - 1);

        let w_raw = (self.width_pt * self.scale_factor).round().max(1.0) as u32;
        let h_raw = (self.height_pt * self.scale_factor).round().max(1.0) as u32;
        let w = w_raw.min(img_w - x0).max(1);
        let h = h_raw.min(img_h - y0).max(1);
        (x0, y0, w, h)
    }
}

/// Visual evidence produced by capturing, cropping, and annotating a screen region.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VisualAttachment {
    /// Path to the high-resolution PNG cropped strictly to the boxed area.
    pub crop_png_path: PathBuf,
    /// Path to the full-window PNG with a high-contrast bounding box drawn around the selection.
    pub annotated_full_png_path: PathBuf,
    /// Physical pixel width of the cropped region.
    pub crop_width_px: u32,
    /// Physical pixel height of the cropped region.
    pub crop_height_px: u32,
    /// Physical pixel width of the full frame.
    pub full_width_px: u32,
    /// Physical pixel height of the full frame.
    pub full_height_px: u32,
    /// Human-readable coordinates & resolution summary.
    pub region_summary: String,
}

/// An in-memory `RGBA8` frame captured either from a live viewport or headlessly via `wgpu`.
#[derive(Clone, Debug)]
pub struct CapturedFrame {
    width_px: u32,
    height_px: u32,
    scale_factor: f32,
    rgba: Vec<u8>,
}

impl CapturedFrame {
    /// Wraps an existing tightly packed `RGBA8` pixel buffer (e.g. from `egui::Event::Screenshot`).
    pub fn from_rgba(
        width_px: u32,
        height_px: u32,
        scale_factor: f32,
        rgba: Vec<u8>,
    ) -> Result<Self> {
        let expected = (width_px as usize)
            .checked_mul(height_px as usize)
            .and_then(|px| px.checked_mul(4))
            .ok_or(Error::InvalidDimensions {
                width_pt: width_px as f32,
                height_pt: height_px as f32,
                scale_factor,
            })?;
        if width_px == 0 || height_px == 0 || rgba.len() != expected {
            return Err(Error::InvalidDimensions {
                width_pt: width_px as f32,
                height_pt: height_px as f32,
                scale_factor,
            });
        }
        Ok(Self {
            width_px,
            height_px,
            scale_factor,
            rgba,
        })
    }

    /// Physical pixel width.
    #[must_use]
    pub const fn width_px(&self) -> u32 {
        self.width_px
    }

    /// Physical pixel height.
    #[must_use]
    pub const fn height_px(&self) -> u32 {
        self.height_px
    }

    /// Scale factor used when rasterizing this frame.
    #[must_use]
    pub const fn scale_factor(&self) -> f32 {
        self.scale_factor
    }

    /// Physical `(width_px, height_px)` dimensions.
    #[must_use]
    pub const fn dimensions(&self) -> (u32, u32) {
        (self.width_px, self.height_px)
    }

    /// Tightly packed `RGBA8` byte slice.
    #[must_use]
    pub fn as_rgba(&self) -> &[u8] {
        &self.rgba
    }

    /// Consumes the frame and returns the owned `RGBA8` buffer.
    #[must_use]
    pub fn into_rgba(self) -> Vec<u8> {
        self.rgba
    }

    /// Encodes the frame as PNG bytes in memory.
    pub fn encode_png(&self) -> Result<Vec<u8>> {
        let mut out = Cursor::new(Vec::new());
        let encoder = image::codecs::png::PngEncoder::new(&mut out);
        encoder.write_image(
            &self.rgba,
            self.width_px,
            self.height_px,
            image::ExtendedColorType::Rgba8,
        )?;
        Ok(out.into_inner())
    }

    /// Saves the frame as a private (`0o600` on Unix) PNG file, creating parent directories if necessary.
    pub fn save_png(&self, path: impl AsRef<Path>) -> Result<()> {
        let path = path.as_ref();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let png_bytes = self.encode_png()?;
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        use std::io::Write;
        let mut file = opts.open(path)?;
        file.write_all(&png_bytes)?;
        file.flush()?;
        let _ = crate::sandbox::set_private_file_permissions(path);
        Ok(())
    }

    /// Extracts a cropped PNG of `region` AND writes a full-frame PNG with a crisp 4px amber
    /// border + 1px dark outer halo around the selected box so AI councils get both detail & context.
    pub fn crop_and_annotate(
        &self,
        region: SelectionRegion,
        out_dir: impl AsRef<Path>,
        stem: &str,
    ) -> Result<VisualAttachment> {
        let out_dir = out_dir.as_ref();
        fs::create_dir_all(out_dir)?;

        let (rx, ry, rw, rh) = region.to_pixel_rect(self.width_px, self.height_px);
        let crop_rgba = extract_rgba_rect(&self.rgba, self.width_px, rx, ry, rw, rh);
        let crop_frame = Self::from_rgba(rw, rh, region.scale_factor, crop_rgba)?;

        let mut annotated_rgba = self.rgba.clone();
        // 1px dark outer halo + 4px bright amber highlight box around the region.
        draw_rect_outline(
            &mut annotated_rgba,
            self.width_px,
            self.height_px,
            rx.saturating_sub(1),
            ry.saturating_sub(1),
            (rw + 2).min(self.width_px.saturating_sub(rx.saturating_sub(1))),
            (rh + 2).min(self.height_px.saturating_sub(ry.saturating_sub(1))),
            1,
            [15, 23, 42, 255],
        );
        draw_rect_outline(
            &mut annotated_rgba,
            self.width_px,
            self.height_px,
            rx,
            ry,
            rw,
            rh,
            4,
            [251, 191, 36, 255],
        );
        let annotated_frame = Self::from_rgba(
            self.width_px,
            self.height_px,
            self.scale_factor,
            annotated_rgba,
        )?;

        let crop_path = out_dir.join(format!("{stem}-crop.png"));
        let full_path = out_dir.join(format!("{stem}-full-annotated.png"));
        crop_frame.save_png(&crop_path)?;
        annotated_frame.save_png(&full_path)?;

        let region_summary = format!(
            "{}x{} pt ({rw}x{rh} px @ {:.1}x) at ({}, {})",
            region.width_pt.round() as u32,
            region.height_pt.round() as u32,
            region.scale_factor,
            region.x_pt.round() as u32,
            region.y_pt.round() as u32
        );

        Ok(VisualAttachment {
            crop_png_path: crop_path,
            annotated_full_png_path: full_path,
            crop_width_px: rw,
            crop_height_px: rh,
            full_width_px: self.width_px,
            full_height_px: self.height_px,
            region_summary,
        })
    }
}

fn extract_rgba_rect(src: &[u8], src_w: u32, rx: u32, ry: u32, rw: u32, rh: u32) -> Vec<u8> {
    let row_bytes = (rw as usize) * 4;
    let src_stride = (src_w as usize) * 4;
    let mut out = Vec::with_capacity(row_bytes * (rh as usize));
    for row in 0..rh {
        let sy = (ry + row) as usize;
        let start = sy * src_stride + (rx as usize) * 4;
        out.extend_from_slice(&src[start..start + row_bytes]);
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn draw_rect_outline(
    buf: &mut [u8],
    img_w: u32,
    img_h: u32,
    rx: u32,
    ry: u32,
    rw: u32,
    rh: u32,
    thickness: u32,
    color: [u8; 4],
) {
    if rw == 0 || rh == 0 || img_w == 0 || img_h == 0 {
        return;
    }
    let x_end = (rx + rw).min(img_w);
    let y_end = (ry + rh).min(img_h);
    for y in ry..y_end {
        for x in rx..x_end {
            let on_border = x < rx + thickness
                || x + thickness >= x_end
                || y < ry + thickness
                || y + thickness >= y_end;
            if on_border {
                let idx = ((y as usize) * (img_w as usize) + (x as usize)) * 4;
                buf[idx..idx + 4].copy_from_slice(&color);
            }
        }
    }
}

#[cfg(feature = "vision-wgpu")]
mod headless {
    use super::*;
    use egui::{Pos2, RawInput, Rect, Vec2, ViewportId};
    use egui_wgpu::ScreenDescriptor;

    /// Configuration for headless 2x Retina GPU frame capture via [`HeadlessCamera`].
    #[derive(Clone, Debug)]
    pub struct RenderConfig {
        pub width_pt: f32,
        pub height_pt: f32,
        pub scale_factor: f32,
        pub warmup_frames: usize,
        pub frame_dt_secs: f64,
        pub clear_color: wgpu::Color,
    }

    impl Default for RenderConfig {
        fn default() -> Self {
            Self::retina_1280x800()
        }
    }

    impl RenderConfig {
        /// Preset for `1280×800` logical points at `2.0x` Retina (`2560×1600` px).
        #[must_use]
        pub const fn retina_1280x800() -> Self {
            Self {
                width_pt: 1280.0,
                height_pt: 800.0,
                scale_factor: 2.0,
                warmup_frames: 3,
                frame_dt_secs: 0.25,
                clear_color: wgpu::Color::BLACK,
            }
        }

        /// Preset for `1440×900` logical points at `2.0x` Retina (`2880×1800` px).
        #[must_use]
        pub const fn retina_1440x900() -> Self {
            Self {
                width_pt: 1440.0,
                height_pt: 900.0,
                scale_factor: 2.0,
                warmup_frames: 3,
                frame_dt_secs: 0.25,
                clear_color: wgpu::Color::BLACK,
            }
        }

        #[must_use]
        pub const fn with_size(mut self, width_pt: f32, height_pt: f32) -> Self {
            self.width_pt = width_pt;
            self.height_pt = height_pt;
            self
        }

        #[must_use]
        pub const fn with_scale(mut self, scale_factor: f32) -> Self {
            self.scale_factor = scale_factor;
            self
        }

        #[must_use]
        pub const fn with_warmup_frames(mut self, warmup_frames: usize) -> Self {
            self.warmup_frames = warmup_frames;
            self
        }

        pub fn pixel_size(&self) -> Result<(u32, u32)> {
            if !self.width_pt.is_finite()
                || !self.height_pt.is_finite()
                || !self.scale_factor.is_finite()
                || self.width_pt <= 0.0
                || self.height_pt <= 0.0
                || self.scale_factor <= 0.0
            {
                return Err(Error::InvalidDimensions {
                    width_pt: self.width_pt,
                    height_pt: self.height_pt,
                    scale_factor: self.scale_factor,
                });
            }
            let w = (self.width_pt * self.scale_factor).round();
            let h = (self.height_pt * self.scale_factor).round();
            if !w.is_finite() || !h.is_finite() || w < 1.0 || h < 1.0 || w > 16384.0 || h > 16384.0
            {
                return Err(Error::InvalidDimensions {
                    width_pt: self.width_pt,
                    height_pt: self.height_pt,
                    scale_factor: self.scale_factor,
                });
            }
            Ok((w as u32, h as u32))
        }
    }

    /// Adapter selection options for [`HeadlessCamera`].
    #[derive(Clone, Debug)]
    pub struct CameraOptions {
        pub power_preference: wgpu::PowerPreference,
        pub force_fallback_adapter: bool,
    }

    impl Default for CameraOptions {
        fn default() -> Self {
            Self {
                power_preference: wgpu::PowerPreference::HighPerformance,
                force_fallback_adapter: false,
            }
        }
    }

    /// Headless 2x Retina GPU renderer (`wgpu` + `egui_wgpu`) for zero-window visual inspection.
    pub struct HeadlessCamera {
        device: wgpu::Device,
        queue: wgpu::Queue,
        adapter_info: wgpu::AdapterInfo,
    }

    impl HeadlessCamera {
        /// Initializes a headless GPU camera with default [`CameraOptions`].
        pub fn new() -> Result<Self> {
            Self::new_with_options(CameraOptions::default())
        }

        /// Initializes a headless GPU camera with explicit [`CameraOptions`].
        pub fn new_with_options(opts: CameraOptions) -> Result<Self> {
            pollster::block_on(Self::new_async(opts))
        }

        /// Asynchronous constructor.
        pub async fn new_async(opts: CameraOptions) -> Result<Self> {
            let instance = wgpu::Instance::default();
            let adapter = instance
                .request_adapter(&wgpu::RequestAdapterOptions {
                    power_preference: opts.power_preference,
                    compatible_surface: None,
                    force_fallback_adapter: opts.force_fallback_adapter,
                })
                .await
                .ok_or(Error::NoAdapter)?;

            let adapter_info = adapter.get_info();
            let (device, queue) = adapter
                .request_device(&wgpu::DeviceDescriptor::default(), None)
                .await
                .map_err(|e| Error::BufferMap(e.to_string()))?;

            Ok(Self {
                device,
                queue,
                adapter_info,
            })
        }

        /// Active GPU adapter metadata (e.g. Apple M4 Pro Metal).
        #[must_use]
        pub const fn adapter_info(&self) -> &wgpu::AdapterInfo {
            &self.adapter_info
        }

        /// Renders `ui_fn` offscreen onto a GPU texture and reads back a crisp [`CapturedFrame`].
        pub fn render_frame<S, F>(
            &self,
            config: &RenderConfig,
            setup_ctx: S,
            mut ui_fn: F,
        ) -> Result<CapturedFrame>
        where
            S: FnOnce(&egui::Context),
            F: FnMut(&egui::Context, usize),
        {
            if config.warmup_frames == 0 {
                return Err(Error::InvalidDimensions {
                    width_pt: config.width_pt,
                    height_pt: config.height_pt,
                    scale_factor: config.scale_factor,
                });
            }
            let (width_px, height_px) = config.pixel_size()?;

            let ctx = egui::Context::default();
            setup_ctx(&ctx);

            let mut renderer = egui_wgpu::Renderer::new(
                &self.device,
                wgpu::TextureFormat::Rgba8Unorm,
                None,
                1,
                false,
            );
            let texture = self.device.create_texture(&wgpu::TextureDescriptor {
                label: Some("wingwalk_headless_rt"),
                size: wgpu::Extent3d {
                    width: width_px,
                    height: height_px,
                    depth_or_array_layers: 1,
                },
                mip_level_count: 1,
                sample_count: 1,
                dimension: wgpu::TextureDimension::D2,
                format: wgpu::TextureFormat::Rgba8Unorm,
                usage: wgpu::TextureUsages::RENDER_ATTACHMENT | wgpu::TextureUsages::COPY_SRC,
                view_formats: &[],
            });
            let view = texture.create_view(&wgpu::TextureViewDescriptor::default());
            let screen_descriptor = ScreenDescriptor {
                size_in_pixels: [width_px, height_px],
                pixels_per_point: config.scale_factor,
            };

            let mut final_output = None;
            for step in 0..config.warmup_frames {
                let mut raw_input = RawInput {
                    screen_rect: Some(Rect::from_min_size(
                        Pos2::ZERO,
                        Vec2::new(config.width_pt, config.height_pt),
                    )),
                    time: Some(step as f64 * config.frame_dt_secs),
                    ..Default::default()
                };
                raw_input
                    .viewports
                    .entry(ViewportId::ROOT)
                    .or_default()
                    .native_pixels_per_point = Some(config.scale_factor);

                let out = ctx.run(raw_input, |c| ui_fn(c, step));
                for (id, delta) in &out.textures_delta.set {
                    renderer.update_texture(&self.device, &self.queue, *id, delta);
                }
                if step + 1 < config.warmup_frames {
                    for id in &out.textures_delta.free {
                        renderer.free_texture(id);
                    }
                } else {
                    final_output = Some(out);
                }
            }

            let out = final_output.ok_or_else(|| Error::BufferMap("missing frame".into()))?;
            let paint_jobs = ctx.tessellate(out.shapes, out.pixels_per_point);

            let mut encoder = self
                .device
                .create_command_encoder(&wgpu::CommandEncoderDescriptor {
                    label: Some("wingwalk_headless_encoder"),
                });
            let user_cmds = renderer.update_buffers(
                &self.device,
                &self.queue,
                &mut encoder,
                &paint_jobs,
                &screen_descriptor,
            );

            {
                let mut rpass = encoder
                    .begin_render_pass(&wgpu::RenderPassDescriptor {
                        label: Some("wingwalk_headless_pass"),
                        color_attachments: &[Some(wgpu::RenderPassColorAttachment {
                            view: &view,
                            resolve_target: None,
                            ops: wgpu::Operations {
                                load: wgpu::LoadOp::Clear(config.clear_color),
                                store: wgpu::StoreOp::Store,
                            },
                        })],
                        depth_stencil_attachment: None,
                        occlusion_query_set: None,
                        timestamp_writes: None,
                    })
                    .forget_lifetime();
                renderer.render(&mut rpass, &paint_jobs, &screen_descriptor);
            }

            let unpadded_row = width_px * 4;
            let align = wgpu::COPY_BYTES_PER_ROW_ALIGNMENT;
            let padded_row = unpadded_row.div_ceil(align) * align;
            let staging = self.device.create_buffer(&wgpu::BufferDescriptor {
                label: Some("wingwalk_headless_readback"),
                size: u64::from(padded_row) * u64::from(height_px),
                usage: wgpu::BufferUsages::COPY_DST | wgpu::BufferUsages::MAP_READ,
                mapped_at_creation: false,
            });

            encoder.copy_texture_to_buffer(
                wgpu::TexelCopyTextureInfo {
                    texture: &texture,
                    mip_level: 0,
                    origin: wgpu::Origin3d::ZERO,
                    aspect: wgpu::TextureAspect::All,
                },
                wgpu::TexelCopyBufferInfo {
                    buffer: &staging,
                    layout: wgpu::TexelCopyBufferLayout {
                        offset: 0,
                        bytes_per_row: Some(padded_row),
                        rows_per_image: Some(height_px),
                    },
                },
                wgpu::Extent3d {
                    width: width_px,
                    height: height_px,
                    depth_or_array_layers: 1,
                },
            );

            let mut submits = user_cmds;
            submits.push(encoder.finish());
            self.queue.submit(submits);

            let slice = staging.slice(..);
            let (tx, rx) = std::sync::mpsc::channel();
            slice.map_async(wgpu::MapMode::Read, move |res| {
                let _ = tx.send(res);
            });
            self.device.poll(wgpu::Maintain::Wait);
            rx.recv()
                .map_err(|e| Error::BufferMap(format!("channel closed: {e}")))?
                .map_err(|e| Error::BufferMap(e.to_string()))?;

            let mapped = slice.get_mapped_range();
            let mut rgba = Vec::with_capacity((unpadded_row * height_px) as usize);
            for row in 0..height_px {
                let s = (row * padded_row) as usize;
                rgba.extend_from_slice(&mapped[s..s + unpadded_row as usize]);
            }
            drop(mapped);
            staging.unmap();
            for id in &out.textures_delta.free {
                renderer.free_texture(id);
            }

            CapturedFrame::from_rgba(width_px, height_px, config.scale_factor, rgba)
        }

        /// Renders `ui_fn` directly to a PNG file on disk.
        pub fn render_png<S, F>(
            &self,
            config: &RenderConfig,
            out_path: impl AsRef<Path>,
            setup_ctx: S,
            ui_fn: F,
        ) -> Result<PathBuf>
        where
            S: FnOnce(&egui::Context),
            F: FnMut(&egui::Context, usize),
        {
            let path = out_path.as_ref().to_path_buf();
            let frame = self.render_frame(config, setup_ctx, ui_fn)?;
            frame.save_png(&path)?;
            Ok(path)
        }
    }
}

#[cfg(feature = "vision-wgpu")]
pub use headless::{CameraOptions, HeadlessCamera, RenderConfig};
