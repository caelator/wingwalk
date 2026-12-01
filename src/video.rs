use crate::sandbox::{home_dir, scrubbed_command};
use crate::vision::{CameraOptions, CapturedFrame, RenderConfig};
use crate::{Error, Result};
use egui::{
    Event, Key, Modifiers, PointerButton, Pos2, RawInput, Rect, Shape, Vec2, ViewportCommand,
    ViewportId,
};
use egui_wgpu::ScreenDescriptor;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::fs::{self, File};
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;

/// Target UI element or screen coordinate for synthetic action replay.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Target {
    Point(f32, f32),
    Text(String),
}

/// Deterministic user action injected into [`HeadlessSession`] frame-by-frame.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum UiAction {
    Wait {
        ms: u64,
    },
    MoveTo {
        target: Target,
        duration_ms: u64,
    },
    Click {
        target: Target,
    },
    Drag {
        from: Target,
        to: Target,
        duration_ms: u64,
    },
    TypeText {
        text: String,
        char_delay_ms: u64,
    },
    KeyPress {
        key: String,
        shift: bool,
        command: bool,
    },
    Scroll {
        delta_x: f32,
        delta_y: f32,
    },
    AssertVisible {
        text: String,
    },
    Snapshot {
        path: PathBuf,
    },
}

/// Ordered script of UI actions for headless video recording or repro verification.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ActionScript {
    pub actions: Vec<UiAction>,
}

impl ActionScript {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn wait(mut self, ms: u64) -> Self {
        self.actions.push(UiAction::Wait { ms });
        self
    }

    #[must_use]
    pub fn move_to(mut self, target: Target, duration_ms: u64) -> Self {
        self.actions.push(UiAction::MoveTo {
            target,
            duration_ms,
        });
        self
    }

    #[must_use]
    pub fn click_text(mut self, text: impl Into<String>) -> Self {
        self.actions.push(UiAction::Click {
            target: Target::Text(text.into()),
        });
        self
    }

    #[must_use]
    pub fn click_point(mut self, x: f32, y: f32) -> Self {
        self.actions.push(UiAction::Click {
            target: Target::Point(x, y),
        });
        self
    }

    #[must_use]
    pub fn drag_points(mut self, x0: f32, y0: f32, x1: f32, y1: f32, duration_ms: u64) -> Self {
        self.actions.push(UiAction::Drag {
            from: Target::Point(x0, y0),
            to: Target::Point(x1, y1),
            duration_ms,
        });
        self
    }

    #[must_use]
    pub fn type_text(mut self, text: impl Into<String>, char_delay_ms: u64) -> Self {
        self.actions.push(UiAction::TypeText {
            text: text.into(),
            char_delay_ms,
        });
        self
    }

    #[must_use]
    pub fn key_press(mut self, key: impl Into<String>, shift: bool, command: bool) -> Self {
        self.actions.push(UiAction::KeyPress {
            key: key.into(),
            shift,
            command,
        });
        self
    }

    #[must_use]
    pub fn assert_visible(mut self, text: impl Into<String>) -> Self {
        self.actions
            .push(UiAction::AssertVisible { text: text.into() });
        self
    }

    #[must_use]
    pub fn snapshot(mut self, path: impl Into<PathBuf>) -> Self {
        self.actions.push(UiAction::Snapshot { path: path.into() });
        self
    }
}

/// Rolling ring buffer recording recent `egui` pointer clicks and text inputs into an [`ActionScript`].
#[derive(Clone, Debug)]
pub struct ActionRecorder {
    max_actions: usize,
    actions: VecDeque<UiAction>,
}

impl Default for ActionRecorder {
    fn default() -> Self {
        Self::new(100)
    }
}

impl ActionRecorder {
    #[must_use]
    pub fn new(max_actions: usize) -> Self {
        Self {
            max_actions: max_actions.max(1),
            actions: VecDeque::with_capacity(max_actions.min(128)),
        }
    }

    /// Observes `ctx.input(...)` events for this frame and appends matching [`UiAction`]s.
    pub fn observe_ctx(&mut self, ctx: &egui::Context) {
        ctx.input(|i| {
            for ev in &i.events {
                match ev {
                    Event::PointerButton {
                        pos,
                        button: PointerButton::Primary,
                        pressed: true,
                        ..
                    } => {
                        self.push(UiAction::Click {
                            target: Target::Point(pos.x, pos.y),
                        });
                    }
                    Event::Text(t) if !t.is_empty() => {
                        self.push(UiAction::TypeText {
                            text: t.clone(),
                            char_delay_ms: 40,
                        });
                    }
                    _ => {}
                }
            }
        });
    }

    fn push(&mut self, action: UiAction) {
        if self.actions.len() >= self.max_actions {
            self.actions.pop_front();
        }
        self.actions.push_back(action);
    }

    #[must_use]
    pub fn to_script(&self) -> ActionScript {
        ActionScript {
            actions: self.actions.iter().cloned().collect(),
        }
    }
}

/// Output container format for [`HeadlessSession::record_script`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum VideoFormat {
    #[default]
    Apng,
    Gif,
    PngSequence,
    Mp4H264,
}

/// Configuration for headless GPU action-replay video rendering.
#[derive(Clone, Debug)]
pub struct VideoConfig {
    pub render: RenderConfig,
    pub fps: u32,
    pub format: VideoFormat,
    pub draw_cursor: bool,
    pub deduplicate_frames: bool,
}

impl Default for VideoConfig {
    fn default() -> Self {
        Self {
            render: RenderConfig::retina_1280x800(),
            fps: 24,
            format: VideoFormat::Apng,
            draw_cursor: true,
            deduplicate_frames: true,
        }
    }
}

/// Summary metrics produced after a completed video recording.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordingSummary {
    pub out_path: PathBuf,
    pub frames_rendered: u32,
    pub frames_written: u32,
    pub duration_ms: u64,
    pub format: VideoFormat,
}

/// Pixel-level difference summary between two [`CapturedFrame`]s.
#[derive(Clone, Debug)]
pub struct VisualDiff {
    pub changed_pixels: u64,
    pub total_pixels: u64,
    pub changed_ratio: f32,
    pub diff_frame: CapturedFrame,
}

/// Computes a visual diff image highlighting pixel changes in bright amber/magenta.
pub fn compute_visual_diff(before: &CapturedFrame, after: &CapturedFrame) -> Result<VisualDiff> {
    if before.dimensions() != after.dimensions() {
        return Err(Error::InvalidDimensions {
            width_pt: after.width_px() as f32,
            height_pt: after.height_px() as f32,
            scale_factor: after.scale_factor(),
        });
    }
    let (w, h) = before.dimensions();
    let total_pixels = u64::from(w) * u64::from(h);
    let b = before.as_rgba();
    let a = after.as_rgba();
    let mut out = Vec::with_capacity(a.len());
    let mut changed_pixels = 0_u64;

    for (bp, ap) in b.chunks_exact(4).zip(a.chunks_exact(4)) {
        let diff = bp[0].abs_diff(ap[0]) as u16
            + bp[1].abs_diff(ap[1]) as u16
            + bp[2].abs_diff(ap[2]) as u16;
        if diff > 18 {
            changed_pixels += 1;
            out.extend_from_slice(&[251, 191, 36, 255]);
        } else {
            out.extend_from_slice(&[ap[0] / 3, ap[1] / 3, ap[2] / 3, 255]);
        }
    }

    let diff_frame = CapturedFrame::from_rgba(w, h, after.scale_factor(), out)?;
    let changed_ratio = if total_pixels == 0 {
        0.0
    } else {
        changed_pixels as f32 / total_pixels as f32
    };
    Ok(VisualDiff {
        changed_pixels,
        total_pixels,
        changed_ratio,
        diff_frame,
    })
}

/// Persistent headless `wgpu` + `egui` session for multi-frame action replay and streaming video
/// export with bounded $O(2\text{ frames})$ memory usage.
pub struct HeadlessSession {
    device: wgpu::Device,
    queue: wgpu::Queue,
    config: RenderConfig,
    width_px: u32,
    height_px: u32,
    padded_row: u32,
    ctx: egui::Context,
    renderer: egui_wgpu::Renderer,
    texture: wgpu::Texture,
    view: wgpu::TextureView,
    staging: wgpu::Buffer,
    last_text_rects: Vec<(String, Rect)>,
    pending_screenshot: bool,
    cursor_pos: Pos2,
    cursor_down: bool,
    click_ripple_frames: u8,
    virtual_time_secs: f64,
}

impl HeadlessSession {
    /// Initializes a reusable GPU session for `config`.
    pub fn new<S: FnOnce(&egui::Context)>(config: RenderConfig, setup_ctx: S) -> Result<Self> {
        let opts = CameraOptions::default();
        let instance = wgpu::Instance::default();
        let adapter = pollster::block_on(instance.request_adapter(&wgpu::RequestAdapterOptions {
            power_preference: opts.power_preference,
            compatible_surface: None,
            force_fallback_adapter: opts.force_fallback_adapter,
        }))
        .ok_or(Error::NoAdapter)?;

        let (device, queue) =
            pollster::block_on(adapter.request_device(&wgpu::DeviceDescriptor::default(), None))
                .map_err(|e| Error::BufferMap(e.to_string()))?;

        let (width_px, height_px) = config.pixel_size()?;
        let ctx = egui::Context::default();
        setup_ctx(&ctx);

        let renderer =
            egui_wgpu::Renderer::new(&device, wgpu::TextureFormat::Rgba8Unorm, None, 1, false);
        let texture = device.create_texture(&wgpu::TextureDescriptor {
            label: Some("wingwalk_video_rt"),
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

        let unpadded_row = width_px * 4;
        let align = wgpu::COPY_BYTES_PER_ROW_ALIGNMENT;
        let padded_row = unpadded_row.div_ceil(align) * align;
        let staging = device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("wingwalk_video_staging"),
            size: u64::from(padded_row) * u64::from(height_px),
            usage: wgpu::BufferUsages::COPY_DST | wgpu::BufferUsages::MAP_READ,
            mapped_at_creation: false,
        });

        Ok(Self {
            device,
            queue,
            config,
            width_px,
            height_px,
            padded_row,
            ctx,
            renderer,
            texture,
            view,
            staging,
            last_text_rects: Vec::new(),
            pending_screenshot: false,
            cursor_pos: Pos2::new(40.0, 40.0),
            cursor_down: false,
            click_ripple_frames: 0,
            virtual_time_secs: 0.0,
        })
    }

    /// Resolves a [`Target`] against the previous rendered frame's text bounding rects.
    pub fn resolve_target(&self, target: &Target) -> Result<Pos2> {
        match target {
            Target::Point(x, y) => Ok(Pos2::new(*x, *y)),
            Target::Text(needle) => {
                let needle_lc = needle.to_ascii_lowercase();
                if let Some((_, rect)) = self
                    .last_text_rects
                    .iter()
                    .find(|(text, _)| text.trim().eq_ignore_ascii_case(needle.trim()))
                {
                    return Ok(rect.center());
                }
                if let Some((_, rect)) = self
                    .last_text_rects
                    .iter()
                    .find(|(text, _)| text.to_ascii_lowercase().contains(&needle_lc))
                {
                    return Ok(rect.center());
                }
                let sample: Vec<&str> = self
                    .last_text_rects
                    .iter()
                    .take(15)
                    .map(|(t, _)| t.as_str())
                    .collect();
                Err(Error::TargetNotFound(format!(
                    "{needle} (visible: {sample:?})"
                )))
            }
        }
    }

    /// Advances the app by one frame with `events`, rendering to GPU and returning [`CapturedFrame`].
    pub fn step_frame<F>(
        &mut self,
        events: Vec<Event>,
        dt_secs: f64,
        draw_cursor: bool,
        mut ui_fn: F,
    ) -> Result<CapturedFrame>
    where
        F: FnMut(&egui::Context),
    {
        let mut frame_events = events;
        if self.pending_screenshot {
            self.pending_screenshot = false;
            let last_rgba = self.readback_rgba()?;
            let color_img = egui::ColorImage::from_rgba_unmultiplied(
                [self.width_px as usize, self.height_px as usize],
                &last_rgba,
            );
            frame_events.push(Event::Screenshot {
                viewport_id: ViewportId::ROOT,
                user_data: egui::UserData::default(),
                image: Arc::new(color_img),
            });
        }

        self.virtual_time_secs += dt_secs.max(0.001);
        let mut raw_input = RawInput {
            screen_rect: Some(Rect::from_min_size(
                Pos2::ZERO,
                Vec2::new(self.config.width_pt, self.config.height_pt),
            )),
            time: Some(self.virtual_time_secs),
            events: frame_events,
            ..Default::default()
        };
        raw_input
            .viewports
            .entry(ViewportId::ROOT)
            .or_default()
            .native_pixels_per_point = Some(self.config.scale_factor);

        let cursor_pos = self.cursor_pos;
        let ripple = self.click_ripple_frames;
        let cursor_down = self.cursor_down;

        let out = self.ctx.run(raw_input, |c| {
            ui_fn(c);
            if draw_cursor {
                let p = c.layer_painter(egui::LayerId::new(
                    egui::Order::Tooltip,
                    egui::Id::new("wingwalk_replay_cursor"),
                ));
                if ripple > 0 {
                    let r = 8.0 + f32::from(6 - ripple.min(6)) * 3.0;
                    p.circle_stroke(
                        cursor_pos,
                        r,
                        egui::Stroke::new(2.0, egui::Color32::from_rgb(251, 191, 36)),
                    );
                }
                let fill = if cursor_down {
                    egui::Color32::from_rgb(251, 191, 36)
                } else {
                    egui::Color32::WHITE
                };
                p.circle_filled(cursor_pos, 5.5, fill);
                p.circle_stroke(
                    cursor_pos,
                    5.5,
                    egui::Stroke::new(1.5, egui::Color32::from_rgb(15, 23, 42)),
                );
            }
        });
        if self.click_ripple_frames > 0 {
            self.click_ripple_frames -= 1;
        }

        if let Some(vp) = out.viewport_output.get(&ViewportId::ROOT)
            && vp
                .commands
                .iter()
                .any(|c| matches!(c, ViewportCommand::Screenshot(_)))
        {
            self.pending_screenshot = true;
        }

        self.last_text_rects.clear();
        for clipped in &out.shapes {
            collect_text_rects(&clipped.shape, &mut self.last_text_rects);
        }

        for (id, delta) in &out.textures_delta.set {
            self.renderer
                .update_texture(&self.device, &self.queue, *id, delta);
        }

        let paint_jobs = self.ctx.tessellate(out.shapes, out.pixels_per_point);
        let screen_descriptor = ScreenDescriptor {
            size_in_pixels: [self.width_px, self.height_px],
            pixels_per_point: self.config.scale_factor,
        };

        let mut encoder = self
            .device
            .create_command_encoder(&wgpu::CommandEncoderDescriptor {
                label: Some("wingwalk_video_encoder"),
            });
        let user_cmds = self.renderer.update_buffers(
            &self.device,
            &self.queue,
            &mut encoder,
            &paint_jobs,
            &screen_descriptor,
        );

        {
            let mut rpass = encoder
                .begin_render_pass(&wgpu::RenderPassDescriptor {
                    label: Some("wingwalk_video_pass"),
                    color_attachments: &[Some(wgpu::RenderPassColorAttachment {
                        view: &self.view,
                        resolve_target: None,
                        ops: wgpu::Operations {
                            load: wgpu::LoadOp::Clear(self.config.clear_color),
                            store: wgpu::StoreOp::Store,
                        },
                    })],
                    depth_stencil_attachment: None,
                    occlusion_query_set: None,
                    timestamp_writes: None,
                })
                .forget_lifetime();
            self.renderer
                .render(&mut rpass, &paint_jobs, &screen_descriptor);
        }

        encoder.copy_texture_to_buffer(
            wgpu::TexelCopyTextureInfo {
                texture: &self.texture,
                mip_level: 0,
                origin: wgpu::Origin3d::ZERO,
                aspect: wgpu::TextureAspect::All,
            },
            wgpu::TexelCopyBufferInfo {
                buffer: &self.staging,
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

        let mut submits = user_cmds;
        submits.push(encoder.finish());
        self.queue.submit(submits);

        let rgba = self.readback_rgba()?;
        for id in &out.textures_delta.free {
            self.renderer.free_texture(id);
        }

        CapturedFrame::from_rgba(
            self.width_px,
            self.height_px,
            self.config.scale_factor,
            rgba,
        )
    }

    fn readback_rgba(&self) -> Result<Vec<u8>> {
        let slice = self.staging.slice(..);
        let (tx, rx) = std::sync::mpsc::channel();
        slice.map_async(wgpu::MapMode::Read, move |res| {
            let _ = tx.send(res);
        });
        self.device.poll(wgpu::Maintain::Wait);
        rx.recv()
            .map_err(|e| Error::BufferMap(format!("channel closed: {e}")))?
            .map_err(|e| Error::BufferMap(e.to_string()))?;

        let unpadded_row = (self.width_px * 4) as usize;
        let padded_row = self.padded_row as usize;
        let mapped = slice.get_mapped_range();
        let mut rgba = Vec::with_capacity(unpadded_row * self.height_px as usize);
        for row in 0..self.height_px as usize {
            let s = row * padded_row;
            rgba.extend_from_slice(&mapped[s..s + unpadded_row]);
        }
        drop(mapped);
        self.staging.unmap();
        Ok(rgba)
    }

    /// Replays `script` step-by-step and streams rendered frames into `out_path` with bounded
    /// $O(2\text{ frames})$ memory.
    pub fn record_script<F>(
        &mut self,
        video_cfg: &VideoConfig,
        script: &ActionScript,
        out_path: impl AsRef<Path>,
        mut ui_fn: F,
    ) -> Result<RecordingSummary>
    where
        F: FnMut(&egui::Context),
    {
        let out_path = out_path.as_ref().to_path_buf();
        let fps = video_cfg.fps.max(1);
        let frame_ms = (1000 / u64::from(fps)).max(16);
        let dt_secs = 1.0 / f64::from(fps);

        // Warm up initial layout so Target::Text labels exist before first action.
        for _ in 0..self.config.warmup_frames.max(1) {
            let _ = self.step_frame(Vec::new(), dt_secs, false, &mut ui_fn)?;
        }

        let encoder = StreamingEncoder::create(
            video_cfg.format,
            &out_path,
            self.width_px,
            self.height_px,
            fps,
        )?;
        let mut sink = FrameSink {
            encoder,
            prev_frame: None,
            pending_delay_ms: frame_ms,
            frame_ms,
            deduplicate: video_cfg.deduplicate_frames,
            frames_rendered: 0,
        };

        // Record initial settled frame.
        let init_frame = self.step_frame(Vec::new(), dt_secs, video_cfg.draw_cursor, &mut ui_fn)?;
        sink.push(init_frame)?;

        for action in &script.actions {
            match action {
                UiAction::Wait { ms } => {
                    let steps = ((*ms).div_ceil(frame_ms)).max(1);
                    for _ in 0..steps {
                        let f = self.step_frame(
                            Vec::new(),
                            dt_secs,
                            video_cfg.draw_cursor,
                            &mut ui_fn,
                        )?;
                        sink.push(f)?;
                    }
                }
                UiAction::MoveTo {
                    target,
                    duration_ms,
                } => {
                    let start = self.cursor_pos;
                    let end = self.resolve_target(target)?;
                    let steps = ((*duration_ms).div_ceil(frame_ms)).max(1);
                    for i in 1..=steps {
                        let t = ease_in_out(i as f32 / steps as f32);
                        let pos = Pos2::new(
                            start.x + (end.x - start.x) * t,
                            start.y + (end.y - start.y) * t,
                        );
                        self.cursor_pos = pos;
                        let f = self.step_frame(
                            vec![Event::PointerMoved(pos)],
                            dt_secs,
                            video_cfg.draw_cursor,
                            &mut ui_fn,
                        )?;
                        sink.push(f)?;
                    }
                }
                UiAction::Click { target } => {
                    let pos = self.resolve_target(target)?;
                    self.cursor_pos = pos;
                    self.cursor_down = true;
                    self.click_ripple_frames = 6;
                    let down = self.step_frame(
                        vec![
                            Event::PointerMoved(pos),
                            Event::PointerButton {
                                pos,
                                button: PointerButton::Primary,
                                pressed: true,
                                modifiers: Modifiers::NONE,
                            },
                        ],
                        dt_secs,
                        video_cfg.draw_cursor,
                        &mut ui_fn,
                    )?;
                    sink.push(down)?;

                    self.cursor_down = false;
                    let up = self.step_frame(
                        vec![Event::PointerButton {
                            pos,
                            button: PointerButton::Primary,
                            pressed: false,
                            modifiers: Modifiers::NONE,
                        }],
                        dt_secs,
                        video_cfg.draw_cursor,
                        &mut ui_fn,
                    )?;
                    sink.push(up)?;

                    // Pump 1 extra frame so deferred click / screenshot commands execute.
                    let settle =
                        self.step_frame(Vec::new(), dt_secs, video_cfg.draw_cursor, &mut ui_fn)?;
                    sink.push(settle)?;
                }
                UiAction::Drag {
                    from,
                    to,
                    duration_ms,
                } => {
                    let p0 = self.resolve_target(from)?;
                    let p1 = self.resolve_target(to)?;
                    self.cursor_pos = p0;
                    self.cursor_down = true;
                    let start_f = self.step_frame(
                        vec![
                            Event::PointerMoved(p0),
                            Event::PointerButton {
                                pos: p0,
                                button: PointerButton::Primary,
                                pressed: true,
                                modifiers: Modifiers::NONE,
                            },
                        ],
                        dt_secs,
                        video_cfg.draw_cursor,
                        &mut ui_fn,
                    )?;
                    sink.push(start_f)?;

                    let steps = ((*duration_ms).div_ceil(frame_ms)).max(2);
                    for i in 1..=steps {
                        let t = ease_in_out(i as f32 / steps as f32);
                        let pos = Pos2::new(p0.x + (p1.x - p0.x) * t, p0.y + (p1.y - p0.y) * t);
                        self.cursor_pos = pos;
                        let f = self.step_frame(
                            vec![Event::PointerMoved(pos)],
                            dt_secs,
                            video_cfg.draw_cursor,
                            &mut ui_fn,
                        )?;
                        sink.push(f)?;
                    }

                    self.cursor_down = false;
                    let release_f = self.step_frame(
                        vec![Event::PointerButton {
                            pos: p1,
                            button: PointerButton::Primary,
                            pressed: false,
                            modifiers: Modifiers::NONE,
                        }],
                        dt_secs,
                        video_cfg.draw_cursor,
                        &mut ui_fn,
                    )?;
                    sink.push(release_f)?;

                    // Step 2 frames so ViewportCommand::Screenshot -> Event::Screenshot loopback completes.
                    for _ in 0..2 {
                        let f = self.step_frame(
                            Vec::new(),
                            dt_secs,
                            video_cfg.draw_cursor,
                            &mut ui_fn,
                        )?;
                        sink.push(f)?;
                    }
                }
                UiAction::TypeText {
                    text,
                    char_delay_ms,
                } => {
                    let steps_per_char = ((*char_delay_ms).div_ceil(frame_ms)).max(1);
                    for ch in text.chars() {
                        let f = self.step_frame(
                            vec![Event::Text(ch.to_string())],
                            dt_secs,
                            video_cfg.draw_cursor,
                            &mut ui_fn,
                        )?;
                        sink.push(f)?;
                        for _ in 1..steps_per_char {
                            let hold = self.step_frame(
                                Vec::new(),
                                dt_secs,
                                video_cfg.draw_cursor,
                                &mut ui_fn,
                            )?;
                            sink.push(hold)?;
                        }
                    }
                }
                UiAction::KeyPress {
                    key,
                    shift,
                    command,
                } => {
                    let parsed = parse_egui_key(key)?;
                    let mods = Modifiers {
                        shift: *shift,
                        command: *command,
                        ctrl: *command,
                        ..Modifiers::NONE
                    };
                    let f = self.step_frame(
                        vec![Event::Key {
                            key: parsed,
                            physical_key: Some(parsed),
                            pressed: true,
                            repeat: false,
                            modifiers: mods,
                        }],
                        dt_secs,
                        video_cfg.draw_cursor,
                        &mut ui_fn,
                    )?;
                    sink.push(f)?;
                }
                UiAction::Scroll { delta_x, delta_y } => {
                    let f = self.step_frame(
                        vec![Event::MouseWheel {
                            unit: egui::MouseWheelUnit::Point,
                            delta: Vec2::new(*delta_x, *delta_y),
                            modifiers: Modifiers::NONE,
                        }],
                        dt_secs,
                        video_cfg.draw_cursor,
                        &mut ui_fn,
                    )?;
                    sink.push(f)?;
                }
                UiAction::AssertVisible { text } => {
                    let _ = self.resolve_target(&Target::Text(text.clone()))?;
                }
                UiAction::Snapshot { path } => {
                    sink.save_latest(path)?;
                }
            }
        }

        let (frames_rendered, frames_written) = sink.finish()?;

        Ok(RecordingSummary {
            out_path,
            frames_rendered,
            frames_written,
            duration_ms: u64::from(frames_rendered) * frame_ms,
            format: video_cfg.format,
        })
    }
}

struct FrameSink {
    encoder: StreamingEncoder,
    prev_frame: Option<CapturedFrame>,
    pending_delay_ms: u64,
    frame_ms: u64,
    deduplicate: bool,
    frames_rendered: u32,
}

impl FrameSink {
    fn push(&mut self, frame: CapturedFrame) -> Result<()> {
        self.frames_rendered += 1;
        if self.deduplicate
            && let Some(ref prev) = self.prev_frame
            && prev.as_rgba() == frame.as_rgba()
        {
            self.pending_delay_ms = self.pending_delay_ms.saturating_add(self.frame_ms);
            return Ok(());
        }
        if let Some(prev) = self.prev_frame.replace(frame) {
            self.encoder.write_frame(&prev, self.pending_delay_ms)?;
            self.pending_delay_ms = self.frame_ms;
        }
        Ok(())
    }

    fn save_latest(&self, path: &Path) -> Result<()> {
        if let Some(ref prev) = self.prev_frame {
            prev.save_png(path)?;
        }
        Ok(())
    }

    fn finish(mut self) -> Result<(u32, u32)> {
        if let Some(last) = self.prev_frame.take() {
            self.encoder.write_frame(&last, self.pending_delay_ms)?;
        }
        let frames_written = self.encoder.finish()?;
        Ok((self.frames_rendered, frames_written))
    }
}

fn ease_in_out(t: f32) -> f32 {
    let x = t.clamp(0.0, 1.0);
    x * x * (3.0 - 2.0 * x)
}

fn collect_text_rects(shape: &Shape, out: &mut Vec<(String, Rect)>) {
    match shape {
        Shape::Text(ts) => {
            let txt = ts.galley.text().to_owned();
            if !txt.trim().is_empty() {
                let rect = Rect::from_min_size(ts.pos, ts.galley.size());
                out.push((txt, rect));
            }
        }
        Shape::Vec(children) => {
            for ch in children {
                collect_text_rects(ch, out);
            }
        }
        _ => {}
    }
}

fn parse_egui_key(name: &str) -> Result<Key> {
    match name.trim().to_ascii_lowercase().as_str() {
        "s" => Ok(Key::S),
        "w" => Ok(Key::W),
        "enter" | "return" => Ok(Key::Enter),
        "escape" | "esc" => Ok(Key::Escape),
        "tab" => Ok(Key::Tab),
        "space" => Ok(Key::Space),
        "backspace" => Ok(Key::Backspace),
        other => Err(Error::Config(format!("unsupported replay key: {other}"))),
    }
}

enum StreamingEncoder {
    Apng {
        writer: Option<png::Writer<BufWriter<File>>>,
        out_path: PathBuf,
        frames_written: u32,
    },
    Gif {
        encoder: image::codecs::gif::GifEncoder<BufWriter<File>>,
        frames_written: u32,
    },
    PngSequence {
        dir: PathBuf,
        frames_written: u32,
    },
    Mp4H264 {
        child: std::process::Child,
        stdin: std::process::ChildStdin,
        frames_written: u32,
    },
}

impl StreamingEncoder {
    fn create(
        format: VideoFormat,
        out_path: &Path,
        width_px: u32,
        height_px: u32,
        fps: u32,
    ) -> Result<Self> {
        if let Some(parent) = out_path.parent()
            && !parent.as_os_str().is_empty()
            && format != VideoFormat::PngSequence
        {
            fs::create_dir_all(parent)?;
        }

        match format {
            VideoFormat::Apng => {
                let file = File::create(out_path)?;
                let mut enc = png::Encoder::new(BufWriter::new(file), width_px, height_px);
                enc.set_color(png::ColorType::Rgba);
                enc.set_depth(png::BitDepth::Eight);
                enc.set_animated(u32::MAX / 2, 0)
                    .map_err(|e| Error::Config(format!("APNG header error: {e}")))?;
                let writer = enc
                    .write_header()
                    .map_err(|e| Error::Config(format!("APNG write header: {e}")))?;
                Ok(Self::Apng {
                    writer: Some(writer),
                    out_path: out_path.to_path_buf(),
                    frames_written: 0,
                })
            }
            VideoFormat::Gif => {
                let file = File::create(out_path)?;
                let mut encoder = image::codecs::gif::GifEncoder::new(BufWriter::new(file));
                encoder
                    .set_repeat(image::codecs::gif::Repeat::Infinite)
                    .map_err(Error::ImageEncode)?;
                Ok(Self::Gif {
                    encoder,
                    frames_written: 0,
                })
            }
            VideoFormat::PngSequence => {
                fs::create_dir_all(out_path)?;
                Ok(Self::PngSequence {
                    dir: out_path.to_path_buf(),
                    frames_written: 0,
                })
            }
            VideoFormat::Mp4H264 => {
                let ff = find_ffmpeg().ok_or_else(|| Error::MissingEncoder("ffmpeg".into()))?;
                let size_arg = format!("{width_px}x{height_px}");
                let fps_arg = fps.to_string();
                let mut cmd = scrubbed_command(&ff, Path::new(".")).into_std();
                cmd.args([
                    "-y", "-f", "rawvideo", "-pix_fmt", "rgba", "-s", &size_arg, "-r", &fps_arg,
                    "-i", "-", "-c:v", "libx264", "-pix_fmt", "yuv420p",
                ])
                .arg(out_path)
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
                let mut child = cmd.spawn()?;
                let stdin = child
                    .stdin
                    .take()
                    .ok_or_else(|| Error::MissingEncoder("ffmpeg stdin unavailable".into()))?;
                Ok(Self::Mp4H264 {
                    child,
                    stdin,
                    frames_written: 0,
                })
            }
        }
    }

    fn write_frame(&mut self, frame: &CapturedFrame, delay_ms: u64) -> Result<()> {
        match self {
            Self::Apng {
                writer,
                frames_written,
                ..
            } => {
                let w = writer
                    .as_mut()
                    .ok_or_else(|| Error::Config("APNG writer closed".into()))?;
                let delay_num = delay_ms.min(u64::from(u16::MAX)) as u16;
                w.set_frame_delay(delay_num, 1000)
                    .map_err(|e| Error::Config(format!("APNG frame delay: {e}")))?;
                w.write_image_data(frame.as_rgba())
                    .map_err(|e| Error::Config(format!("APNG frame write: {e}")))?;
                *frames_written += 1;
                Ok(())
            }
            Self::Gif {
                encoder,
                frames_written,
            } => {
                let img = image::RgbaImage::from_raw(
                    frame.width_px(),
                    frame.height_px(),
                    frame.as_rgba().to_vec(),
                )
                .ok_or(Error::InvalidDimensions {
                    width_pt: frame.width_px() as f32,
                    height_pt: frame.height_px() as f32,
                    scale_factor: frame.scale_factor(),
                })?;
                let delay = image::Delay::from_numer_denom_ms(delay_ms.min(60_000) as u32, 1);
                encoder
                    .encode_frame(image::Frame::from_parts(img, 0, 0, delay))
                    .map_err(Error::ImageEncode)?;
                *frames_written += 1;
                Ok(())
            }
            Self::PngSequence {
                dir,
                frames_written,
            } => {
                *frames_written += 1;
                let path = dir.join(format!("frame-{:05}.png", *frames_written));
                frame.save_png(path)
            }
            Self::Mp4H264 {
                stdin,
                frames_written,
                ..
            } => {
                stdin.write_all(frame.as_rgba())?;
                *frames_written += 1;
                Ok(())
            }
        }
    }

    fn finish(self) -> Result<u32> {
        match self {
            Self::Apng {
                mut writer,
                out_path,
                frames_written,
            } => {
                if let Some(w) = writer.take() {
                    w.finish()
                        .map_err(|e| Error::Config(format!("APNG finish: {e}")))?;
                }
                patch_apng_actl(&out_path, frames_written)?;
                Ok(frames_written)
            }
            Self::Gif {
                encoder,
                frames_written,
            } => {
                drop(encoder);
                Ok(frames_written)
            }
            Self::PngSequence { frames_written, .. } => Ok(frames_written),
            Self::Mp4H264 {
                mut child,
                stdin,
                frames_written,
            } => {
                drop(stdin);
                let status = child.wait()?;
                if !status.success() {
                    return Err(Error::CommandFailed {
                        cmd: "ffmpeg".into(),
                        code: status.code().unwrap_or(-1),
                        stderr: "ffmpeg encoding failed".into(),
                    });
                }
                Ok(frames_written)
            }
        }
    }
}

fn find_ffmpeg() -> Option<PathBuf> {
    let mut dirs = vec![
        PathBuf::from("/opt/homebrew/bin"),
        PathBuf::from("/usr/local/bin"),
        PathBuf::from("/usr/bin"),
    ];
    if let Some(home) = home_dir() {
        dirs.push(home.join(".local/bin"));
    }
    if let Ok(path_env) = std::env::var("PATH") {
        for seg in path_env.split(':') {
            if !seg.is_empty() {
                dirs.push(PathBuf::from(seg));
            }
        }
    }
    dirs.into_iter()
        .map(|d| d.join("ffmpeg"))
        .find(|p| p.is_file())
}

/// Patches the APNG `acTL` chunk's `num_frames` field + CRC32 in-place after streaming ends.
fn patch_apng_actl(path: &Path, num_frames: u32) -> Result<()> {
    let mut file = fs::OpenOptions::new().read(true).write(true).open(path)?;
    let mut header_buf = vec![0_u8; 4096];
    let n = file.read(&mut header_buf)?;
    let slice = &header_buf[..n];

    let Some(pos) = slice.windows(4).position(|w| w == b"acTL") else {
        return Ok(());
    };
    if pos + 16 > slice.len() {
        return Ok(());
    }

    let mut payload = [0_u8; 12];
    payload[0..4].copy_from_slice(b"acTL");
    payload[4..8].copy_from_slice(&num_frames.to_be_bytes());
    payload[8..12].copy_from_slice(&0_u32.to_be_bytes()); // infinite plays
    let crc = crc32_ieee(&payload);

    file.seek(SeekFrom::Start(pos as u64))?;
    file.write_all(&payload)?;
    file.write_all(&crc.to_be_bytes())?;
    file.flush()?;
    Ok(())
}

fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFF_u32;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}
