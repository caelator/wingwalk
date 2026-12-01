use crate::config::{SiteTarget, WingwalkConfig};
use crate::council::{CliCouncilBackend, CliDiscovery, CouncilBackend, SimulatedBackend};
use crate::repair::WingwalkRuntime;
use crate::subject::CalloutSubject;
use crate::ui::{CalloutUiState, begin_frame, render_overlay, voice_mic_button, watch_me_button};
use crate::vision::VisualAttachment;
use crate::{Error, Result};
use serde_json::json;
use std::fs;
use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;

/// Captures a desktop screen region on macOS (`screencapture`) or Linux (`grim`) without `unsafe`.
pub fn capture_os_region(x: i32, y: i32, w: u32, h: u32, out_path: &Path) -> Result<()> {
    if w == 0 || h == 0 {
        return Err(Error::InvalidDimensions {
            width_pt: w as f32,
            height_pt: h as f32,
            scale_factor: 1.0,
        });
    }
    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    #[cfg(target_os = "macos")]
    {
        let region = format!("{x},{y},{w},{h}");
        let out = std::process::Command::new("/usr/sbin/screencapture")
            .args(["-x", "-R", &region])
            .arg(out_path)
            .stdin(Stdio::null())
            .output()?;
        if !out.status.success() {
            return Err(Error::CommandFailed {
                cmd: "screencapture".into(),
                code: out.status.code().unwrap_or(-1),
                stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
            });
        }
        crate::sandbox::set_private_file_permissions(out_path)?;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    {
        let geom = format!("{x},{y} {w}x{h}");
        let out = std::process::Command::new("grim")
            .args(["-g", &geom])
            .arg(out_path)
            .stdin(Stdio::null())
            .output()?;
        if !out.status.success() {
            return Err(Error::CommandFailed {
                cmd: "grim".into(),
                code: out.status.code().unwrap_or(-1),
                stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
            });
        }
        crate::sandbox::set_private_file_permissions(out_path)?;
        Ok(())
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (x, y, w, h, out_path);
        Err(Error::Config(
            "OS region capture is only supported on macOS and Linux".into(),
        ))
    }
}

/// Interactive OS region capture (`screencapture -i -x` on macOS, `slurp`+`grim` on Linux) for any
/// desktop window on screen.
pub fn capture_os_interactive(out_path: &Path) -> Result<()> {
    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    #[cfg(target_os = "macos")]
    {
        let out = std::process::Command::new("/usr/sbin/screencapture")
            .args(["-i", "-x"])
            .arg(out_path)
            .stdin(Stdio::null())
            .output()?;
        if !out.status.success() || !out_path.is_file() {
            return Err(Error::Canceled);
        }
        crate::sandbox::set_private_file_permissions(out_path)?;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    {
        let slurp = std::process::Command::new("slurp")
            .stdin(Stdio::null())
            .output()?;
        if !slurp.status.success() {
            return Err(Error::Canceled);
        }
        let geom = String::from_utf8_lossy(&slurp.stdout).trim().to_owned();
        let grim = std::process::Command::new("grim")
            .args(["-g", &geom])
            .arg(out_path)
            .stdin(Stdio::null())
            .output()?;
        if !grim.status.success() {
            return Err(Error::CommandFailed {
                cmd: "grim".into(),
                code: grim.status.code().unwrap_or(-1),
                stderr: String::from_utf8_lossy(&grim.stderr).into_owned(),
            });
        }
        crate::sandbox::set_private_file_permissions(out_path)?;
        Ok(())
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = out_path;
        Err(Error::Config(
            "Interactive OS capture is only supported on macOS and Linux".into(),
        ))
    }
}

/// Captures a silent full-screen OS snapshot on macOS (`screencapture -x`) or Linux (`grim`).
pub fn capture_os_fullscreen(out_path: &Path) -> Result<()> {
    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    #[cfg(target_os = "macos")]
    {
        let out = std::process::Command::new("/usr/sbin/screencapture")
            .args(["-x"])
            .arg(out_path)
            .stdin(Stdio::null())
            .output()?;
        if !out.status.success() {
            return Err(Error::CommandFailed {
                cmd: "screencapture".into(),
                code: out.status.code().unwrap_or(-1),
                stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
            });
        }
        crate::sandbox::set_private_file_permissions(out_path)?;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    {
        let out = std::process::Command::new("grim")
            .arg(out_path)
            .stdin(Stdio::null())
            .output()?;
        if !out.status.success() {
            return Err(Error::CommandFailed {
                cmd: "grim".into(),
                code: out.status.code().unwrap_or(-1),
                stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
            });
        }
        crate::sandbox::set_private_file_permissions(out_path)?;
        Ok(())
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = out_path;
        Err(Error::Config(
            "OS screen capture is only supported on macOS and Linux".into(),
        ))
    }
}

/// Tails up to `max_lines` trailing lines from a target app's log file.
#[must_use]
pub fn tail_log_file(path: &Path, max_lines: usize) -> Vec<String> {
    let Ok(body) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let lines: Vec<String> = body.lines().map(ToOwned::to_owned).collect();
    let start = lines.len().saturating_sub(max_lines);
    lines[start..].to_vec()
}

struct HudApp {
    config: WingwalkConfig,
    targets: Vec<SiteTarget>,
    selected_idx: usize,
    runtime: WingwalkRuntime,
    ui_state: CalloutUiState,
    force_sim: bool,
    status_note: String,
    watch_log_bytes: u64,
    last_watch_kf_at: Option<std::time::Instant>,
    hud_kf_count: usize,
}

impl HudApp {
    fn rebuild_runtime_for_target(&mut self) {
        let target = &self.targets[self.selected_idx];
        let discovery = CliDiscovery::detect();
        let seats = self.config.resolve_seats(&discovery);
        let use_live = !self.force_sim
            && !self.config.wingwalk.mode.eq_ignore_ascii_case("sim")
            && seats.iter().any(|s| s.enabled);

        let backend: Arc<dyn CouncilBackend> = if use_live {
            Arc::new(CliCouncilBackend::with_seats(discovery, seats))
        } else {
            Arc::new(SimulatedBackend::default())
        };

        let mut policy = self.config.site_repair_policy(target);
        if !use_live {
            policy.execute_cargo = false;
            policy.auto_relaunch = false;
        }
        if let Ok(rt) = WingwalkRuntime::new(backend, policy) {
            let rt = rt.with_timeouts(
                [
                    self.config.council.fast_timeout_secs,
                    self.config.council.collaborate_timeout_secs,
                    self.config.council.murderboard_timeout_secs,
                ],
                self.config.council.checkin_warn_secs,
                self.config.council.heartbeat_secs,
            );
            if let Some(ref log_path) = target.log_file {
                for line in tail_log_file(log_path, 20) {
                    rt.log_event("log", "app_log", line);
                }
            }
            self.runtime = rt;
            self.status_note = format!("Target: {} ({})", target.name, target.workspace.display());
        }
    }
}

impl eframe::App for HudApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let target_name = self.targets[self.selected_idx].name.clone();
        let app_ctx = {
            let target = &self.targets[self.selected_idx];
            json!({
                "hudTarget": target.name,
                "workspace": target.workspace,
                "logLines": target.log_file.as_deref().map(|p| tail_log_file(p, 20)).unwrap_or_default(),
            })
        };

        if self.ui_state.watching {
            if let Some(ref log_path) = self.targets[self.selected_idx].log_file
                && let Ok(bytes) = fs::read(log_path)
            {
                let len = bytes.len() as u64;
                if len < self.watch_log_bytes {
                    self.watch_log_bytes = 0;
                }
                if len > self.watch_log_bytes {
                    let slice = &bytes[self.watch_log_bytes as usize..];
                    self.watch_log_bytes = len;
                    let text = String::from_utf8_lossy(slice);
                    for line in text.lines().filter(|l| !l.trim().is_empty()) {
                        self.runtime.log_event("log", "app_log", line.to_owned());
                    }
                }
            }
            let due_kf = self
                .last_watch_kf_at
                .is_none_or(|t| t.elapsed() >= std::time::Duration::from_secs(3));
            if due_kf
                && self.hud_kf_count < self.config.watch.max_keyframes
                && let Ok(kf_path) = crate::sandbox::unique_private_capture_path("hud-kf", "png")
            {
                self.last_watch_kf_at = Some(std::time::Instant::now());
                if capture_os_fullscreen(&kf_path).is_ok() {
                    self.hud_kf_count += 1;
                    self.ui_state.push_watch_keyframe_file("desktop", kf_path);
                }
            }
            ctx.request_repaint_after(std::time::Duration::from_millis(200));
        } else {
            self.last_watch_kf_at = None;
            self.hud_kf_count = 0;
            self.watch_log_bytes = self.targets[self.selected_idx]
                .log_file
                .as_deref()
                .and_then(|p| fs::metadata(p).ok().map(|m| m.len()))
                .unwrap_or(0);
        }

        begin_frame(ctx, &self.runtime, &self.ui_state);

        egui::CentralPanel::default().show(ctx, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.heading("Wingwalk Universal Desktop HUD");
                if ui.button("Capture Desktop Region").clicked() {
                    match crate::sandbox::unique_private_capture_path("hud", "png")
                        .and_then(|out| capture_os_interactive(&out).map(|()| out))
                    {
                        Ok(out) => {
                            let (w, h) = image::image_dimensions(&out).unwrap_or((800, 600));
                            let att = VisualAttachment {
                                crop_png_path: out.clone(),
                                annotated_full_png_path: out,
                                crop_width_px: w,
                                crop_height_px: h,
                                full_width_px: w,
                                full_height_px: h,
                                region_summary: format!("OS desktop capture ({w}x{h} px)"),
                            };
                            let subj = CalloutSubject::visual_region(
                                format!("hud:capture:{}", crate::repair::now_ms()),
                                format!("Desktop Region · {target_name}"),
                                "Captured desktop app region via Wingwalk HUD.",
                                att,
                            );
                            self.ui_state.open_subject(subj, None);
                            self.ui_state.awaiting_user_description = true;
                            self.ui_state.bubble_open = true;
                        }
                        Err(e) => {
                            self.status_note = format!("Capture skipped: {e}");
                        }
                    }
                }
                let _ = watch_me_button(ui, &mut self.ui_state, &self.runtime, true);
                let _ = voice_mic_button(ui, &mut self.ui_state);
            });

            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.label("Target App / Repo:");
                let mut changed = false;
                for (idx, item) in self.targets.iter().enumerate() {
                    if ui
                        .selectable_label(idx == self.selected_idx, &item.name)
                        .clicked()
                    {
                        self.selected_idx = idx;
                        changed = true;
                    }
                }
                if changed {
                    self.rebuild_runtime_for_target();
                }
            });
            ui.label(&self.status_note);
        });

        render_overlay(ctx, &self.runtime, &mut self.ui_state, &app_ctx);
    }
}

/// Launches the standalone floating Wingwalk Desktop HUD targeting any desktop app configured in
/// `config.sites` (or the current workspace).
pub fn run_hud(config: WingwalkConfig, force_sim: bool) -> Result<()> {
    let mut targets = config.sites.clone();
    if targets.is_empty() {
        targets.push(SiteTarget {
            name: "workspace".to_owned(),
            workspace: config.wingwalk.workspace.clone(),
            allowed_extensions: config.repair.allowed_extensions.clone(),
            verify_cmd: config.repair.verify_cmd.clone(),
            build_cmd: config.repair.build_cmd.clone(),
            deploy_cmd: config.repair.deploy_cmd.clone(),
            isolated_worktree: config.repair.isolated_worktree,
            require_diff_approval: config.repair.require_diff_approval,
            ..Default::default()
        });
    }

    let discovery = CliDiscovery::detect();
    let seats = config.resolve_seats(&discovery);
    let use_live = !force_sim
        && !config.wingwalk.mode.eq_ignore_ascii_case("sim")
        && seats.iter().any(|s| s.enabled);

    let backend: Arc<dyn CouncilBackend> = if use_live {
        Arc::new(CliCouncilBackend::with_seats(discovery, seats))
    } else {
        Arc::new(SimulatedBackend::default())
    };
    let mut policy = config.site_repair_policy(&targets[0]);
    if !use_live {
        policy.execute_cargo = false;
        policy.auto_relaunch = false;
    }
    let runtime = WingwalkRuntime::new(backend, policy)?;

    #[allow(clippy::field_reassign_with_default)]
    let ui_state = {
        let mut s = CalloutUiState::default();
        s.show_launcher_bubble = true;
        s.bubble_open = true;
        s.dock_corner = config.bubble.corner;
        s.bubble_label = config.bubble.label.clone();
        s.routing = config.wingwalk.routing.clone();
        s.deliberation_mode = config.wingwalk.deliberation;
        s.watch_config = config.watch.clone();
        s.voice_config = config.voice.clone();
        s
    };

    let status_note = format!(
        "Target: {} ({})",
        targets[0].name,
        targets[0].workspace.display()
    );
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([520.0, 680.0])
            .with_always_on_top(),
        ..Default::default()
    };

    eframe::run_native(
        "Wingwalk Universal HUD",
        options,
        Box::new(move |_cc| {
            Ok(Box::new(HudApp {
                config,
                targets,
                selected_idx: 0,
                runtime,
                ui_state,
                force_sim,
                status_note,
                watch_log_bytes: 0,
                last_watch_kf_at: None,
                hud_kf_count: 0,
            }))
        }),
    )
    .map_err(|e| Error::Config(format!("failed to launch Wingwalk HUD: {e}")))
}
