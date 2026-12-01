use crate::Result;
use crate::config::{DockCorner, WingwalkConfig};
use crate::council::{CliCouncilBackend, CliDiscovery, CouncilBackend, SimulatedBackend};
use crate::repair::WingwalkRuntime;
#[cfg(feature = "egui")]
use crate::subject::CalloutSubject;
use crate::subject::ProblemCanonicalizer;
#[cfg(feature = "egui")]
use crate::ui::{
    CalloutUiState, alert_action_button, begin_frame, help_badge, render_overlay, voice_mic_button,
    watch_me_button,
};
use serde_json::{Value, json};
use std::path::PathBuf;
use std::sync::Arc;

type ContextFn = Arc<dyn Fn() -> Value + Send + Sync>;

/// Single-struct drop-in plugin facade for embedding Wingwalk in 2 lines:
///
/// ```no_run
/// # #[cfg(feature = "egui")]
/// # fn demo(ctx: &egui::Context) {
/// let mut wingwalk = wingwalk::WingwalkPlugin::auto();
/// // inside frame update:
/// wingwalk.ui(ctx);
/// # }
/// ```
#[derive(Clone)]
pub struct WingwalkPlugin {
    config: WingwalkConfig,
    runtime: Option<WingwalkRuntime>,
    #[cfg(feature = "egui")]
    ui_state: CalloutUiState,
    app_context: Value,
    context_fn: Option<ContextFn>,
}

impl WingwalkPlugin {
    /// Returns `true` when compiled in `--release` without the opt-in `allow-release` feature.
    #[must_use]
    pub const fn is_release_compiled_out() -> bool {
        cfg!(all(not(debug_assertions), not(feature = "allow-release")))
    }

    /// Zero-config initializer: synthesizes safe stack defaults for `.` (never auto-loading
    /// untrusted `./wingwalk.toml`), honors `WINGWALK_DISABLED=1`, compiles out in `--release`
    /// unless `allow-release` is enabled, and auto-detects installed AI CLIs.
    #[must_use]
    pub fn auto() -> Self {
        #[cfg(all(not(debug_assertions), not(feature = "allow-release")))]
        {
            return Self::noop();
        }
        #[cfg(any(debug_assertions, feature = "allow-release"))]
        {
            let cfg = WingwalkConfig::detect_or_load(".");
            Self::from_config(cfg).unwrap_or_else(|_| Self::noop())
        }
    }

    /// Creates a [`WingwalkPlugin`] from an explicit [`WingwalkConfig`].
    pub fn from_config(config: WingwalkConfig) -> Result<Self> {
        #[cfg(all(not(debug_assertions), not(feature = "allow-release")))]
        {
            let _ = config;
            return Ok(Self::noop());
        }
        #[cfg(any(debug_assertions, feature = "allow-release"))]
        {
            if config.is_disabled() {
                return Ok(Self {
                    config,
                    runtime: None,
                    #[cfg(feature = "egui")]
                    ui_state: CalloutUiState::default(),
                    app_context: json!({}),
                    context_fn: None,
                });
            }

            let discovery = CliDiscovery::detect();
            let seats = config.resolve_seats(&discovery);
            let enabled_count = seats.iter().filter(|s| s.enabled).count();

            let use_live = match config.wingwalk.mode.to_ascii_lowercase().as_str() {
                "live" => true,
                "sim" => false,
                _ => enabled_count > 0,
            };

            let backend: Arc<dyn CouncilBackend> = if use_live {
                Arc::new(CliCouncilBackend::with_seats(discovery, seats))
            } else {
                Arc::new(SimulatedBackend::default())
            };

            let mut policy = config.to_repair_policy();
            if !use_live {
                policy.execute_cargo = false;
                policy.auto_relaunch = false;
            }

            let runtime = WingwalkRuntime::new(backend, policy)?.with_timeouts(
                [
                    config.council.fast_timeout_secs,
                    config.council.collaborate_timeout_secs,
                    config.council.murderboard_timeout_secs,
                ],
                config.council.checkin_warn_secs,
                config.council.heartbeat_secs,
            );

            #[cfg(feature = "egui")]
            #[allow(clippy::field_reassign_with_default)]
            let ui_state = {
                let mut s = CalloutUiState::default();
                s.show_launcher_bubble = config.bubble.enabled;
                s.dock_corner = config.bubble.corner;
                s.bubble_label = config.bubble.label.clone();
                s.routing = config.wingwalk.routing.clone();
                s.deliberation_mode = config.wingwalk.deliberation;
                s.watch_config = config.watch.clone();
                s.voice_config = config.voice.clone();
                s
            };

            Ok(Self {
                config,
                runtime: Some(runtime),
                #[cfg(feature = "egui")]
                ui_state,
                app_context: json!({}),
                context_fn: None,
            })
        }
    }

    /// Zero-overhead disabled plugin instance (for release builds or `WINGWALK_DISABLED=1`).
    #[must_use]
    pub fn noop() -> Self {
        let mut cfg = WingwalkConfig::default();
        cfg.wingwalk.enabled = false;
        Self {
            config: cfg,
            runtime: None,
            #[cfg(feature = "egui")]
            ui_state: CalloutUiState::default(),
            app_context: json!({}),
            context_fn: None,
        }
    }

    /// Starts building a customized [`WingwalkPlugin`].
    #[must_use]
    pub fn builder() -> WingwalkPluginBuilder {
        WingwalkPluginBuilder::default()
    }

    /// Whether Wingwalk is active (`false` when disabled via config or `WINGWALK_DISABLED=1`).
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.runtime.is_some()
    }

    /// Active plugin configuration.
    #[must_use]
    pub const fn config(&self) -> &WingwalkConfig {
        &self.config
    }

    /// Underlying [`WingwalkRuntime`], or `None` if disabled.
    #[must_use]
    pub const fn runtime(&self) -> Option<&WingwalkRuntime> {
        self.runtime.as_ref()
    }

    /// Replaces the static app-context JSON attached to prompts.
    pub fn set_context(&mut self, context: Value) {
        self.app_context = context;
    }

    /// Logs a bounded event or error into the rolling 50-entry ring buffer.
    pub fn log_event(
        &self,
        level: impl Into<String>,
        source: impl Into<String>,
        message: impl Into<String>,
    ) {
        if let Some(ref rt) = self.runtime {
            rt.log_event(level, source, message);
        }
    }

    /// Renders the complete Wingwalk launcher bubble, Select Area capture, and overlay in 1 call.
    #[cfg(feature = "egui")]
    pub fn ui(&mut self, ctx: &egui::Context) {
        let Some(ref rt) = self.runtime else {
            return;
        };
        if let Some(ref f) = self.context_fn {
            self.app_context = f();
        }
        begin_frame(ctx, rt, &self.ui_state);
        render_overlay(ctx, rt, &mut self.ui_state, &self.app_context);
    }

    /// Mutable access to [`CalloutUiState`] when customizing shortcuts or initial bubble state.
    #[cfg(feature = "egui")]
    pub fn ui_state_mut(&mut self) -> &mut CalloutUiState {
        &mut self.ui_state
    }

    /// Opt-in inline `?` badge for any widget.
    #[cfg(feature = "egui")]
    pub fn help_badge(&self, ui: &mut egui::Ui, subject: CalloutSubject) -> Option<egui::Response> {
        self.runtime.as_ref().map(|rt| help_badge(ui, rt, subject))
    }

    /// Opt-in inline `Explain & Fix` button for any alert or warning banner.
    #[cfg(feature = "egui")]
    pub fn alert_button(
        &self,
        ui: &mut egui::Ui,
        subject: CalloutSubject,
        label: &str,
    ) -> Option<egui::Response> {
        self.runtime
            .as_ref()
            .map(|rt| alert_action_button(ui, rt, subject, label))
    }

    /// Opt-in toolbar button for **Watch Me** causal action/response + voice recording.
    #[cfg(feature = "egui")]
    pub fn watch_me_button(&mut self, ui: &mut egui::Ui, with_mic: bool) -> Option<egui::Response> {
        self.runtime
            .as_ref()
            .map(|rt| watch_me_button(ui, &mut self.ui_state, rt, with_mic))
    }

    /// Opt-in toolbar microphone button to explain an issue in your own words.
    #[cfg(feature = "egui")]
    pub fn voice_mic_button(&mut self, ui: &mut egui::Ui) -> egui::Response {
        voice_mic_button(ui, &mut self.ui_state)
    }
}

/// Fluent builder for [`WingwalkPlugin`].
#[derive(Default)]
pub struct WingwalkPluginBuilder {
    workspace: Option<PathBuf>,
    config: Option<WingwalkConfig>,
    corner: Option<DockCorner>,
    simulated: bool,
    backend_override: Option<Arc<dyn CouncilBackend>>,
    canonicalizer: Option<Arc<dyn ProblemCanonicalizer>>,
    context_fn: Option<ContextFn>,
    static_context: Option<Value>,
}

impl WingwalkPluginBuilder {
    #[must_use]
    pub fn workspace(mut self, path: impl Into<PathBuf>) -> Self {
        self.workspace = Some(path.into());
        self
    }

    #[must_use]
    pub fn config(mut self, config: WingwalkConfig) -> Self {
        self.config = Some(config);
        self
    }

    #[must_use]
    pub const fn corner(mut self, corner: DockCorner) -> Self {
        self.corner = Some(corner);
        self
    }

    #[must_use]
    pub const fn simulated(mut self) -> Self {
        self.simulated = true;
        self
    }

    #[must_use]
    pub fn backend(mut self, backend: Arc<dyn CouncilBackend>) -> Self {
        self.backend_override = Some(backend);
        self
    }

    #[must_use]
    pub fn canonicalizer(mut self, canonicalizer: Arc<dyn ProblemCanonicalizer>) -> Self {
        self.canonicalizer = Some(canonicalizer);
        self
    }

    #[must_use]
    pub fn context(mut self, value: Value) -> Self {
        self.static_context = Some(value);
        self
    }

    #[must_use]
    pub fn context_fn<F>(mut self, f: F) -> Self
    where
        F: Fn() -> Value + Send + Sync + 'static,
    {
        self.context_fn = Some(Arc::new(f));
        self
    }

    /// Builds the configured [`WingwalkPlugin`].
    pub fn build(self) -> Result<WingwalkPlugin> {
        #[cfg(all(not(debug_assertions), not(feature = "allow-release")))]
        {
            let _ = self;
            return Ok(WingwalkPlugin::noop());
        }
        #[cfg(any(debug_assertions, feature = "allow-release"))]
        {
            let mut cfg = match self.config {
                Some(c) => c,
                None => WingwalkConfig::detect_or_load(
                    self.workspace.unwrap_or_else(|| PathBuf::from(".")),
                ),
            };
            if let Some(corner) = self.corner {
                cfg.bubble.corner = corner;
            }
            if self.simulated {
                cfg.wingwalk.mode = "sim".to_owned();
            }

            let mut plugin = if let Some(backend) = self.backend_override {
                let mut policy = cfg.to_repair_policy();
                if self.simulated {
                    policy.execute_cargo = false;
                    policy.auto_relaunch = false;
                }
                let rt = WingwalkRuntime::new(backend, policy)?;
                #[cfg(feature = "egui")]
                #[allow(clippy::field_reassign_with_default)]
                let ui_state = {
                    let mut s = CalloutUiState::default();
                    s.show_launcher_bubble = cfg.bubble.enabled;
                    s.dock_corner = cfg.bubble.corner;
                    s.bubble_label = cfg.bubble.label.clone();
                    s.routing = cfg.wingwalk.routing.clone();
                    s.deliberation_mode = cfg.wingwalk.deliberation;
                    s.watch_config = cfg.watch.clone();
                    s.voice_config = cfg.voice.clone();
                    s
                };
                WingwalkPlugin {
                    config: cfg,
                    runtime: Some(rt),
                    #[cfg(feature = "egui")]
                    ui_state,
                    app_context: json!({}),
                    context_fn: None,
                }
            } else {
                WingwalkPlugin::from_config(cfg)?
            };

            if let Some(canon) = self.canonicalizer
                && let Some(rt) = plugin.runtime.take()
            {
                plugin.runtime = Some(rt.with_canonicalizer(canon));
            }
            if let Some(val) = self.static_context {
                plugin.app_context = val;
            }
            plugin.context_fn = self.context_fn;
            Ok(plugin)
        }
    }
}
