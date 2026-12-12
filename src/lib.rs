#![forbid(unsafe_code)]

//! Wingwalk v2 facade crate (`#![forbid(unsafe_code)]`).
//!
//! Unifies the 16 library Wingwalk workspace crates behind a lean feature-gated public surface
//! and provides the 2-line `egui` embeddable plugin ([`WingwalkPlugin`], enabled by the default
//! `egui` feature).
//!
//! ## 2-Line `egui` Quickstart
//! ```no_run
//! # #[cfg(feature = "egui")]
//! # fn demo(ctx: &egui::Context) {
//! let mut wingwalk = wingwalk::WingwalkPlugin::auto();
//! let _commands = wingwalk.ui(ctx);
//! # }
//! ```
//!
//! In release builds, [`WingwalkPlugin`] fails closed to a zero-overhead no-op unless the
//! `release-embed` feature is explicitly enabled. Setting `WINGWALK_DISABLED=1` disables the
//! overlay at runtime in all build profiles.

pub use wingwalk_protocol as protocol;
pub use wingwalk_tokens as tokens;

#[cfg(feature = "runtime")]
pub use wingwalk_auth as auth;
#[cfg(feature = "runtime")]
pub use wingwalk_core as core;
#[cfg(feature = "runtime")]
pub use wingwalk_council as council;
#[cfg(feature = "runtime")]
pub use wingwalk_media as media;
#[cfg(feature = "runtime")]
pub use wingwalk_platform as platform;
#[cfg(feature = "runtime")]
pub use wingwalk_repair as repair;
#[cfg(feature = "runtime")]
pub use wingwalk_sandbox as sandbox;
#[cfg(feature = "runtime")]
pub use wingwalk_watch as watch;

#[cfg(feature = "bridge")]
pub use wingwalk_bridge as bridge;
#[cfg(feature = "egui")]
pub use wingwalk_egui as egui;
#[cfg(feature = "gpu")]
pub use wingwalk_gpu as gpu;
#[cfg(feature = "bridge")]
pub use wingwalk_nmh as nmh;
#[cfg(feature = "studio")]
pub use wingwalk_studio as studio;
#[cfg(feature = "transports")]
pub use wingwalk_transports as transports;

/// Environment variable that disables [`WingwalkPlugin`] at runtime when set to `1`, `true`, `yes`, or `on`.
pub const DISABLED_ENV_VAR: &str = "WINGWALK_DISABLED";

/// Returns `true` when `WINGWALK_DISABLED` is set to a truthy value (`1`, `true`, `yes`, or `on`).
#[must_use]
pub fn is_env_disabled() -> bool {
    std::env::var(DISABLED_ENV_VAR)
        .ok()
        .is_some_and(|v| is_truthy_flag(&v))
}

fn is_truthy_flag(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

/// 2-line embeddable `egui` visual repair plugin wrapping [`wingwalk_egui::WingwalkUiState`]
/// and [`wingwalk_egui::render`].
///
/// Fails closed in release builds unless `--features release-embed` is active, and honors
/// `WINGWALK_DISABLED=1` for zero-overhead runtime kill-switch control.
#[cfg(feature = "egui")]
#[derive(Clone, Debug)]
pub struct WingwalkPlugin {
    state: wingwalk_egui::WingwalkUiState,
    disabled: bool,
}

#[cfg(feature = "egui")]
impl Default for WingwalkPlugin {
    fn default() -> Self {
        Self::auto()
    }
}

#[cfg(feature = "egui")]
impl WingwalkPlugin {
    /// Initializes the plugin with safe defaults, checking `WINGWALK_DISABLED` and release
    /// fail-closed embedding rules.
    #[must_use]
    pub fn auto() -> Self {
        Self::with_state(wingwalk_egui::WingwalkUiState::default())
    }

    /// Initializes the plugin with an explicit initial [`wingwalk_egui::WingwalkUiState`].
    #[must_use]
    pub fn with_state(state: wingwalk_egui::WingwalkUiState) -> Self {
        let disabled = !wingwalk_egui::is_embed_enabled() || is_env_disabled();
        Self { state, disabled }
    }

    /// Returns `true` when the embedded Wingwalk UI is active for this process.
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        !self.disabled && wingwalk_egui::is_embed_enabled()
    }

    /// Programmatically enables or disables rendering (cannot override release fail-closed guard).
    pub fn set_disabled(&mut self, disabled: bool) {
        self.disabled = disabled || !wingwalk_egui::is_embed_enabled();
    }

    /// Immutable view of the current UI state snapshot.
    #[must_use]
    pub const fn state(&self) -> &wingwalk_egui::WingwalkUiState {
        &self.state
    }

    /// Mutable access to update view state from host application / background actors.
    pub fn state_mut(&mut self) -> &mut wingwalk_egui::WingwalkUiState {
        &mut self.state
    }

    /// Renders one frame of the Wingwalk overlay, applies local UI state transitions, and returns
    /// emitted [`wingwalk_egui::WingwalkUiCommand`]s for the host application to dispatch.
    pub fn ui(&mut self, ctx: &::egui::Context) -> Vec<wingwalk_egui::WingwalkUiCommand> {
        if !self.is_enabled() {
            return Vec::new();
        }
        let cmds = wingwalk_egui::render(ctx, &self.state);
        for cmd in &cmds {
            self.state.apply_local_command(cmd);
        }
        cmds
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truthy_env_flag_parser_handles_expected_values() {
        assert!(is_truthy_flag("1"));
        assert!(is_truthy_flag("TRUE"));
        assert!(is_truthy_flag(" yes "));
        assert!(!is_truthy_flag("0"));
        assert!(!is_truthy_flag("false"));
        assert!(!is_truthy_flag(""));
    }

    #[cfg(feature = "egui")]
    #[test]
    fn plugin_respects_kill_switch_and_renders_cleanly_in_headless_egui() {
        let mut plugin = WingwalkPlugin::auto();
        assert_eq!(plugin.is_enabled(), wingwalk_egui::is_embed_enabled());

        let ctx = ::egui::Context::default();
        let _ = ctx.run(::egui::RawInput::default(), |ctx| {
            let _ = plugin.ui(ctx);
        });

        plugin.set_disabled(true);
        assert!(!plugin.is_enabled());
        let _ = ctx.run(::egui::RawInput::default(), |ctx| {
            assert!(plugin.ui(ctx).is_empty());
        });
    }
}
