#![forbid(unsafe_code)]

//! Hardened SSH multiplexed transport (`ControlMaster=auto`, `StrictHostKeyChecking=yes`,
//! explicit TOFU fingerprint pinning, and strict POSIX single-quoting of every remote argument).

use crate::error::{Result, TransportError};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::time::Duration;
use wingwalk_protocol::{validate_ssh_host, validate_ssh_user};

/// Maximum expanded Unix domain socket `sun_path` length on macOS (`104` bytes including NUL).
const MAX_SSH_CONTROL_PATH_BYTES: usize = 103;
/// OpenSSH `%C` token expands to a 40-character SHA-1 hex digest.
const SSH_CONTROL_HASH_EXPANDED_LEN: usize = 40;

/// Single-quote wrapper immune to shell metacharacter expansion across POSIX shells
/// (`sh`/`bash`/`zsh`/`dash`/`ksh`) AND `fish`!
///
/// Escapes both `'` (`'\''`) and `\` (`'\\'`) outside single quotes so neither POSIX shells
/// (where `\` is literal inside `'...'`) nor `fish` (where `\'` escapes inside `'...'`) can
/// break out of quoting. (Not intended for `csh`/`tcsh`.)
#[must_use]
pub fn shell_single_quote(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 4);
    out.push('\'');
    for ch in raw.chars() {
        match ch {
            '\'' => out.push_str("'\\''"),
            '\\' => out.push_str("'\\\\'"),
            other => out.push(other),
        }
    }
    out.push('\'');
    out
}

/// Validates a `tmux` session/window/pane target (`[A-Za-z0-9._:@%-]+`, no leading `-`).
pub fn validate_tmux_target(target: &str) -> Result<()> {
    let trimmed = target.trim();
    if trimmed.is_empty() || trimmed != target {
        return Err(TransportError::InvalidTmuxTarget(
            "target must be non-empty without surrounding whitespace".into(),
        ));
    }
    if trimmed.starts_with('-') {
        return Err(TransportError::InvalidTmuxTarget(
            "target cannot start with `-` (option injection blocked)".into(),
        ));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'@' | b'%' | b'-'))
    {
        return Err(TransportError::InvalidTmuxTarget(format!(
            "disallowed characters in `{trimmed}`"
        )));
    }
    Ok(())
}

/// Explicit SSH host-key SHA-256 fingerprint pin (`SHA256:<base64>`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostKeyPin {
    pub host: String,
    pub port: u16,
    pub sha256_fingerprint: String,
}

impl HostKeyPin {
    /// Creates a validated [`HostKeyPin`].
    pub fn new(
        host: impl Into<String>,
        port: u16,
        sha256_fingerprint: impl Into<String>,
    ) -> Result<Self> {
        let host = host.into();
        validate_ssh_host(&host)?;
        let fp = sha256_fingerprint.into().trim().to_owned();
        if !fp.starts_with("SHA256:")
            || fp.len() < 16
            || fp
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        {
            return Err(TransportError::SshPolicy(
                "host key fingerprint must start with `SHA256:` with no whitespace/control chars"
                    .into(),
            ));
        }
        Ok(Self {
            host,
            port,
            sha256_fingerprint: fp,
        })
    }

    /// Verifies an observed host-key fingerprint against this pin in constant time.
    pub fn verify_observed(&self, observed: &str) -> Result<()> {
        let obs = observed.trim();
        if !wingwalk_core::ct_eq(self.sha256_fingerprint.as_bytes(), obs.as_bytes()) {
            return Err(TransportError::HostKeyPinMismatch {
                host: self.host.clone(),
                expected: self.sha256_fingerprint.clone(),
                observed: obs.to_owned(),
            });
        }
        Ok(())
    }
}

/// Host key verification policy for [`SshMuxTransport`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum HostKeyPolicy {
    /// Require an existing entry in `known_hosts` (`StrictHostKeyChecking=yes`).
    #[default]
    StrictKnownHosts,
    /// Require both `StrictHostKeyChecking=yes` AND exact SHA-256 fingerprint pin match.
    Pinned { pin: HostKeyPin },
    /// Trust-On-First-Use with explicit user-confirmed pin stored after first check; rejects any
    /// subsequent change fail-closed!
    TofuPinned { expected: Option<HostKeyPin> },
}

impl HostKeyPolicy {
    /// Validates an observed host-key fingerprint against the policy, enforcing strict
    /// `(host, port, sha256_fingerprint)` binding on pinned policies.
    /// Returns `Ok(HostKeyPin)` for recording on first-use or confirming an existing pin.
    pub fn verify_or_record(&self, host: &str, port: u16, observed_fp: &str) -> Result<HostKeyPin> {
        let observed_pin = HostKeyPin::new(host, port, observed_fp)?;
        match self {
            Self::StrictKnownHosts => Ok(observed_pin),
            Self::Pinned { pin }
            | Self::TofuPinned {
                expected: Some(pin),
            } => {
                if !pin.host.eq_ignore_ascii_case(host) || pin.port != port {
                    return Err(TransportError::HostKeyPinMismatch {
                        host: format!("{host}:{port}"),
                        expected: format!("{}:{} {}", pin.host, pin.port, pin.sha256_fingerprint),
                        observed: format!("{host}:{port} {}", observed_pin.sha256_fingerprint),
                    });
                }
                pin.verify_observed(observed_fp)?;
                Ok(pin.clone())
            }
            Self::TofuPinned { expected: None } => Ok(observed_pin),
        }
    }
}

/// Bounded exponential reconnect backoff parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconnectPolicy {
    pub initial_backoff_ms: u64,
    pub max_backoff_ms: u64,
    pub max_attempts: u32,
}

impl Default for ReconnectPolicy {
    fn default() -> Self {
        Self {
            initial_backoff_ms: 250,
            max_backoff_ms: 10_000,
            max_attempts: 8,
        }
    }
}

impl ReconnectPolicy {
    /// Returns the bounded jittered exponential backoff duration for 1-based `attempt`, or
    /// `None` once exhausted. Adds CSPRNG jitter in `[-25%, 0%]` of the capped exponential delay
    /// to prevent thundering-herd reconnect storms.
    #[must_use]
    pub fn backoff_for_attempt(&self, attempt: u32) -> Option<Duration> {
        if attempt == 0 || attempt > self.max_attempts {
            return None;
        }
        let shift = (attempt - 1).min(10);
        let base_ms = self
            .initial_backoff_ms
            .saturating_mul(1u64 << shift)
            .min(self.max_backoff_ms);
        let jitter_span = base_ms / 4;
        let jitter_ms = if jitter_span > 0 {
            let rand_u16 =
                u16::from_str_radix(&wingwalk_core::crypto::random_hex(2), 16).unwrap_or(0);
            (u64::from(rand_u16) * (jitter_span + 1)) >> 16
        } else {
            0
        };
        let ms = if self.max_backoff_ms == 0 {
            0
        } else {
            base_ms
                .saturating_sub(jitter_ms)
                .clamp(1, self.max_backoff_ms)
        };
        Some(Duration::from_millis(ms))
    }
}

/// Configuration for [`SshMuxTransport`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SshMuxConfig {
    pub host: String,
    pub user: Option<String>,
    pub port: Option<u16>,
    pub identity_file: Option<PathBuf>,
    pub control_dir: PathBuf,
    pub control_persist_secs: u16,
    pub host_key_policy: HostKeyPolicy,
    pub reconnect: ReconnectPolicy,
}

/// Hardened SSH multiplexed command builder & transport.
///
/// Enforces:
/// - `StrictHostKeyChecking=yes` (never `accept-new` or `no`)
/// - `BatchMode=yes`, `ControlMaster=auto`, `ControlPersist`, `0o700` control socket path
/// - Strict POSIX `shell_single_quote` applied to EVERY remote argv token before OpenSSH sees it
/// - Stdin-framed `tmux load-buffer - && tmux paste-buffer -p -t <quoted>` (zero unquoted `tmux send-keys`!)
#[derive(Clone, Debug)]
pub struct SshMuxTransport {
    cfg: SshMuxConfig,
}

impl SshMuxTransport {
    /// Validates `cfg` and constructs a [`SshMuxTransport`].
    pub fn new(cfg: SshMuxConfig) -> Result<Self> {
        validate_ssh_host(&cfg.host)?;
        if let Some(ref u) = cfg.user {
            validate_ssh_user(u)?;
        }
        if let Some(ref key) = cfg.identity_file {
            let s = key.to_string_lossy();
            let trimmed = s.trim();
            if trimmed.is_empty()
                || trimmed.starts_with('-')
                || s.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r')
            {
                return Err(TransportError::SshPolicy(
                    "invalid identity_file path".into(),
                ));
            }
        }
        let ctrl_s = cfg.control_dir.to_string_lossy();
        let ctrl_trim = ctrl_s.trim();
        if ctrl_trim.is_empty()
            || ctrl_trim.starts_with('-')
            || ctrl_s
                .bytes()
                .any(|b| b == 0 || b == b'\n' || b == b'\r' || b == b'%')
        {
            return Err(TransportError::SshPolicy("invalid control_dir path".into()));
        }
        Ok(Self { cfg })
    }

    #[must_use]
    pub fn config(&self) -> &SshMuxConfig {
        &self.cfg
    }

    /// Builds hardened base `ssh` arguments with `ControlMaster=auto`, `StrictHostKeyChecking=yes`,
    /// `IdentitiesOnly=yes`, `ForwardAgent=no`, `ClearAllForwardings=yes`, macOS `sun_path` length
    /// enforcement, and `--` before the destination host.
    pub fn build_base_args(&self) -> Result<Vec<String>> {
        let control_path = self.cfg.control_dir.join("ww-ssh-%C");
        let ctrl_str = control_path.to_string_lossy();
        let expanded_len = ctrl_str
            .len()
            .saturating_sub(2)
            .saturating_add(SSH_CONTROL_HASH_EXPANDED_LEN);
        if expanded_len > MAX_SSH_CONTROL_PATH_BYTES {
            return Err(TransportError::SshPolicy(format!(
                "ControlPath `{ctrl_str}` expands to {expanded_len} bytes, exceeding {MAX_SSH_CONTROL_PATH_BYTES}-byte Unix sun_path limit"
            )));
        }
        let persist = format!(
            "ControlPersist={}s",
            self.cfg.control_persist_secs.clamp(5, 300)
        );
        let mut args = vec![
            "-T".to_owned(),
            "-o".to_owned(),
            "BatchMode=yes".to_owned(),
            "-o".to_owned(),
            "ConnectTimeout=10".to_owned(),
            "-o".to_owned(),
            "ServerAliveInterval=5".to_owned(),
            "-o".to_owned(),
            "ServerAliveCountMax=3".to_owned(),
            "-o".to_owned(),
            "StrictHostKeyChecking=yes".to_owned(),
            "-o".to_owned(),
            "IdentitiesOnly=yes".to_owned(),
            "-o".to_owned(),
            "ForwardAgent=no".to_owned(),
            "-o".to_owned(),
            "ClearAllForwardings=yes".to_owned(),
            "-o".to_owned(),
            "ControlMaster=auto".to_owned(),
            "-o".to_owned(),
            persist,
            "-o".to_owned(),
            format!("ControlPath={ctrl_str}"),
        ];

        if let Some(port) = self.cfg.port {
            args.push("-p".to_owned());
            args.push(port.to_string());
        }
        if let Some(ref key) = self.cfg.identity_file {
            args.push("-i".to_owned());
            args.push(key.to_string_lossy().into_owned());
        }
        let dest = match self.cfg.user {
            Some(ref user) => format!("{user}@{}", self.cfg.host),
            None => self.cfg.host.clone(),
        };
        args.push("--".to_owned());
        args.push(dest);
        Ok(args)
    }

    /// Builds `ssh` args executing `remote_argv` safely: EVERY token is POSIX single-quoted and
    /// joined into a single remote command string so OpenSSH's remote login-shell evaluation cannot
    /// split spaces or expand `$()`, backticks, `;`, or glob characters.
    pub fn build_exec_args(&self, remote_argv: &[&str]) -> Result<Vec<String>> {
        if remote_argv.is_empty() || remote_argv[0].trim().is_empty() {
            return Err(TransportError::SshPolicy(
                "remote argv must be non-empty".into(),
            ));
        }
        if remote_argv.iter().any(|a| a.bytes().any(|b| b == 0)) {
            return Err(TransportError::SshPolicy(
                "remote argv contains disallowed NUL byte".into(),
            ));
        }
        let mut args = self.build_base_args()?;
        let quoted_cmd = remote_argv
            .iter()
            .map(|tok| shell_single_quote(tok))
            .collect::<Vec<_>>()
            .join(" ");
        args.push(quoted_cmd);
        Ok(args)
    }

    /// Builds `ssh` args to safely paste arbitrary text into a remote `tmux` pane via stdin
    /// using an isolated named paste buffer (`tmux load-buffer -b <buf> - && tmux paste-buffer -p -d -t <target> -b <buf>`).
    ///
    /// User text is written exclusively to the child's `stdin` pipe and NEVER appears in `argv`
    /// or remote shell strings (eliminating `tmux send-keys` command injection permanently).
    pub fn build_tmux_stdin_paste_args(&self, pane_target: &str) -> Result<Vec<String>> {
        validate_tmux_target(pane_target)?;
        let target_q = shell_single_quote(pane_target);
        let buf_name = format!("ww-{}", wingwalk_core::crypto::random_hex(6));
        let buf_q = shell_single_quote(&buf_name);
        let script = format!(
            "tmux load-buffer -b {buf_q} - && tmux paste-buffer -p -d -t {target_q} -b {buf_q}"
        );
        self.build_exec_args(&["sh", "-c", &script])
    }

    /// Builds `ssh` args to list remote `tmux` panes safely with properly quoted `-F` format string.
    pub fn build_tmux_list_panes_args(&self) -> Result<Vec<String>> {
        self.build_exec_args(&[
            "tmux",
            "list-panes",
            "-a",
            "-F",
            "#{session_name}:#{window_index}.#{pane_index} #{pane_current_command}",
        ])
    }

    /// Builds `ssh` args to cleanly close the multiplexed ControlMaster socket (`-O exit`).
    pub fn build_control_exit_args(&self) -> Result<Vec<String>> {
        let mut args = self.build_base_args()?;
        let dest = args.pop().unwrap_or_default();
        if args.last().is_some_and(|a| a == "--") {
            args.pop();
        }
        args.push("-O".to_owned());
        args.push("exit".to_owned());
        args.push("--".to_owned());
        args.push(dest);
        Ok(args)
    }
}
