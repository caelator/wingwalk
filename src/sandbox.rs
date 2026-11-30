use crate::{Error, Result};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;

static SANDBOX_NONCE: AtomicU64 = AtomicU64::new(1);
const MAX_CAPTURE_BYTES: usize = 4 * 1024 * 1024;

/// Disposable temp directory isolated per AI CLI seat invocation, deleted on `Drop`.
#[derive(Debug)]
pub struct EphemeralSandbox {
    path: PathBuf,
}

impl EphemeralSandbox {
    /// Creates a fresh empty directory inside `std::env::temp_dir()`.
    pub fn new(prefix: &str) -> Result<Self> {
        let nonce = SANDBOX_NONCE.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("wingwalk-{prefix}-{}-{nonce}", std::process::id()));
        fs::create_dir_all(&dir)?;
        Ok(Self { path: dir })
    }

    /// Path to the ephemeral sandbox directory.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for EphemeralSandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Constructs a `tokio::process::Command` with a scrubbed environment.
///
/// Clears all inherited environment variables so app secrets, exchange tokens, or API keys are
/// never leaked to child AI CLIs. Re-attaches only minimal locale/home variables and builds a
/// `PATH` that prepends Homebrew/user bin folders so GUI-launched `.app` bundles can resolve
/// `#!/usr/bin/env node` CLIs cleanly.
#[must_use]
pub fn scrubbed_command(bin: &Path, cwd: &Path) -> Command {
    let mut cmd = Command::new(bin);
    cmd.current_dir(cwd);
    cmd.env_clear();

    for key in [
        "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "TMPDIR", "TERM",
    ] {
        if let Ok(val) = std::env::var(key) {
            cmd.env(key, val);
        }
    }

    let mut path_parts: Vec<String> =
        vec!["/opt/homebrew/bin".to_owned(), "/usr/local/bin".to_owned()];
    if let Some(home) = home_dir() {
        path_parts.push(home.join(".local/bin").to_string_lossy().into_owned());
        path_parts.push(home.join(".cargo/bin").to_string_lossy().into_owned());
    }
    if let Ok(existing) = std::env::var("PATH") {
        for seg in existing.split(':') {
            if !seg.is_empty() && !path_parts.iter().any(|p| p == seg) {
                path_parts.push(seg.to_owned());
            }
        }
    }
    cmd.env("PATH", path_parts.join(":"));
    cmd
}

/// Resolves the current user's home directory from `HOME` or `USERPROFILE`.
#[must_use]
pub fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}

/// Wraps untrusted runtime telemetry JSON inside explicit boundary tags and strips control bytes
/// to defend against prompt injection from external telemetry strings.
#[must_use]
pub fn wrap_untrusted_json(label: &str, value: &Value) -> String {
    let safe_label = sanitize_text(label, 64);
    let raw = serde_json::to_string_pretty(value).unwrap_or_else(|_| "{}".to_owned());
    let cleaned = sanitize_text(&raw, 48_000).replace(
        "</UNTRUSTED_TELEMETRY_JSON>",
        "<\\/UNTRUSTED_TELEMETRY_JSON>",
    );
    format!(
        "<UNTRUSTED_TELEMETRY_JSON label=\"{safe_label}\">\n{cleaned}\n</UNTRUSTED_TELEMETRY_JSON>"
    )
}

/// Strips ASCII control characters (preserving `\n` and `\t`) and truncates cleanly on char bounds.
#[must_use]
pub fn sanitize_text(input: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(input.len().min(max_chars));
    for ch in input.chars() {
        if out.chars().count() >= max_chars {
            break;
        }
        if ch == '\n' || ch == '\t' || !ch.is_control() {
            out.push(ch);
        }
    }
    out
}

/// Executes a prepared `Command` with optional stdin, `kill_on_drop(true)`, bounded stdout/stderr
/// capture, and a hard timeout.
pub async fn run_command_captured(
    mut cmd: Command,
    stdin_payload: Option<&[u8]>,
    timeout: Duration,
) -> Result<(i32, String, String)> {
    cmd.kill_on_drop(true);
    cmd.stdin(if stdin_payload.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    });
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());

    let mut child = cmd.spawn()?;

    if let Some(payload) = stdin_payload
        && let Some(mut stdin) = child.stdin.take()
    {
        let _ = stdin.write_all(payload).await;
        let _ = stdin.shutdown().await;
    }

    let mut stdout = child.stdout.take();
    let mut stderr = child.stderr.take();

    let out_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        if let Some(ref mut r) = stdout {
            let mut limited = r.take(MAX_CAPTURE_BYTES as u64);
            let _ = limited.read_to_end(&mut buf).await;
        }
        String::from_utf8_lossy(&buf).into_owned()
    });

    let err_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        if let Some(ref mut r) = stderr {
            let mut limited = r.take(MAX_CAPTURE_BYTES as u64);
            let _ = limited.read_to_end(&mut buf).await;
        }
        String::from_utf8_lossy(&buf).into_owned()
    });

    let wait_res = tokio::time::timeout(timeout, child.wait()).await;
    match wait_res {
        Ok(Ok(status)) => {
            let stdout_str = out_task.await.unwrap_or_default();
            let stderr_str = err_task.await.unwrap_or_default();
            Ok((status.code().unwrap_or(-1), stdout_str, stderr_str))
        }
        Ok(Err(e)) => Err(Error::Io(e)),
        Err(_) => {
            let _ = child.kill().await;
            let _ = out_task.await;
            let _ = err_task.await;
            Err(Error::Timeout(timeout.as_secs()))
        }
    }
}
