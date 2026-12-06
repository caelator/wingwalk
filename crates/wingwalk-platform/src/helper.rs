#![forbid(unsafe_code)]

use crate::error::{PlatformError, Result};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const MAX_STDERR_RING_LINES: usize = 64;

/// Structured JSON output emitted by `wingwalk-helper stt` (replacing legacy runtime `swiftc` JIT).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HelperSttSegment {
    pub start_ms: u64,
    pub end_ms: u64,
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<f32>,
    #[serde(default = "default_true")]
    pub is_final: bool,
}

const fn default_true() -> bool {
    true
}

/// Top-level JSON payload returned by `wingwalk-helper stt`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HelperSttPayload {
    pub text: String,
    #[serde(default)]
    pub segments: Vec<HelperSttSegment>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
    #[serde(default = "default_true")]
    pub on_device: bool,
}

/// Locates the pre-built `wingwalk-helper` binary without ever invoking `swiftc` at runtime.
#[must_use]
pub fn locate_wingwalk_helper() -> Option<PathBuf> {
    if let Ok(explicit) = std::env::var("WINGWALK_HELPER_BIN") {
        let p = PathBuf::from(explicit.trim());
        if p.is_file() {
            return Some(p);
        }
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join("wingwalk-helper");
        if sibling.is_file() {
            return Some(sibling);
        }
    }
    for rel in [
        "swift/WingwalkHelper/.build/release/wingwalk-helper",
        "swift/WingwalkHelper/.build/debug/wingwalk-helper",
    ] {
        let candidate = PathBuf::from(rel);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let app_helper =
            PathBuf::from(home).join("Applications/Wingwalk.app/Contents/MacOS/wingwalk-helper");
        if app_helper.is_file() {
            return Some(app_helper);
        }
    }
    let system_helper = PathBuf::from("/Applications/Wingwalk.app/Contents/MacOS/wingwalk-helper");
    if system_helper.is_file() {
        return Some(system_helper);
    }
    None
}

/// Supervised child process wrapper that:
/// 1. Drains `stderr` continuously on a bounded ring thread (preventing >64 KiB pipe deadlocks).
/// 2. Guarantees deterministic child termination & reaping (`<= 500 ms`) on [`Drop`].
pub struct SupervisedChild {
    child: Option<Child>,
    stop: Arc<AtomicBool>,
    stderr_lines: Arc<Mutex<VecDeque<String>>>,
    stderr_thread: Option<JoinHandle<()>>,
}

impl SupervisedChild {
    /// Spawns `cmd` with `Stdio::piped()` stderr drained continuously into a 64-line bounded ring.
    pub fn spawn(mut cmd: Command) -> Result<Self> {
        cmd.stderr(Stdio::piped());
        let mut child = cmd.spawn()?;
        let stop = Arc::new(AtomicBool::new(false));
        let stderr_lines = Arc::new(Mutex::new(VecDeque::with_capacity(MAX_STDERR_RING_LINES)));

        let stderr_thread = child.stderr.take().and_then(|err_pipe| {
            let stop_bg = Arc::clone(&stop);
            let ring = Arc::clone(&stderr_lines);
            std::thread::Builder::new()
                .name("wingwalk-helper-stderr".into())
                .spawn(move || {
                    let reader = BufReader::new(err_pipe);
                    for line in reader.lines().map_while(|r| r.ok()) {
                        if stop_bg.load(Ordering::Relaxed) {
                            break;
                        }
                        let trimmed = line.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        if let Ok(mut guard) = ring.lock() {
                            if guard.len() >= MAX_STDERR_RING_LINES {
                                guard.pop_front();
                            }
                            guard.push_back(trimmed.chars().take(240).collect());
                        }
                    }
                })
                .ok()
        });

        Ok(Self {
            child: Some(child),
            stop,
            stderr_lines,
            stderr_thread,
        })
    }

    /// Mutable reference to the inner `Child` (e.g., to take `stdin`/`stdout`).
    pub fn child_mut(&mut self) -> Option<&mut Child> {
        self.child.as_mut()
    }

    /// Snapshot of recent bounded stderr lines emitted by the child.
    #[must_use]
    pub fn recent_stderr(&self) -> Vec<String> {
        self.stderr_lines
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .cloned()
            .collect()
    }

    /// Terminates and reaps the child deterministically.
    pub fn terminate_and_wait(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(mut ch) = self.child.take() {
            let _ = ch.kill();
            let _ = ch.wait();
        }
        if let Some(handle) = self.stderr_thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for SupervisedChild {
    fn drop(&mut self) {
        self.terminate_and_wait();
    }
}

/// Runs on-device speech transcription via pre-built `wingwalk-helper stt` with concurrent stdout
/// and stderr draining (immune to >64 KiB pipe deadlocks and zero runtime `swiftc` JIT!).
pub fn transcribe_via_helper(
    helper_bin: &Path,
    wav_path: &Path,
    locale: &str,
    timeout: Duration,
) -> Result<HelperSttPayload> {
    let mut cmd = Command::new(helper_bin);
    cmd.args([
        "stt",
        "--wav",
        &wav_path.to_string_lossy(),
        "--locale",
        locale,
        "--timeout-secs",
        &timeout.as_secs().clamp(1, 120).to_string(),
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());

    let mut child = cmd.spawn()?;
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    // Drain stdout & stderr concurrently so large diagnostic bursts can never deadlock the child.
    let stdout_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut s) = stdout_pipe {
            let _ = std::io::Read::read_to_end(&mut s, &mut buf);
        }
        buf
    });
    let stderr_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut s) = stderr_pipe {
            let _ = std::io::Read::read_to_end(&mut s, &mut buf);
        }
        buf
    });

    let started = Instant::now();
    let status = loop {
        if let Some(st) = child.try_wait()? {
            break st;
        }
        if started.elapsed() >= timeout {
            let _ = child.kill();
            let _ = child.wait();
            let _ = stdout_handle.join();
            let _ = stderr_handle.join();
            return Err(PlatformError::Timeout(timeout.as_secs()));
        }
        std::thread::sleep(Duration::from_millis(15));
    };

    let stdout_bytes = stdout_handle.join().unwrap_or_default();
    let stderr_bytes = stderr_handle.join().unwrap_or_default();

    if !status.success() {
        return Err(PlatformError::CommandFailed {
            code: status.code().unwrap_or(-1),
            stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
        });
    }

    let payload: HelperSttPayload = serde_json::from_slice(&stdout_bytes)?;
    Ok(payload)
}
