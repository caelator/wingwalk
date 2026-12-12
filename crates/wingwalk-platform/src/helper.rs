#![forbid(unsafe_code)]

use crate::error::{PlatformError, Result};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const MAX_STDERR_RING_LINES: usize = 64;
const MAX_STDERR_LINE_BYTES: usize = 1024;
const MAX_HELPER_STT_OUTPUT_BYTES: usize = 4 * 1024 * 1024;
const STDERR_JOIN_GRACE: Duration = Duration::from_millis(250);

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

#[cfg(unix)]
pub(crate) fn current_euid() -> Option<u32> {
    use std::sync::OnceLock;
    static EUID: OnceLock<Option<u32>> = OnceLock::new();
    *EUID.get_or_init(|| {
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::MetadataExt;
            if let Ok(meta) = std::fs::metadata("/proc/self") {
                return Some(meta.uid());
            }
        }
        let out = Command::new("/usr/bin/id")
            .arg("-u")
            .env_clear()
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        std::str::from_utf8(&out.stdout)
            .ok()?
            .trim()
            .parse::<u32>()
            .ok()
    })
}

/// Verifies a helper executable is a non-symlink regular file, executable, owned by the current
/// user (or root for system app bundles), and not group/world-writable.
#[must_use]
pub fn is_trusted_helper_binary(path: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let mode = meta.permissions().mode();
        if (mode & 0o022) != 0 || (mode & 0o111) == 0 {
            return false;
        }
        let Some(euid) = current_euid() else {
            return false;
        };
        let owner = meta.uid();
        if owner != euid && owner != 0 {
            return false;
        }
    }
    true
}

/// Locates the pre-built `wingwalk-helper` binary from trusted installation locations without
/// ever invoking `swiftc` at runtime or probing untrusted relative CWD paths.
#[must_use]
pub fn locate_wingwalk_helper() -> Option<PathBuf> {
    if let Ok(explicit) = std::env::var("WINGWALK_HELPER_BIN") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            if is_trusted_helper_binary(&p) {
                return Some(p);
            }
        }
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join("wingwalk-helper");
        if is_trusted_helper_binary(&sibling) {
            return Some(sibling);
        }
        if let Some(contents) = dir.parent() {
            let resources = contents.join("Resources").join("wingwalk-helper");
            if is_trusted_helper_binary(&resources) {
                return Some(resources);
            }
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let app_helper =
            PathBuf::from(home).join("Applications/Wingwalk.app/Contents/MacOS/wingwalk-helper");
        if is_trusted_helper_binary(&app_helper) {
            return Some(app_helper);
        }
    }
    let system_helper = PathBuf::from("/Applications/Wingwalk.app/Contents/MacOS/wingwalk-helper");
    if is_trusted_helper_binary(&system_helper) {
        return Some(system_helper);
    }
    None
}

/// Reads at most `max_bytes` of a single `\n`-terminated line from `reader`, discarding any
/// overflow bytes up to the next `\n` so a newline-free stream can never exhaust RAM.
fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_bytes: usize,
) -> std::io::Result<usize> {
    buf.clear();
    let mut total = 0_usize;
    loop {
        let avail = reader.fill_buf()?;
        if avail.is_empty() {
            return Ok(total);
        }
        if let Some(nl) = avail.iter().position(|&b| b == b'\n') {
            let take = nl + 1;
            let room = max_bytes.saturating_sub(buf.len());
            if room > 0 {
                buf.extend_from_slice(&avail[..nl.min(room)]);
            }
            reader.consume(take);
            total = total.saturating_add(take);
            return Ok(total);
        }
        let len = avail.len();
        let room = max_bytes.saturating_sub(buf.len());
        if room > 0 {
            buf.extend_from_slice(&avail[..len.min(room)]);
        }
        reader.consume(len);
        total = total.saturating_add(len);
    }
}

#[cfg(unix)]
fn kill_process_group_best_effort(pid: u32) {
    if let Some(group) = rustix::process::Pid::from_raw(pid as i32).filter(|p| p.as_raw_pid() > 1) {
        let _ = rustix::process::kill_process_group(group, rustix::process::Signal::KILL);
    }
}

/// Supervised child process wrapper that:
/// 1. Drains `stderr` continuously on a bounded ring thread with per-line memory caps (preventing
///    >64 KiB pipe deadlocks and newline-free OOMs).
/// 2. Guarantees deterministic child termination & reaping (`<= 500 ms`) on [`Drop`], even if
///    orphaned grandchildren inherit the `stderr` pipe FD.
pub struct SupervisedChild {
    child: Option<Child>,
    stop: Arc<AtomicBool>,
    stderr_lines: Arc<Mutex<VecDeque<String>>>,
    stderr_thread: Option<JoinHandle<()>>,
    stderr_done_rx: Option<mpsc::Receiver<()>>,
}

impl SupervisedChild {
    /// Spawns `cmd` with `Stdio::piped()` stderr drained continuously into a 64-line bounded ring.
    pub fn spawn(mut cmd: Command) -> Result<Self> {
        cmd.stderr(Stdio::piped());
        #[cfg(unix)]
        std::os::unix::process::CommandExt::process_group(&mut cmd, 0);
        let mut child = cmd.spawn()?;
        let stop = Arc::new(AtomicBool::new(false));
        let stderr_lines = Arc::new(Mutex::new(VecDeque::with_capacity(MAX_STDERR_RING_LINES)));
        let (done_tx, done_rx) = mpsc::channel();

        let stderr_thread = child.stderr.take().and_then(|err_pipe| {
            let stop_bg = Arc::clone(&stop);
            let ring = Arc::clone(&stderr_lines);
            std::thread::Builder::new()
                .name("wingwalk-helper-stderr".into())
                .spawn(move || {
                    let mut reader = BufReader::new(err_pipe);
                    let mut line_buf = Vec::with_capacity(256);
                    while !stop_bg.load(Ordering::Relaxed) {
                        match read_bounded_line(&mut reader, &mut line_buf, MAX_STDERR_LINE_BYTES) {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {
                                let line = String::from_utf8_lossy(&line_buf);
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
                        }
                    }
                    let _ = done_tx.send(());
                })
                .ok()
        });

        let stderr_done_rx = stderr_thread.as_ref().map(|_| done_rx);

        Ok(Self {
            child: Some(child),
            stop,
            stderr_lines,
            stderr_thread,
            stderr_done_rx,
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

    /// Terminates and reaps the child deterministically without hanging on inherited stderr pipes.
    pub fn terminate_and_wait(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(mut ch) = self.child.take() {
            #[cfg(unix)]
            kill_process_group_best_effort(ch.id());
            let _ = ch.kill();
            let _ = ch.wait();
        }
        if let Some(handle) = self.stderr_thread.take() {
            let exited = self
                .stderr_done_rx
                .take()
                .is_some_and(|rx| rx.recv_timeout(STDERR_JOIN_GRACE).is_ok());
            if exited {
                let _ = handle.join();
            }
            // If an orphaned grandchild still holds stderr open past STDERR_JOIN_GRACE, detach
            // the reader thread instead of hanging Drop indefinitely.
        }
    }
}

impl Drop for SupervisedChild {
    fn drop(&mut self) {
        self.terminate_and_wait();
    }
}

fn validate_stt_locale(locale: &str) -> Result<&str> {
    let trimmed = locale.trim();
    if trimmed.is_empty()
        || trimmed != locale
        || trimmed.len() > 32
        || trimmed.starts_with('-')
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(PlatformError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("invalid STT locale `{locale}`"),
        )));
    }
    Ok(trimmed)
}

fn read_pipe_bounded<R: Read>(mut pipe: R, max_bytes: usize) -> (Vec<u8>, bool) {
    let mut buf = Vec::new();
    let _ = pipe
        .by_ref()
        .take(max_bytes as u64 + 1)
        .read_to_end(&mut buf);
    let truncated = buf.len() > max_bytes;
    if truncated {
        buf.truncate(max_bytes);
        // Drain any remaining output in bounded chunks so child cannot deadlock on pipe write.
        let mut sink = [0u8; 8192];
        while let Ok(n) = pipe.read(&mut sink) {
            if n == 0 {
                break;
            }
        }
    }
    (buf, truncated)
}

struct ChildKillGuard(Option<Child>);

impl ChildKillGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn as_mut(&mut self) -> Option<&mut Child> {
        self.0.as_mut()
    }

    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for ChildKillGuard {
    fn drop(&mut self) {
        if let Some(mut ch) = self.0.take() {
            #[cfg(unix)]
            kill_process_group_best_effort(ch.id());
            let _ = ch.kill();
            let _ = ch.wait();
        }
    }
}

/// Runs on-device speech transcription via pre-built `wingwalk-helper stt` with scrubbed
/// environment, bounded concurrent stdout/stderr draining, and RAII kill-on-drop safety.
pub fn transcribe_via_helper(
    helper_bin: &Path,
    wav_path: &Path,
    locale: &str,
    timeout: Duration,
) -> Result<HelperSttPayload> {
    if !is_trusted_helper_binary(helper_bin) {
        return Err(PlatformError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("refusing untrusted helper binary: {}", helper_bin.display()),
        )));
    }
    let locale = validate_stt_locale(locale)?;
    if wav_path.as_os_str().is_empty() || wav_path.as_os_str().to_string_lossy().starts_with('-') {
        return Err(PlatformError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid WAV path for helper STT",
        )));
    }

    let mut cmd = Command::new(helper_bin);
    cmd.env_clear();
    cmd.env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin");
    for key in ["HOME", "TMPDIR", "USER", "LANG"] {
        if let Ok(val) = std::env::var(key) {
            cmd.env(key, val);
        }
    }
    cmd.arg("stt")
        .arg("--wav")
        .arg(wav_path.as_os_str())
        .arg("--locale")
        .arg(locale)
        .arg("--timeout-secs")
        .arg(timeout.as_secs().clamp(1, 120).to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut cmd, 0);
    let mut child = cmd.spawn()?;
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let mut guard = ChildKillGuard::new(child);

    // Drain stdout & stderr concurrently with a hard 4 MiB memory bound.
    let (out_done_tx, out_done_rx) = mpsc::channel();
    let stdout_handle = std::thread::spawn(move || {
        let res = match stdout_pipe {
            Some(s) => read_pipe_bounded(s, MAX_HELPER_STT_OUTPUT_BYTES),
            None => (Vec::new(), false),
        };
        let _ = out_done_tx.send(());
        res
    });
    let (err_done_tx, err_done_rx) = mpsc::channel();
    let stderr_handle = std::thread::spawn(move || {
        let res = match stderr_pipe {
            Some(s) => read_pipe_bounded(s, MAX_HELPER_STT_OUTPUT_BYTES),
            None => (Vec::new(), false),
        };
        let _ = err_done_tx.send(());
        res
    });

    let started = Instant::now();
    let status = loop {
        if let Some(st) = guard.as_mut().expect("child active").try_wait()? {
            break st;
        }
        if started.elapsed() >= timeout {
            drop(guard);
            if out_done_rx.recv_timeout(STDERR_JOIN_GRACE).is_ok() {
                let _ = stdout_handle.join();
            }
            if err_done_rx.recv_timeout(STDERR_JOIN_GRACE).is_ok() {
                let _ = stderr_handle.join();
            }
            return Err(PlatformError::Timeout(timeout.as_secs()));
        }
        std::thread::sleep(Duration::from_millis(15));
    };

    // Keep the process group guard armed while pipe readers can still block.
    let remaining = || {
        timeout
            .saturating_sub(started.elapsed())
            .min(STDERR_JOIN_GRACE)
    };
    if out_done_rx.recv_timeout(remaining()).is_err()
        || err_done_rx.recv_timeout(remaining()).is_err()
    {
        return Err(PlatformError::Timeout(timeout.as_secs()));
    }
    guard.disarm();
    let (stdout_bytes, stdout_truncated) = stdout_handle.join().unwrap_or_default();
    let (stderr_bytes, _) = stderr_handle.join().unwrap_or_default();

    if !status.success() {
        return Err(PlatformError::CommandFailed {
            code: status.code().unwrap_or(-1),
            stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
        });
    }
    if stdout_truncated {
        return Err(PlatformError::PayloadTooLarge {
            actual: MAX_HELPER_STT_OUTPUT_BYTES + 1,
            limit: MAX_HELPER_STT_OUTPUT_BYTES,
        });
    }

    let payload: HelperSttPayload = serde_json::from_slice(&stdout_bytes)?;
    Ok(payload)
}
