#![forbid(unsafe_code)]

use crate::error::{Result, SandboxError};
use crate::telemetry::sanitize_text;
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;

const MAX_CAPTURE_BYTES: usize = 4 * 1024 * 1024;
const POST_KILL_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

/// Remains armed after wait() consumes the child's PID, including on future cancellation.
struct ProcessGroup(Option<u32>);

impl ProcessGroup {
    fn terminate(&mut self) {
        let pid = self.0.take();
        #[cfg(unix)]
        if let Some(group) = pid
            .and_then(|id| rustix::process::Pid::from_raw(id as i32))
            .filter(|p| p.as_raw_pid() > 1)
        {
            let _ = rustix::process::kill_process_group(group, rustix::process::Signal::KILL);
        }
        #[cfg(not(unix))]
        let _ = pid;
    }
}
impl Drop for ProcessGroup {
    fn drop(&mut self) {
        self.terminate();
    }
}

async fn finish_pipes(
    stdin_task: Option<tokio::task::JoinHandle<()>>,
    mut out: tokio::task::JoinHandle<String>,
    mut err: tokio::task::JoinHandle<String>,
) -> Result<(String, String)> {
    if let Some(t) = stdin_task {
        t.abort();
    }
    match tokio::time::timeout(POST_KILL_DRAIN_TIMEOUT, async {
        tokio::join!(&mut out, &mut err)
    })
    .await
    {
        Ok((Ok(stdout), Ok(stderr))) => Ok((stdout, stderr)),
        Ok(_) => Err(SandboxError::Io(std::io::Error::other(
            "process output task failed",
        ))),
        Err(_) => {
            out.abort();
            err.abort();
            Err(SandboxError::Timeout(POST_KILL_DRAIN_TIMEOUT.as_secs()))
        }
    }
}

async fn drain_or_abort(mut task: tokio::task::JoinHandle<String>) {
    if tokio::time::timeout(POST_KILL_DRAIN_TIMEOUT, &mut task)
        .await
        .is_err()
    {
        task.abort();
    }
}

/// Configuration for streaming liveness monitoring and wall-clock timeouts.
#[derive(Clone, Copy, Debug)]
pub struct StreamingWatchdog {
    pub wall_timeout: Duration,
    pub idle_warn: Duration,
    pub heartbeat_interval: Duration,
}

impl Default for StreamingWatchdog {
    fn default() -> Self {
        Self {
            wall_timeout: Duration::from_secs(600),
            idle_warn: Duration::from_secs(90),
            heartbeat_interval: Duration::from_secs(15),
        }
    }
}

/// Incremental heartbeat/progress event emitted while a CLI subprocess runs.
#[derive(Clone, Debug)]
pub struct StreamProgress {
    pub bytes_received: usize,
    pub elapsed_ms: u64,
    pub idle_secs: u64,
    pub is_idle_warning: bool,
    pub snippet: String,
}

/// Configures safe Unix process-group isolation (`process_group(0)`) with zero `unsafe` code
/// so child trees can be terminated deterministically without leaking orphan descendants.
pub fn configure_process_group(cmd: &mut Command) {
    #[cfg(unix)]
    {
        cmd.process_group(0);
    }
    #[cfg(not(unix))]
    let _ = cmd;
}

/// Executes a prepared `Command` inside its own process group with optional stdin,
/// `kill_on_drop(true)`, bounded stdout/stderr capture, and a hard timeout.
pub async fn run_command_captured(
    mut cmd: Command,
    stdin_payload: Option<&[u8]>,
    timeout: Duration,
) -> Result<(i32, String, String)> {
    configure_process_group(&mut cmd);
    cmd.kill_on_drop(true);
    cmd.stdin(if stdin_payload.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    });
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());

    // Tokio may also return an error while registering pipes or watching
    // an already-spawned child. Only exec-specific errors prove no start.
    let mut child = cmd.spawn().map_err(|e| {
        #[cfg(unix)]
        if matches!(
            e.raw_os_error(),
            Some(
                libc::ENOENT
                    | libc::ENOEXEC
                    | libc::EACCES
                    | libc::ENOTDIR
                    | libc::ENAMETOOLONG
                    | libc::ELOOP
                    | libc::E2BIG
                    | libc::ETXTBSY
            )
        ) {
            return SandboxError::Spawn(e);
        }
        SandboxError::Io(e)
    })?;
    let mut group = ProcessGroup(child.id());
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

    let stdin_task = stdin_payload.map(|payload| {
        let owned = payload.to_vec();
        let stdin_opt = child.stdin.take();
        tokio::spawn(async move {
            if let Some(mut stdin) = stdin_opt {
                let _ = stdin.write_all(&owned).await;
                let _ = stdin.shutdown().await;
            }
        })
    });

    let wait_res = tokio::time::timeout(timeout, child.wait()).await;
    match wait_res {
        Ok(Ok(status)) => {
            group.terminate();
            let (stdout_str, stderr_str) = finish_pipes(stdin_task, out_task, err_task).await?;
            Ok((status.code().unwrap_or(-1), stdout_str, stderr_str))
        }
        Ok(Err(e)) => {
            if let Some(t) = stdin_task {
                t.abort();
            }
            out_task.abort();
            err_task.abort();
            Err(SandboxError::Io(e))
        }
        Err(_) => {
            if let Some(t) = stdin_task {
                t.abort();
            }
            group.terminate();
            let _ = child.kill().await;
            drain_or_abort(out_task).await;
            drain_or_abort(err_task).await;
            Err(SandboxError::Timeout(timeout.as_secs()))
        }
    }
}

/// Executes a `Command` inside its own process group with streaming stdout/stderr capture,
/// liveness heartbeats, dynamic wait extensions (`extra_wait_secs`), and cancellation handling
/// that breaks cleanly on `Err(RecvError)` (zero busy-spin when the sender drops).
pub async fn run_command_streaming<F>(
    mut cmd: Command,
    stdin_payload: Option<&[u8]>,
    watchdog: StreamingWatchdog,
    mut cancel_rx: tokio::sync::watch::Receiver<bool>,
    extra_wait_secs: Arc<AtomicU64>,
    on_progress: F,
) -> Result<(i32, String, String)>
where
    F: Fn(StreamProgress) + Send + Sync + 'static,
{
    if *cancel_rx.borrow() {
        return Err(SandboxError::Canceled);
    }

    configure_process_group(&mut cmd);
    cmd.kill_on_drop(true);
    cmd.stdin(if stdin_payload.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    });
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());

    let mut child = cmd.spawn()?;
    let mut group = ProcessGroup(child.id());
    let started = Instant::now();
    let total_bytes = Arc::new(AtomicUsize::new(0));
    let last_activity_ms = Arc::new(AtomicU64::new(0));
    let latest_snippet = Arc::new(Mutex::new(String::new()));

    let mut stdout = child.stdout.take();
    let mut stderr = child.stderr.take();

    let out_bytes = Arc::clone(&total_bytes);
    let out_activity = Arc::clone(&last_activity_ms);
    let out_snippet = Arc::clone(&latest_snippet);
    let out_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        let mut chunk = [0_u8; 4096];
        if let Some(ref mut r) = stdout {
            while let Ok(n) = r.read(&mut chunk).await {
                if n == 0 {
                    break;
                }
                let remaining = MAX_CAPTURE_BYTES.saturating_sub(buf.len());
                if remaining > 0 {
                    buf.extend_from_slice(&chunk[..n.min(remaining)]);
                }
                out_bytes.fetch_add(n, Ordering::Relaxed);
                out_activity.store(started.elapsed().as_millis() as u64, Ordering::Relaxed);
                if let Ok(mut guard) = out_snippet.lock() {
                    let s = String::from_utf8_lossy(&chunk[..n]);
                    let line = s
                        .lines()
                        .rev()
                        .find(|l| !l.trim().is_empty())
                        .unwrap_or("")
                        .trim();
                    if !line.is_empty() {
                        *guard = sanitize_text(line, 120);
                    }
                }
            }
        }
        String::from_utf8_lossy(&buf).into_owned()
    });

    let err_bytes = Arc::clone(&total_bytes);
    let err_activity = Arc::clone(&last_activity_ms);
    let err_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        let mut chunk = [0_u8; 4096];
        if let Some(ref mut r) = stderr {
            while let Ok(n) = r.read(&mut chunk).await {
                if n == 0 {
                    break;
                }
                let remaining = MAX_CAPTURE_BYTES.saturating_sub(buf.len());
                if remaining > 0 {
                    buf.extend_from_slice(&chunk[..n.min(remaining)]);
                }
                err_bytes.fetch_add(n, Ordering::Relaxed);
                err_activity.store(started.elapsed().as_millis() as u64, Ordering::Relaxed);
            }
        }
        String::from_utf8_lossy(&buf).into_owned()
    });

    let stdin_task = stdin_payload.map(|payload| {
        let owned = payload.to_vec();
        let stdin_opt = child.stdin.take();
        tokio::spawn(async move {
            if let Some(mut stdin) = stdin_opt {
                let _ = stdin.write_all(&owned).await;
                let _ = stdin.shutdown().await;
            }
        })
    });

    let hb_dur = watchdog.heartbeat_interval.max(Duration::from_millis(50));
    let mut ticker = tokio::time::interval(hb_dur);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut cancel_closed = false;

    loop {
        tokio::select! {
            wait_res = child.wait() => {
                match wait_res {
                    Ok(status) => {
                        group.terminate();
                        let (stdout_str,stderr_str)=finish_pipes(stdin_task,out_task,err_task).await?;
                        return Ok((status.code().unwrap_or(-1), stdout_str, stderr_str));
                    }
                    Err(e) => {
                        if let Some(t) = stdin_task {
                            t.abort();
                        }
                        out_task.abort();
                        err_task.abort();
                        return Err(SandboxError::Io(e));
                    }
                }
            }
            res = cancel_rx.changed(), if !cancel_closed => {
                match res {
                    Ok(()) => {
                        if *cancel_rx.borrow() {
                            if let Some(t) = stdin_task {
                                t.abort();
                            }
                            group.terminate();
            let _=child.kill().await;
                            drain_or_abort(out_task).await;
                            drain_or_abort(err_task).await;
                            return Err(SandboxError::Canceled);
                        }
                    }
                    Err(_) => {
                        cancel_closed = true;
                    }
                }
            }
            _ = ticker.tick() => {
                let elapsed = started.elapsed();
                let elapsed_ms = elapsed.as_millis() as u64;
                let last_act = last_activity_ms.load(Ordering::Relaxed);
                let idle_secs = elapsed_ms.saturating_sub(last_act) / 1000;
                let snippet = latest_snippet
                    .lock()
                    .map(|g| g.clone())
                    .unwrap_or_default();
                let is_idle_warning = Duration::from_secs(idle_secs) >= watchdog.idle_warn;

                on_progress(StreamProgress {
                    bytes_received: total_bytes.load(Ordering::Relaxed),
                    elapsed_ms,
                    idle_secs,
                    is_idle_warning,
                    snippet,
                });

                let max_wall = watchdog.wall_timeout
                    + Duration::from_secs(extra_wait_secs.load(Ordering::Relaxed));
                if elapsed >= max_wall {
                    if let Some(t) = stdin_task {
                        t.abort();
                    }
                    group.terminate();
            let _=child.kill().await;
                    drain_or_abort(out_task).await;
                    drain_or_abort(err_task).await;
                    return Err(SandboxError::Timeout(max_wall.as_secs()));
                }
            }
        }
    }
}

#[cfg(all(test, unix))]
mod process_tests {
    use super::*;
    #[tokio::test]
    async fn descendants_cannot_hold_pipes_open_after_parent_exits() {
        let command = || {
            let mut cmd = Command::new("/bin/sh");
            cmd.args(["-c", "sleep 20 & printf done"]);
            cmd
        };
        let start = Instant::now();
        let (_, out, _) = run_command_captured(command(), None, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(out, "done");
        let (_tx, rx) = tokio::sync::watch::channel(false);
        let (_, out, _) = run_command_streaming(
            command(),
            None,
            StreamingWatchdog::default(),
            rx,
            Arc::default(),
            |_| {},
        )
        .await
        .unwrap();
        assert_eq!(out, "done");
        assert!(start.elapsed() < Duration::from_secs(5));
    }
}
