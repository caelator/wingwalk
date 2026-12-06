#![forbid(unsafe_code)]

//! Privileged local Studio static asset server / Tauri v2 host adapter (`StudioShellHost`).
//!
//! Security guarantees:
//! - Loopback-only bind (`127.0.0.1` or `::1`); refuses non-loopback bind addresses.
//! - Serves ONLY bundled static assets inside `studio_ui_root` (and `auth_page_root` for `/auth`).
//! - Strict `Content-Security-Policy: default-src 'self' ...`, `X-Frame-Options: DENY`,
//!   `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`.
//! - Never loads or proxies untrusted third-party sites inside the privileged Studio shell;
//!   external target web pages run out-of-process via `wingwalk-helper browser`.
//! - Exposes [`ViewportBindingSpec`] connecting `wingwalk-media::FrameSlot` with `wingwalk-gpu`.

use crate::error::{Result, StudioError};
use serde::{Deserialize, Serialize};
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::broadcast;
use wingwalk_gpu::{GpuContext, NV12_COMPOSITOR_WGSL, RGBA_COMPOSITOR_WGSL};
use wingwalk_media::{FrameSlot, SurfaceTelemetry};
use wingwalk_protocol::PROTOCOL_VERSION;

/// Strict CSP header enforced on every privileged Studio shell / auth-page response.
pub const STUDIO_STRICT_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; connect-src 'self' http://127.0.0.1:* http://localhost:*; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'";

const MAX_REQ_LINE_BYTES: usize = 4096;
const MAX_STATIC_ASSET_BYTES: u64 = 16 * 1024 * 1024;
const SHELL_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(5);

/// Built-in crisp Wingwalk SVG favicon served when `studio-ui/favicon.svg` is absent on disk.
const FALLBACK_FAVICON_SVG: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" rx="7" fill="#0f172a"/><path d="M6 10l4.5 12L16 12l5.5 10L26 10" fill="none" stroke="#38bdf8" stroke-width="2.8" stroke-linecap="round" stroke-linejoin="round"/></svg>"##;

/// Built-in valid 1x1 32-bit BGRA ICO fallback served when `studio-ui/favicon.ico` is absent on disk.
const FALLBACK_FAVICON_ICO: &[u8] = &[
    // ICONDIR (6 bytes)
    0x00, 0x00, 0x01, 0x00, 0x01, 0x00,
    // ICONDIRENTRY (16 bytes: 1x1, 32bpp, 48-byte DIB at offset 22)
    0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x20, 0x00, 0x30, 0x00, 0x00, 0x00, 0x16, 0x00, 0x00, 0x00,
    // BITMAPINFOHEADER (40 bytes: width=1, height=2 for XOR+AND, 32bpp, image size=8)
    0x28, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x20, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    // XOR pixel (BGRA: #38bdf8 opaque) + 32-bit aligned AND mask
    0xF8, 0xBD, 0x38, 0xFF, 0x00, 0x00, 0x00, 0x00,
];

/// Native viewport binding connecting zero-copy [`FrameSlot`] to [`GpuContext`] (with CPU fallback).
#[derive(Clone)]
pub struct ViewportBindingSpec {
    pub frame_slot: Arc<FrameSlot>,
    pub gpu_accelerated: bool,
    pub shaders_validated: bool,
}

impl std::fmt::Debug for ViewportBindingSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ViewportBindingSpec")
            .field("gpu_accelerated", &self.gpu_accelerated)
            .field("shaders_validated", &self.shaders_validated)
            .finish()
    }
}

impl ViewportBindingSpec {
    /// Probes headless `wgpu` availability and validates Wingwalk's WGSL compositor shaders,
    /// falling back cleanly to CPU compositing on headless / GPU-less machines.
    #[must_use]
    pub fn initialize(frame_slot: Arc<FrameSlot>) -> Self {
        match GpuContext::new_headless(wgpu::PowerPreference::LowPower) {
            Ok(ctx) => {
                let shaders_ok = ctx
                    .compile_wgsl("nv12_compositor", NV12_COMPOSITOR_WGSL)
                    .is_ok()
                    && ctx
                        .compile_wgsl("rgba_compositor", RGBA_COMPOSITOR_WGSL)
                        .is_ok();
                Self {
                    frame_slot,
                    gpu_accelerated: true,
                    shaders_validated: shaders_ok,
                }
            }
            Err(_) => Self {
                frame_slot,
                gpu_accelerated: false,
                shaders_validated: false,
            },
        }
    }

    /// Reads current frame telemetry with zero pixel buffer copies.
    #[must_use]
    pub fn telemetry(&self) -> SurfaceTelemetry {
        self.frame_slot.telemetry()
    }
}

/// Runtime discovery payload served at `GET /studio-config.json` by [`StudioShellHost`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StudioRuntimeConfig {
    pub bridge_url: String,
    pub auth_url: String,
    pub mode: String,
    pub webauthn_mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dev_token: Option<String>,
    pub workspace: String,
    pub allow_mutations: bool,
    pub protocol_version: u32,
}

impl Default for StudioRuntimeConfig {
    fn default() -> Self {
        Self {
            bridge_url: String::new(),
            auth_url: String::new(),
            mode: "sim".into(),
            webauthn_mode: "strict".into(),
            dev_token: None,
            workspace: ".".into(),
            allow_mutations: false,
            protocol_version: PROTOCOL_VERSION,
        }
    }
}

/// Configuration for [`StudioShellHost`].
#[derive(Clone, Debug)]
pub struct StudioShellConfig {
    pub bind_addr: SocketAddr,
    /// Directory containing bundled `web/apps/studio-ui` static assets (`index.html`, JS/CSS).
    pub studio_ui_root: PathBuf,
    /// Optional directory containing bundled `web/apps/auth-page` static assets for `/auth`.
    pub auth_page_root: Option<PathBuf>,
}

/// Running handle to the loopback-only privileged Studio static asset server.
pub struct StudioShellHost {
    addr: SocketAddr,
    viewport: ViewportBindingSpec,
    shutdown_tx: broadcast::Sender<()>,
    task: tokio::task::JoinHandle<()>,
}

impl StudioShellHost {
    /// Starts the privileged Studio shell static asset host on a loopback address.
    pub async fn start(cfg: StudioShellConfig, frame_slot: Arc<FrameSlot>) -> Result<Self> {
        Self::start_with_runtime_config(cfg, None, frame_slot).await
    }

    /// Starts the privileged Studio shell static asset host with an optional `/studio-config.json` payload.
    pub async fn start_with_runtime_config(
        cfg: StudioShellConfig,
        runtime_config: Option<StudioRuntimeConfig>,
        frame_slot: Arc<FrameSlot>,
    ) -> Result<Self> {
        if !cfg.bind_addr.ip().is_loopback() {
            return Err(StudioError::Forbidden(format!(
                "refusing non-loopback StudioShellHost bind address {}",
                cfg.bind_addr
            )));
        }
        let listener = TcpListener::bind(cfg.bind_addr).await?;
        Self::start_with_listener(listener, cfg, runtime_config, frame_slot).await
    }

    /// Starts the privileged Studio shell static asset host on a pre-bound loopback [`TcpListener`].
    pub async fn start_with_listener(
        listener: TcpListener,
        cfg: StudioShellConfig,
        runtime_config: Option<StudioRuntimeConfig>,
        frame_slot: Arc<FrameSlot>,
    ) -> Result<Self> {
        let addr = listener.local_addr()?;
        if !addr.ip().is_loopback() {
            return Err(StudioError::Forbidden(format!(
                "refusing non-loopback StudioShellHost bind address {addr}"
            )));
        }
        let canon_studio = fs::canonicalize(&cfg.studio_ui_root)?;
        if !canon_studio.is_dir() {
            return Err(StudioError::InvalidProfile(format!(
                "studio_ui_root is not a directory: {}",
                cfg.studio_ui_root.display()
            )));
        }
        let canon_auth = match cfg.auth_page_root {
            Some(ref p) if p.is_dir() => Some(fs::canonicalize(p)?),
            _ => None,
        };
        let config_json = runtime_config
            .and_then(|c| serde_json::to_vec(&c).ok())
            .map(Arc::new);

        let (shutdown_tx, mut shutdown_rx) = broadcast::channel(4);
        let viewport = ViewportBindingSpec::initialize(frame_slot);

        let roots = Arc::new((canon_studio, canon_auth, config_json));
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown_rx.recv() => break,
                    res = listener.accept() => {
                        match res {
                            Ok((stream, _peer)) => {
                                let roots_c = Arc::clone(&roots);
                                tokio::spawn(async move {
                                    let _ = serve_asset_connection(
                                        stream,
                                        &roots_c.0,
                                        roots_c.1.as_deref(),
                                        roots_c.2.as_deref(),
                                    )
                                    .await;
                                });
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
        });

        Ok(Self {
            addr,
            viewport,
            shutdown_tx,
            task,
        })
    }

    #[must_use]
    pub const fn addr(&self) -> SocketAddr {
        self.addr
    }

    #[must_use]
    pub fn origin_url(&self) -> String {
        match self.addr.ip() {
            IpAddr::V4(v4) => format!("http://{v4}:{}", self.addr.port()),
            IpAddr::V6(v6) => format!("http://[{v6}]:{}", self.addr.port()),
        }
    }

    #[must_use]
    pub fn viewport(&self) -> &ViewportBindingSpec {
        &self.viewport
    }

    pub fn shutdown(self) {
        let _ = self.shutdown_tx.send(());
        self.task.abort();
    }
}

impl Drop for StudioShellHost {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(());
        self.task.abort();
    }
}

async fn serve_asset_connection(
    stream: TcpStream,
    studio_root: &Path,
    auth_root: Option<&Path>,
    runtime_config_json: Option<&Vec<u8>>,
) -> std::io::Result<()> {
    serve_asset_connection_with_timeout(
        stream,
        studio_root,
        auth_root,
        runtime_config_json,
        SHELL_HEADER_READ_TIMEOUT,
    )
    .await
}

async fn serve_asset_connection_with_timeout(
    mut stream: TcpStream,
    studio_root: &Path,
    auth_root: Option<&Path>,
    runtime_config_json: Option<&Vec<u8>>,
    header_timeout: Duration,
) -> std::io::Result<()> {
    let mut reader = BufReader::new(&mut stream);
    let header_read = tokio::time::timeout(header_timeout, async {
        let mut line_buf = Vec::new();
        let n = reader.read_until(b'\n', &mut line_buf).await?;
        if n == 0 || line_buf.len() > MAX_REQ_LINE_BYTES {
            return Ok::<Option<(String, String, bool)>, std::io::Error>(None);
        }
        let req_line = String::from_utf8_lossy(&line_buf).into_owned();
        let mut parts = req_line.split_whitespace();
        let method = parts.next().unwrap_or("").to_owned();
        let raw_target = parts.next().unwrap_or("/").to_owned();

        // Drain bounded headers (max 32 lines) and check loopback Host.
        let mut host_ok = true;
        for _ in 0..32 {
            line_buf.clear();
            let h_n = reader.read_until(b'\n', &mut line_buf).await?;
            if h_n == 0 || line_buf == b"\r\n" || line_buf == b"\n" {
                break;
            }
            let hdr = String::from_utf8_lossy(&line_buf);
            if let Some((k, v)) = hdr.split_once(':')
                && k.trim().eq_ignore_ascii_case("host")
            {
                let hv = v.trim().to_ascii_lowercase();
                let host_only = hv
                    .strip_prefix("[::1]")
                    .map(|_| "[::1]")
                    .unwrap_or_else(|| hv.split(':').next().unwrap_or(""));
                if !matches!(host_only, "127.0.0.1" | "localhost" | "[::1]") {
                    host_ok = false;
                }
            }
        }
        Ok(Some((method, raw_target, host_ok)))
    })
    .await;

    let (method, raw_target, host_ok) = match header_read {
        Ok(Ok(Some(parsed))) => parsed,
        Ok(Ok(None)) => return Ok(()),
        Ok(Err(e)) => return Err(e),
        Err(_elapsed) => {
            let out = reader.get_mut();
            return write_shell_response(
                out,
                408,
                "Request Timeout",
                "text/plain; charset=utf-8",
                b"Request Timeout",
            )
            .await;
        }
    };

    let out = reader.get_mut();
    if !host_ok {
        return write_shell_response(
            out,
            403,
            "Forbidden",
            "text/plain; charset=utf-8",
            b"Forbidden Host",
        )
        .await;
    }
    if method != "GET" && method != "HEAD" {
        return write_shell_response(
            out,
            405,
            "Method Not Allowed",
            "text/plain; charset=utf-8",
            b"Method Not Allowed",
        )
        .await;
    }

    let path_only = raw_target.split('?').next().unwrap_or("/");
    if path_only == "/studio-config.json" {
        return match runtime_config_json {
            Some(bytes) => {
                let body = if method == "HEAD" {
                    &[][..]
                } else {
                    &bytes[..]
                };
                write_shell_response(out, 200, "OK", "application/json; charset=utf-8", body).await
            }
            None => {
                write_shell_response(
                    out,
                    404,
                    "Not Found",
                    "application/json; charset=utf-8",
                    br#"{"error":"studio-config not configured"}"#,
                )
                .await
            }
        };
    }
    if path_only == "/favicon.svg" || path_only == "/favicon.ico" {
        let rel = path_only.trim_start_matches('/');
        if let Some(resolved) = resolve_confined_asset(studio_root, Path::new(rel))
            && let Ok(meta) = fs::symlink_metadata(&resolved)
            && !meta.file_type().is_symlink()
            && meta.is_file()
            && meta.len() <= MAX_STATIC_ASSET_BYTES
            && let Ok(bytes) = fs::read(&resolved)
        {
            let mime = content_type_for_path(&resolved);
            let body = if method == "HEAD" {
                &[][..]
            } else {
                &bytes[..]
            };
            return write_shell_response(out, 200, "OK", mime, body).await;
        }
        let (mime, fallback) = if path_only == "/favicon.svg" {
            ("image/svg+xml", FALLBACK_FAVICON_SVG)
        } else {
            ("image/x-icon", FALLBACK_FAVICON_ICO)
        };
        let body = if method == "HEAD" { &[][..] } else { fallback };
        return write_shell_response(out, 200, "OK", mime, body).await;
    }
    if path_only.contains("..")
        || path_only.contains('\\')
        || path_only.contains("%2e")
        || path_only.contains("%2E")
    {
        return write_shell_response(
            out,
            403,
            "Forbidden",
            "text/plain; charset=utf-8",
            b"Path traversal blocked",
        )
        .await;
    }

    let (base_root, rel_path) = if path_only == "/auth" || path_only.starts_with("/auth/") {
        let Some(ar) = auth_root else {
            return write_shell_response(
                out,
                404,
                "Not Found",
                "text/plain; charset=utf-8",
                b"Auth page not configured",
            )
            .await;
        };
        let sub = path_only.strip_prefix("/auth").unwrap_or("");
        let sub_trimmed = sub.trim_start_matches('/');
        let rel = if sub_trimmed.is_empty() {
            "index.html"
        } else {
            sub_trimmed
        };
        (ar, rel)
    } else {
        let trimmed = path_only.trim_start_matches('/');
        let rel = if trimmed.is_empty() {
            "index.html"
        } else {
            trimmed
        };
        (studio_root, rel)
    };

    let Some(resolved) = resolve_confined_asset(base_root, Path::new(rel_path)) else {
        return write_shell_response(
            out,
            404,
            "Not Found",
            "text/plain; charset=utf-8",
            b"Not Found",
        )
        .await;
    };

    let Ok(meta) = fs::symlink_metadata(&resolved) else {
        return write_shell_response(
            out,
            404,
            "Not Found",
            "text/plain; charset=utf-8",
            b"Not Found",
        )
        .await;
    };
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_STATIC_ASSET_BYTES {
        return write_shell_response(
            out,
            403,
            "Forbidden",
            "text/plain; charset=utf-8",
            b"Forbidden Asset",
        )
        .await;
    }

    let Ok(bytes) = fs::read(&resolved) else {
        return write_shell_response(
            out,
            500,
            "Internal Server Error",
            "text/plain; charset=utf-8",
            b"Read failed",
        )
        .await;
    };
    let mime = content_type_for_path(&resolved);
    let body = if method == "HEAD" {
        &[][..]
    } else {
        &bytes[..]
    };
    write_shell_response(out, 200, "OK", mime, body).await
}

fn resolve_confined_asset(canon_root: &Path, rel: &Path) -> Option<PathBuf> {
    if rel.is_absolute()
        || rel.components().any(|c| {
            matches!(
                c,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
    {
        return None;
    }
    let mut cur = canon_root.to_path_buf();
    for comp in rel.components() {
        if let Component::Normal(seg) = comp {
            cur.push(seg);
            let meta = fs::symlink_metadata(&cur).ok()?;
            if meta.file_type().is_symlink() {
                return None;
            }
        }
    }
    let canon = fs::canonicalize(&cur).ok()?;
    canon.starts_with(canon_root).then_some(canon)
}

fn content_type_for_path(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("html") => "text/html; charset=utf-8",
        Some("js" | "mjs") => "application/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("json") => "application/json; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("ico") => "image/x-icon",
        Some("png") => "image/png",
        Some("wasm") => "application/wasm",
        _ => "application/octet-stream",
    }
}

async fn write_shell_response(
    stream: &mut TcpStream,
    code: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
) -> std::io::Result<()> {
    let head = format!(
        "HTTP/1.1 {code} {reason}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Content-Security-Policy: {STUDIO_STRICT_CSP}\r\n\
         X-Content-Type-Options: nosniff\r\n\
         X-Frame-Options: DENY\r\n\
         Referrer-Policy: no-referrer\r\n\
         Cache-Control: no-store\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    if !body.is_empty() {
        stream.write_all(body).await?;
    }
    stream.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn stalled_header_connection_returns_408_request_timeout() {
        let tmp = std::env::temp_dir().join(format!(
            "ww-shell-timeout-{}",
            wingwalk_core::crypto::random_hex(6)
        ));
        fs::create_dir_all(&tmp).unwrap();
        let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let root = tmp.clone();

        let server_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            serve_asset_connection_with_timeout(
                stream,
                &root,
                None,
                None,
                Duration::from_millis(80),
            )
            .await
        });

        // Connect and send an incomplete request line, then stall past the header timeout.
        let mut client = TcpStream::connect(addr).await.unwrap();
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1")
            .await
            .unwrap();
        let mut resp = Vec::new();
        let _ = client.read_to_end(&mut resp).await;
        let _ = server_task.await.unwrap();
        let text = String::from_utf8_lossy(&resp);
        assert!(
            text.starts_with("HTTP/1.1 408 Request Timeout\r\n"),
            "expected 408 Request Timeout, got: {text:?}"
        );
        assert!(text.contains("Connection: close"));

        let _ = fs::remove_dir_all(&tmp);
    }
}
