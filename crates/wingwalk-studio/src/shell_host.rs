#![forbid(unsafe_code)]

//! Privileged local Studio static asset server (`StudioShellHost`).
//!
//! Security guarantees:
//! - Loopback-only bind (`127.0.0.1` or `::1`); refuses non-loopback bind addresses.
//! - Reuses `wingwalk_bridge::http::{read_request_head_with_timeout, validate_loopback_host_header}`
//!   (single bounded HTTP/1.1 parser — zero unbounded `BufReader` line reads).
//! - Serves ONLY bundled static assets inside `studio_ui_root`, `auth_page_root` (`/auth/*`),
//!   and optional `widget_root` (`/widget-frame.html`, `/widget/*`).
//! - Reverse-proxies exact `/api/auth/{challenge,challenge-info,verify,result,enroll/challenge,enroll/verify,logout}` over loopback to
//!   `bridge_url` so `/auth` ceremonies operate under strict `connect-src 'self'` CSP.
//! - Strict `Content-Security-Policy` pinning the exact `bridge_url` (zero port wildcards),
//!   `X-Frame-Options: DENY`, `Cross-Origin-Resource-Policy: same-origin`,
//!   `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`,
//!   `Cache-Control: private, no-store`.
//! - Never loads or proxies untrusted third-party sites inside the privileged Studio shell;
//!   external target web pages run out-of-process via `wingwalk-helper browser`.

use crate::StudioSnapshot;
use crate::error::{Result, StudioError};
use serde::{Deserialize, Serialize};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, broadcast, watch};
use wingwalk_bridge::http::{
    DEFAULT_WRITE_TIMEOUT, HttpRequestHead, PRE_AUTH_MAX_BODY_BYTES, linger_close_stream,
    read_bounded_body_with_timeout, read_request_head_with_timeout, validate_loopback_host_header,
};
use wingwalk_gpu::{GpuContext, NV12_COMPOSITOR_WGSL, RGBA_COMPOSITOR_WGSL};
use wingwalk_media::{FrameSlot, SurfaceTelemetry};
use wingwalk_protocol::{PROTOCOL_HEADER, PROTOCOL_VERSION, validate_loopback_origin};

/// Strict baseline CSP header (`connect-src 'self'`, zero port wildcards) enforced on auth pages
/// and shell hosts without a configured bridge origin.
pub const STUDIO_STRICT_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'";

/// Only an approved embedding origin may frame a widget. Never expose the full
/// project allowlist in a response or grant widget parents bridge API access.
const WIDGET_FRAME_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'";

fn widget_csp(referer: Option<&str>, allowed: impl FnOnce(&str) -> bool) -> String {
    // The host shim requests an origin-only Referer. It selects a candidate,
    // while the browser enforces frame-ancestors on the actual parent chain.
    let parent = referer
        .and_then(|value| wingwalk_protocol::validate_web_origin(value).ok())
        .filter(|origin| allowed(origin));
    format!(
        "{WIDGET_FRAME_CSP}; frame-ancestors {}",
        parent.as_deref().unwrap_or("'none'")
    )
}

const MAX_STATIC_ASSET_BYTES: u64 = 16 * 1024 * 1024;
const MAX_SHELL_CONNECTIONS: usize = 128;
const MAX_PROXY_RESPONSE_BYTES: usize = 256 * 1024;
const SHELL_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(5);
const AUTH_PROXY_TIMEOUT: Duration = Duration::from_secs(10);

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

/// Built-in zero-inline-script fallback `/widget-frame.html` served when `widget_root` has no
/// bundled HTML page (references external `/tokens.css` only, compliant with `WW-SEC-020`).
const FALLBACK_WIDGET_FRAME_HTML: &[u8] = br#"<!doctype html><html lang="en"><head><meta charset="utf-8" /><meta name="viewport" content="width=device-width, initial-scale=1" /><title>Wingwalk Assistant</title><link rel="stylesheet" href="/tokens.css" /></head><body><main id="ww-widget-root" role="region" aria-label="Wingwalk Assistant">Widget unavailable. Install the bundled widget assets.</main></body></html>"#;

/// Builds a strict CSP header pinning `connect-src` strictly to `'self'` and an optional exact
/// validated loopback `bridge_url` (zero port wildcards).
#[must_use]
pub fn studio_csp_for_bridge(bridge_url: Option<&str>) -> String {
    let connect_src = match bridge_url.and_then(|u| validate_loopback_origin(u).ok()) {
        Some(pinned) => format!("'self' {pinned}"),
        None => "'self'".to_owned(),
    };
    format!(
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; connect-src {connect_src}; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
    )
}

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
    #[serde(default)]
    pub bridge_id: String,
    #[serde(default)]
    pub enrollment_required: bool,
    #[serde(default)]
    pub enrollment_ready: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enrollment_file: Option<String>,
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
            bridge_id: String::new(),
            enrollment_required: false,
            enrollment_ready: false,
            enrollment_file: None,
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
    /// Optional directory containing bundled `web/apps/widget` assets for `/widget-frame.html` and `/widget/*`.
    pub widget_root: Option<PathBuf>,
}

type RuntimeRefresh = Box<dyn Fn(&mut StudioRuntimeConfig) + Send + Sync>;

struct ShellState {
    studio_root: PathBuf,
    auth_root: Option<PathBuf>,
    widget_root: Option<PathBuf>,
    runtime_config: Option<StudioRuntimeConfig>,
    refresh: Option<RuntimeRefresh>,
    snapshots: Option<watch::Receiver<StudioSnapshot>>,
    bridge_proxy_target: Option<(SocketAddr, String)>,
    shell_localhost_origin: String,
    studio_csp: String,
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
        Self::start_with_refresh(listener, cfg, runtime_config, frame_slot, None).await
    }

    /// Serve the current project and enrollment metadata on every reload.
    /// The bridge destination, origin and CSP remain pinned for the launch.
    pub async fn start_with_refresh(
        listener: TcpListener,
        cfg: StudioShellConfig,
        runtime_config: Option<StudioRuntimeConfig>,
        frame_slot: Arc<FrameSlot>,
        refresh: Option<RuntimeRefresh>,
    ) -> Result<Self> {
        Self::start_with_project(listener, cfg, runtime_config, frame_slot, refresh, None).await
    }

    /// Read widget embedding policy from the active profile on every request.
    pub async fn start_with_project(
        listener: TcpListener,
        cfg: StudioShellConfig,
        runtime_config: Option<StudioRuntimeConfig>,
        frame_slot: Arc<FrameSlot>,
        refresh: Option<RuntimeRefresh>,
        snapshots: Option<watch::Receiver<StudioSnapshot>>,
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
        let canon_widget = match cfg.widget_root {
            Some(ref p) if p.is_dir() => Some(fs::canonicalize(p)?),
            _ => None,
        };
        let bridge_url_opt = runtime_config
            .as_ref()
            .map(|c| c.bridge_url.as_str())
            .filter(|s| !s.trim().is_empty());
        let studio_csp = studio_csp_for_bridge(bridge_url_opt);
        let bridge_proxy_target = bridge_url_opt.and_then(parse_loopback_http_target);
        let shell_localhost_origin = format!("http://localhost:{}", addr.port());

        let (shutdown_tx, mut shutdown_rx) = broadcast::channel(4);
        let viewport = ViewportBindingSpec::initialize(frame_slot);
        let conn_permits = Arc::new(Semaphore::new(MAX_SHELL_CONNECTIONS));

        let state = Arc::new(ShellState {
            studio_root: canon_studio,
            auth_root: canon_auth,
            widget_root: canon_widget,
            runtime_config,
            refresh,
            snapshots,
            bridge_proxy_target,
            shell_localhost_origin,
            studio_csp,
        });
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown_rx.recv() => break,
                    res = listener.accept() => {
                        match res {
                            Ok((stream, _peer)) => {
                                let Ok(permit) = conn_permits.clone().try_acquire_owned() else {
                                    drop(stream);
                                    continue;
                                };
                                let st = Arc::clone(&state);
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    let _ = serve_asset_connection(stream, &st).await;
                                });
                            }
                            Err(e) => {
                                eprintln!("wingwalk-studio shell: transient accept error: {e}");
                                tokio::select! {
                                    _ = shutdown_rx.recv() => break,
                                    _ = tokio::time::sleep(Duration::from_millis(25)) => {}
                                }
                            }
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

    /// Bound IP-literal origin URL (`http://127.0.0.1:<port>` or `http://[::1]:<port>`).
    #[must_use]
    pub fn bound_origin_url(&self) -> String {
        match self.addr.ip() {
            IpAddr::V4(v4) => format!("http://{v4}:{}", self.addr.port()),
            IpAddr::V6(v6) => format!("http://[{v6}]:{}", self.addr.port()),
        }
    }

    /// Canonical localhost origin URL (`http://localhost:<port>`) matching WebAuthn `rpId = "localhost"`.
    #[must_use]
    pub fn origin_url(&self) -> String {
        format!("http://localhost:{}", self.addr.port())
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

fn parse_loopback_http_target(raw: &str) -> Option<(SocketAddr, String)> {
    let valid = validate_loopback_origin(raw).ok()?;
    let rest = valid.strip_prefix("http://")?;
    if let Some(after_bracket) = rest.strip_prefix('[') {
        let (v6_str, port_part) = after_bracket.split_once("]:")?;
        let ip: IpAddr = v6_str.parse().ok()?;
        let port: u16 = port_part.parse().ok()?;
        if !ip.is_loopback() {
            return None;
        }
        let addr = SocketAddr::new(ip, port);
        return Some((addr, format!("{addr}")));
    }
    let (host, port_str) = rest.rsplit_once(':')?;
    let port: u16 = port_str.parse().ok()?;
    match host {
        "127.0.0.1" => Some((
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
            format!("127.0.0.1:{port}"),
        )),
        "localhost" => Some((
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
            format!("localhost:{port}"),
        )),
        _ => None,
    }
}

async fn serve_asset_connection(stream: TcpStream, state: &ShellState) -> std::io::Result<()> {
    serve_asset_connection_with_timeout(stream, state, SHELL_HEADER_READ_TIMEOUT).await
}

async fn serve_asset_connection_with_timeout(
    mut stream: TcpStream,
    state: &ShellState,
    header_timeout: Duration,
) -> std::io::Result<()> {
    let mut reader = BufReader::new(&mut stream);
    let head = match read_request_head_with_timeout(&mut reader, header_timeout).await {
        Ok(Some(h)) => h,
        Ok(None) => return Ok(()),
        Err(e) => {
            let (code, reason) = e.http_status();
            let _ = write_shell_response(
                reader.get_mut(),
                code,
                reason,
                "text/plain; charset=utf-8",
                reason.as_bytes(),
                false,
                STUDIO_STRICT_CSP,
                true,
            )
            .await;
            linger_close_stream(&mut reader).await;
            return Ok(());
        }
    };

    if validate_loopback_host_header(&head).is_err() {
        let _ = write_shell_response(
            reader.get_mut(),
            403,
            "Forbidden",
            "text/plain; charset=utf-8",
            b"Forbidden Host",
            head.method == "HEAD",
            STUDIO_STRICT_CSP,
            true,
        )
        .await;
        linger_close_stream(&mut reader).await;
        return Ok(());
    }

    let path_only = head.path.as_str();

    // Reverse-proxy exact `/api/auth/{challenge,challenge-info,verify,result,enroll/challenge,enroll/verify,logout}` to BridgeServer so
    // `/auth` works strictly under `CSP connect-src 'self'`.
    if matches!(
        path_only,
        "/api/auth/challenge-info"
            | "/api/auth/verify"
            | "/api/auth/enroll/verify"
            | "/api/auth/challenge"
            | "/api/auth/result"
            | "/api/auth/enroll/challenge"
            | "/api/auth/logout"
    ) {
        return proxy_auth_request(&mut reader, &head, state).await;
    }

    let is_head = head.method == "HEAD";
    let out = reader.get_mut();
    if head.method != "GET" && !is_head {
        return write_shell_response(
            out,
            405,
            "Method Not Allowed",
            "text/plain; charset=utf-8",
            b"Method Not Allowed",
            false,
            STUDIO_STRICT_CSP,
            true,
        )
        .await;
    }

    if path_only == "/studio-config.json" {
        return match state.runtime_config.clone() {
            Some(mut config) => {
                if let Some(refresh) = &state.refresh {
                    refresh(&mut config);
                }
                let bytes = serde_json::to_vec(&config).map_err(std::io::Error::other)?;
                write_shell_response(
                    out,
                    200,
                    "OK",
                    "application/json; charset=utf-8",
                    &bytes,
                    is_head,
                    &state.studio_csp,
                    true,
                )
                .await
            }
            None => {
                write_shell_response(
                    out,
                    404,
                    "Not Found",
                    "application/json; charset=utf-8",
                    br#"{"error":"studio-config not configured"}"#,
                    is_head,
                    &state.studio_csp,
                    true,
                )
                .await
            }
        };
    }

    if path_only == "/favicon.svg" || path_only == "/favicon.ico" {
        let rel = path_only.trim_start_matches('/').to_owned();
        if let Some((mime, bytes)) = read_confined_asset_async(state.studio_root.clone(), rel).await
        {
            return write_shell_response(
                out,
                200,
                "OK",
                mime,
                &bytes,
                is_head,
                &state.studio_csp,
                true,
            )
            .await;
        }
        let (mime, fallback) = if path_only == "/favicon.svg" {
            ("image/svg+xml", FALLBACK_FAVICON_SVG)
        } else {
            ("image/x-icon", FALLBACK_FAVICON_ICO)
        };
        return write_shell_response(
            out,
            200,
            "OK",
            mime,
            fallback,
            is_head,
            &state.studio_csp,
            true,
        )
        .await;
    }

    if path_only.contains("..")
        || path_only.contains('\\')
        || path_only.contains("%2e")
        || path_only.contains("%2E")
        || path_only.contains("%5c")
        || path_only.contains("%5C")
    {
        return write_shell_response(
            out,
            403,
            "Forbidden",
            "text/plain; charset=utf-8",
            b"Path traversal blocked",
            is_head,
            STUDIO_STRICT_CSP,
            true,
        )
        .await;
    }

    // Sandboxed widget iframe route (`/widget-frame.html` and `/widget/*`).
    if path_only == "/widget-frame.html" || path_only.starts_with("/widget/") {
        let csp = widget_csp(head.header("referer"), |origin| {
            state.snapshots.as_ref().is_some_and(|rx| {
                rx.has_changed().is_ok() && rx.borrow().widget_origins.contains(origin)
            })
        });
        let rel = if path_only == "/widget-frame.html" {
            "widget-frame.html".to_owned()
        } else {
            let sub = path_only
                .strip_prefix("/widget/")
                .unwrap_or("")
                .trim_start_matches('/');
            if sub.is_empty() {
                "widget-frame.html".to_owned()
            } else {
                sub.to_owned()
            }
        };
        if let Some(ref wr) = state.widget_root
            && let Some((mime, bytes)) = read_confined_asset_async(wr.clone(), rel.clone()).await
        {
            return write_shell_response(out, 200, "OK", mime, &bytes, is_head, &csp, false).await;
        }
        if path_only == "/widget-frame.html" {
            return write_shell_response(
                out,
                200,
                "OK",
                "text/html; charset=utf-8",
                FALLBACK_WIDGET_FRAME_HTML,
                is_head,
                &csp,
                false,
            )
            .await;
        }
        return write_shell_response(
            out,
            404,
            "Not Found",
            "text/plain; charset=utf-8",
            b"Not Found",
            is_head,
            &csp,
            false,
        )
        .await;
    }

    // `/auth` and `/auth/*` (strict `connect-src 'self'` CSP, zero external origins).
    if path_only == "/auth" || path_only.starts_with("/auth/") {
        let Some(ref ar) = state.auth_root else {
            return write_shell_response(
                out,
                404,
                "Not Found",
                "text/plain; charset=utf-8",
                b"Auth page not configured",
                is_head,
                STUDIO_STRICT_CSP,
                true,
            )
            .await;
        };
        let sub = path_only
            .strip_prefix("/auth")
            .unwrap_or("")
            .trim_start_matches('/');
        let rel = if sub.is_empty() {
            "index.html".to_owned()
        } else {
            sub.to_owned()
        };
        if let Some((mime, bytes)) = read_confined_asset_async(ar.clone(), rel.clone()).await {
            return write_shell_response(
                out,
                200,
                "OK",
                mime,
                &bytes,
                is_head,
                STUDIO_STRICT_CSP,
                true,
            )
            .await;
        }
        // Fallback shared assets for `/auth/tokens.css` and `/auth/favicon.svg`.
        if rel == "tokens.css"
            && let Some((mime, bytes)) =
                read_confined_asset_async(state.studio_root.clone(), "tokens.css".to_owned()).await
        {
            return write_shell_response(
                out,
                200,
                "OK",
                mime,
                &bytes,
                is_head,
                STUDIO_STRICT_CSP,
                true,
            )
            .await;
        }
        if rel == "favicon.svg" {
            if let Some((mime, bytes)) =
                read_confined_asset_async(state.studio_root.clone(), "favicon.svg".to_owned()).await
            {
                return write_shell_response(
                    out,
                    200,
                    "OK",
                    mime,
                    &bytes,
                    is_head,
                    STUDIO_STRICT_CSP,
                    true,
                )
                .await;
            }
            return write_shell_response(
                out,
                200,
                "OK",
                "image/svg+xml",
                FALLBACK_FAVICON_SVG,
                is_head,
                STUDIO_STRICT_CSP,
                true,
            )
            .await;
        }
        return write_shell_response(
            out,
            404,
            "Not Found",
            "text/plain; charset=utf-8",
            b"Not Found",
            is_head,
            STUDIO_STRICT_CSP,
            true,
        )
        .await;
    }

    let trimmed = path_only.trim_start_matches('/');
    let rel = if trimmed.is_empty() {
        "index.html".to_owned()
    } else {
        trimmed.to_owned()
    };

    match read_confined_asset_status_async(state.studio_root.clone(), rel).await {
        AssetReadOutcome::Ok { mime, bytes } => {
            write_shell_response(
                out,
                200,
                "OK",
                mime,
                &bytes,
                is_head,
                &state.studio_csp,
                true,
            )
            .await
        }
        AssetReadOutcome::Forbidden => {
            write_shell_response(
                out,
                403,
                "Forbidden",
                "text/plain; charset=utf-8",
                b"Forbidden Asset",
                is_head,
                &state.studio_csp,
                true,
            )
            .await
        }
        AssetReadOutcome::NotFound => {
            write_shell_response(
                out,
                404,
                "Not Found",
                "text/plain; charset=utf-8",
                b"Not Found",
                is_head,
                &state.studio_csp,
                true,
            )
            .await
        }
        AssetReadOutcome::IoError => {
            write_shell_response(
                out,
                500,
                "Internal Server Error",
                "text/plain; charset=utf-8",
                b"Read failed",
                is_head,
                &state.studio_csp,
                true,
            )
            .await
        }
    }
}

async fn proxy_auth_request(
    reader: &mut BufReader<&mut TcpStream>,
    head: &HttpRequestHead,
    state: &ShellState,
) -> std::io::Result<()> {
    if head
        .header("origin")
        .is_some_and(|o| o != state.shell_localhost_origin)
    {
        return write_shell_response(
            reader.get_mut(),
            403,
            "Forbidden",
            "application/json",
            br#"{"error":"wrong ceremony origin"}"#,
            false,
            STUDIO_STRICT_CSP,
            true,
        )
        .await;
    }
    let expected_method = if head.path == "/api/auth/challenge-info" {
        "GET"
    } else {
        "POST"
    };
    if head.method != expected_method {
        let _ = write_shell_response(
            reader.get_mut(),
            405,
            "Method Not Allowed",
            "application/json; charset=utf-8",
            br#"{"error":"method not allowed on auth proxy route"}"#,
            false,
            STUDIO_STRICT_CSP,
            true,
        )
        .await;
        linger_close_stream(reader).await;
        return Ok(());
    }

    let Some((bridge_addr, ref bridge_host)) = state.bridge_proxy_target else {
        let _ = write_shell_response(
            reader.get_mut(),
            502,
            "Bad Gateway",
            "application/json; charset=utf-8",
            br#"{"error":"bridge upstream not configured"}"#,
            false,
            STUDIO_STRICT_CSP,
            true,
        )
        .await;
        return Ok(());
    };

    let body = if expected_method == "POST" {
        match read_bounded_body_with_timeout(
            reader,
            head,
            PRE_AUTH_MAX_BODY_BYTES,
            AUTH_PROXY_TIMEOUT,
        )
        .await
        {
            Ok(b) => b,
            Err(e) => {
                let (code, reason) = e.http_status();
                let payload = format!(r#"{{"error":"{}"}}"#, e.to_string().replace('"', "'"));
                let _ = write_shell_response(
                    reader.get_mut(),
                    code,
                    reason,
                    "application/json; charset=utf-8",
                    payload.as_bytes(),
                    false,
                    STUDIO_STRICT_CSP,
                    true,
                )
                .await;
                linger_close_stream(reader).await;
                return Ok(());
            }
        }
    } else {
        Vec::new()
    };

    let mut req_head = format!(
        "{} {} HTTP/1.1\r\n\
         Host: {bridge_host}\r\n\
         Origin: {}\r\n\
         {PROTOCOL_HEADER}: {PROTOCOL_VERSION}\r\n\
         Connection: close\r\n",
        head.method, head.raw_target, state.shell_localhost_origin
    );
    if expected_method == "POST" {
        req_head.push_str("Content-Type: application/json\r\n");
        req_head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    if let Some(auth_hdr) = head.header("authorization")
        && !auth_hdr.contains('\r')
        && !auth_hdr.contains('\n')
    {
        req_head.push_str(&format!("Authorization: {auth_hdr}\r\n"));
    }
    if let Some(site) = head.header("x-wingwalk-site")
        && !site.bytes().any(|b| b.is_ascii_control())
    {
        req_head.push_str(&format!("X-Wingwalk-Site: {site}\r\n"));
    }
    if let Some(boot_hdr) = head.header("x-wingwalk-bootstrap-token")
        && !boot_hdr.contains('\r')
        && !boot_hdr.contains('\n')
    {
        req_head.push_str(&format!("X-Wingwalk-Bootstrap-Token: {boot_hdr}\r\n"));
    }
    req_head.push_str("\r\n");

    // The result endpoint intentionally holds a pending challenge for up
    // to 15 seconds. Leave room for the 202 response to reach the client.
    let deadline = if head.path == "/api/auth/result" {
        Duration::from_secs(20)
    } else {
        AUTH_PROXY_TIMEOUT
    };
    let upstream_res = tokio::time::timeout(deadline, async {
        let mut upstream = TcpStream::connect(bridge_addr).await?;
        upstream.write_all(req_head.as_bytes()).await?;
        if !body.is_empty() {
            upstream.write_all(&body).await?;
        }
        upstream.flush().await?;

        let mut raw = Vec::new();
        let mut limited = upstream.take((MAX_PROXY_RESPONSE_BYTES + 1) as u64);
        limited.read_to_end(&mut raw).await?;
        Ok::<Vec<u8>, std::io::Error>(raw)
    })
    .await;

    let raw = match upstream_res {
        Ok(Ok(bytes)) if bytes.len() <= MAX_PROXY_RESPONSE_BYTES => bytes,
        _ => {
            return write_shell_response(
                reader.get_mut(),
                502,
                "Bad Gateway",
                "application/json; charset=utf-8",
                br#"{"error":"upstream bridge auth proxy failed"}"#,
                false,
                STUDIO_STRICT_CSP,
                true,
            )
            .await;
        }
    };

    let Some(split_pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return write_shell_response(
            reader.get_mut(),
            502,
            "Bad Gateway",
            "application/json; charset=utf-8",
            br#"{"error":"malformed upstream bridge response"}"#,
            false,
            STUDIO_STRICT_CSP,
            true,
        )
        .await;
    };
    let hdr_text = String::from_utf8_lossy(&raw[..split_pos]);
    let status_line = hdr_text.lines().next().unwrap_or("");
    let code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(502);
    let reason = status_reason(code);
    let resp_body = &raw[split_pos + 4..];

    write_shell_response(
        reader.get_mut(),
        code,
        reason,
        "application/json; charset=utf-8",
        resp_body,
        false,
        STUDIO_STRICT_CSP,
        true,
    )
    .await
}

const fn status_reason(code: u16) -> &'static str {
    match code {
        200 => "OK",
        202 => "Accepted",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        410 => "Gone",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Response",
    }
}

enum AssetReadOutcome {
    Ok { mime: &'static str, bytes: Vec<u8> },
    NotFound,
    Forbidden,
    IoError,
}

async fn read_confined_asset_async(root: PathBuf, rel: String) -> Option<(&'static str, Vec<u8>)> {
    match read_confined_asset_status_async(root, rel).await {
        AssetReadOutcome::Ok { mime, bytes } => Some((mime, bytes)),
        _ => None,
    }
}

async fn read_confined_asset_status_async(root: PathBuf, rel: String) -> AssetReadOutcome {
    tokio::task::spawn_blocking(move || {
        let Some(resolved) = resolve_confined_asset(&root, Path::new(&rel)) else {
            return AssetReadOutcome::NotFound;
        };
        let Ok(meta) = fs::symlink_metadata(&resolved) else {
            return AssetReadOutcome::NotFound;
        };
        if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_STATIC_ASSET_BYTES {
            return AssetReadOutcome::Forbidden;
        }
        match fs::read(&resolved) {
            Ok(bytes) => AssetReadOutcome::Ok {
                mime: content_type_for_path(&resolved),
                bytes,
            },
            Err(_) => AssetReadOutcome::IoError,
        }
    })
    .await
    .unwrap_or(AssetReadOutcome::IoError)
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

#[allow(clippy::too_many_arguments)]
async fn write_shell_response(
    stream: &mut TcpStream,
    code: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
    is_head: bool,
    csp: &str,
    same_origin_isolation: bool,
) -> std::io::Result<()> {
    // RFC 9110 §9.3.2: HEAD reports the exact representation Content-Length without sending body.
    let mut head = format!(
        "HTTP/1.1 {code} {reason}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Content-Security-Policy: {csp}\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Referrer-Policy: no-referrer\r\n\
         Cache-Control: private, no-store\r\n",
        body.len()
    );
    if same_origin_isolation {
        head.push_str(
            "X-Frame-Options: DENY\r\n\
             Cross-Origin-Resource-Policy: same-origin\r\n",
        );
    } else {
        head.push_str("Cross-Origin-Resource-Policy: cross-origin\r\n");
    }
    head.push_str("Connection: close\r\n\r\n");

    match tokio::time::timeout(DEFAULT_WRITE_TIMEOUT, async {
        stream.write_all(head.as_bytes()).await?;
        if !is_head && !body.is_empty() {
            stream.write_all(body).await?;
        }
        stream.flush().await
    })
    .await
    {
        Ok(res) => res,
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "shell response write timed out",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[test]
    fn widget_framing_is_scoped_to_a_single_validated_parent() {
        let allowed = |origin: &str| origin == "http://localhost:4321";
        assert!(
            widget_csp(Some("http://localhost:4321/"), allowed)
                .ends_with("frame-ancestors http://localhost:4321")
        );
        for value in [
            None,
            Some("http://localhost:4322/"),
            Some("https://localhost:4321/"),
        ] {
            assert!(widget_csp(value, allowed).ends_with("frame-ancestors 'none'"));
        }
        assert!(
            widget_csp(Some("https://example.org; frame-ancestors *"), |_| true)
                .ends_with("frame-ancestors 'none'")
        );
    }

    #[tokio::test]
    async fn stalled_header_connection_returns_408_and_blocks_host_bypass_and_oversized_line() {
        let tmp = std::env::temp_dir().join(format!(
            "ww-shell-timeout-{}",
            wingwalk_core::crypto::random_hex(6)
        ));
        fs::create_dir_all(&tmp).unwrap();
        fs::write(tmp.join("index.html"), b"<!doctype html><h1>OK</h1>").unwrap();
        let state = Arc::new(ShellState {
            studio_root: fs::canonicalize(&tmp).unwrap(),
            auth_root: None,
            widget_root: None,
            runtime_config: None,
            refresh: None,
            snapshots: None,
            bridge_proxy_target: None,
            shell_localhost_origin: "http://localhost:1".into(),
            studio_csp: STUDIO_STRICT_CSP.to_owned(),
        });

        let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();

        // 1. Stalled header -> 408 Request Timeout.
        let st1 = Arc::clone(&state);
        let server_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let _ =
                serve_asset_connection_with_timeout(stream, &st1, Duration::from_millis(80)).await;
            // 2. Host: [::1].evil.com -> 403 Forbidden.
            let (s2, _) = listener.accept().await.unwrap();
            let _ = serve_asset_connection_with_timeout(s2, &st1, Duration::from_secs(2)).await;
            // 3. 35 dummy headers followed by Host: evil.com -> 403 Forbidden (no 32-header bypass!).
            let (s3, _) = listener.accept().await.unwrap();
            let _ = serve_asset_connection_with_timeout(s3, &st1, Duration::from_secs(2)).await;
            // 4. HEAD / returns true Content-Length (26) with empty body.
            let (s4, _) = listener.accept().await.unwrap();
            let _ = serve_asset_connection_with_timeout(s4, &st1, Duration::from_secs(2)).await;
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1")
            .await
            .unwrap();
        let mut resp = Vec::new();
        let _ = client.read_to_end(&mut resp).await;
        let text = String::from_utf8_lossy(&resp);
        assert!(
            text.starts_with("HTTP/1.1 408 Request Timeout\r\n"),
            "expected 408 Request Timeout, got: {text:?}"
        );

        let mut c2 = TcpStream::connect(addr).await.unwrap();
        c2.write_all(b"GET / HTTP/1.1\r\nHost: [::1].evil.com\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut r2 = Vec::new();
        let _ = c2.read_to_end(&mut r2).await;
        assert!(String::from_utf8_lossy(&r2).starts_with("HTTP/1.1 403 Forbidden\r\n"));

        let mut c3 = TcpStream::connect(addr).await.unwrap();
        let mut req3 = String::from("GET / HTTP/1.1\r\n");
        for i in 0..35 {
            req3.push_str(&format!("X-Pad-{i}: v\r\n"));
        }
        req3.push_str("Host: evil.com\r\nConnection: close\r\n\r\n");
        c3.write_all(req3.as_bytes()).await.unwrap();
        let mut r3 = Vec::new();
        let _ = c3.read_to_end(&mut r3).await;
        assert!(String::from_utf8_lossy(&r3).starts_with("HTTP/1.1 403 Forbidden\r\n"));

        let mut c4 = TcpStream::connect(addr).await.unwrap();
        c4.write_all(b"HEAD / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut r4 = Vec::new();
        let _ = c4.read_to_end(&mut r4).await;
        let t4 = String::from_utf8_lossy(&r4);
        let (hdr4, body4) = t4.split_once("\r\n\r\n").unwrap();
        assert!(hdr4.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(hdr4.contains("Content-Length: 26\r\n"), "hdr4={hdr4}");
        assert!(hdr4.contains("Cross-Origin-Resource-Policy: same-origin"));
        assert!(body4.is_empty());

        let _ = server_task.await;
        let _ = fs::remove_dir_all(&tmp);
    }
}
