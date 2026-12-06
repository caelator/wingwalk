#![forbid(unsafe_code)]

//! Protocol v2 localhost HTTP/SSE bridge server (`BridgeServer`).
//!
//! Security guarantees:
//! - Binds strictly to loopback (`127.0.0.1` or `::1`).
//! - Enforces `Host` DNS-rebinding check (`127.0.0.1`/`localhost`/`[::1]`) and explicit
//!   allowlisted `Origin` CORS checks (never `*`).
//! - Separate `tokio::sync::Semaphore` permit pools for regular API requests (`api_permits`) vs
//!   long-lived SSE streams (`sse_permits`) so SSE connections can NEVER starve regular API calls.
//! - Two-stage body limits: `PRE_AUTH_MAX_BODY_BYTES` (16 KiB) BEFORE auth; `AUTH_JSON_MAX_BODY_BYTES`
//!   (2 MiB) for authenticated JSON; `AUTH_MEDIA_MAX_BODY_BYTES` (16 MiB) for authenticated binary
//!   `POST /api/media/upload` with magic-byte verification.
//! - HKDF-SHA256 + HMAC-SHA256 `/api/handshake` proving bridge identity before bearer transmission.
//! - `POST /api/auth/result` ONLY (`GET` returns `405 Method Not Allowed`), binding caller origin +
//!   PKCE `resultVerifier` (supporting both RFC 7636 S256 base64url and 64-char hex challenges).
//! - Push `tokio::sync::broadcast` SSE `/api/events` (zero 250ms polling) with instant disconnect
//!   within `<= 1s` on session logout or expiry via `is_session_active()` + revocation broadcast.

use crate::error::{BridgeError, Result};
use crate::http::{
    AUTH_JSON_MAX_BODY_BYTES, AUTH_MEDIA_MAX_BODY_BYTES, DEFAULT_REQUEST_BODY_TIMEOUT,
    DEFAULT_REQUEST_HEAD_TIMEOUT, HttpRequestHead, PRE_AUTH_MAX_BODY_BYTES,
    percent_decode_path_segment, read_bounded_body_with_timeout, read_request_head_with_timeout,
    validate_loopback_host_header, validate_media_magic, write_json_response, write_raw_response,
    write_sse_headers,
};
use crate::service::{BridgeEvent, BridgeService, RequestContext};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, Semaphore, broadcast};
use wingwalk_auth::{
    ActionIntent, ChallengeIssueRequest, GateApprovalReceipt, WebAuthnManager, decode_b64_any,
};
use wingwalk_core::config::WebAuthnMode;
use wingwalk_core::crypto::{SecretBytes, ct_eq, hkdf_sha256, hmac_sha256_hex, random_hex, to_hex};
use wingwalk_protocol::{
    AuthChallengeInfo, PROTOCOL_HEADER, PROTOCOL_VERSION, RiskTier, validate_loopback_origin,
};

const MAX_LONG_POLL_WAIT_MS: u64 = 15_000;
const CHUNK_UPLOAD_MAX_PARTS: usize = 64;

/// Configuration for [`BridgeServer`].
#[derive(Clone, Debug)]
pub struct BridgeServerConfig {
    /// Loopback bind address (`127.0.0.1:0` recommended for ephemeral port).
    pub bind_addr: SocketAddr,
    /// Shared bridge bearer secret (used when `WebAuthnMode::Off` or for `/api/handshake` proof).
    pub bridge_token: SecretBytes,
    /// Explicitly allowlisted browser origins (e.g. `http://localhost:3000`).
    pub allow_origins: Vec<String>,
    /// Allowlisted Chromium extension IDs (`chrome-extension://<id>`).
    pub extension_ids: Vec<String>,
    /// Enables workspace-mutating routes (`/api/repair`, `/api/repair/approve`, `/api/deploy`, `/api/revert`).
    pub allow_mutations: bool,
    /// Maximum concurrent regular API requests (independent of SSE).
    pub max_api_concurrency: usize,
    /// Maximum concurrent SSE streams (independent of regular API).
    pub max_sse_concurrency: usize,
    /// Maximum interval (ms) between non-refreshing session expiry checks on open SSE streams.
    pub sse_liveness_check_ms: u64,
    /// Per-request deadline for receiving the full HTTP request line + headers (mitigates header slowloris).
    pub request_head_timeout: Duration,
    /// Per-request deadline for receiving the full HTTP request body (mitigates body slowloris).
    pub request_body_timeout: Duration,
    /// Optional explicit bridge identifier returned by `/api/handshake`.
    pub bridge_id: String,
}

impl Default for BridgeServerConfig {
    fn default() -> Self {
        Self {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            bridge_token: SecretBytes::new(format!("wwb-{}", random_hex(32)).into_bytes()),
            allow_origins: Vec::new(),
            extension_ids: Vec::new(),
            allow_mutations: false,
            max_api_concurrency: 32,
            max_sse_concurrency: 16,
            sse_liveness_check_ms: 200,
            request_head_timeout: DEFAULT_REQUEST_HEAD_TIMEOUT,
            request_body_timeout: DEFAULT_REQUEST_BODY_TIMEOUT,
            bridge_id: format!("bridge-{}", random_hex(8)),
        }
    }
}

struct ChunkUploadBuffer {
    mime_type: String,
    filename: Option<String>,
    total_chunks: usize,
    received: Vec<Option<Vec<u8>>>,
    total_bytes: usize,
}

struct BridgeRuntime {
    cfg: BridgeServerConfig,
    bound_origin: String,
    service: Arc<dyn BridgeService>,
    webauthn: Arc<WebAuthnManager>,
    api_permits: Arc<Semaphore>,
    sse_permits: Arc<Semaphore>,
    event_tx: broadcast::Sender<BridgeEvent>,
    revocation_tx: broadcast::Sender<()>,
    auth_notify: Arc<Notify>,
    challenge_infos: Mutex<HashMap<String, AuthChallengeInfo>>,
    chunk_uploads: Mutex<HashMap<String, ChunkUploadBuffer>>,
    started_at: Instant,
    api_requests_total: AtomicU64,
    errors_total: AtomicU64,
    sse_clients_active: AtomicUsize,
}

struct SseClientGuard<'a> {
    counter: &'a AtomicUsize,
}

impl<'a> SseClientGuard<'a> {
    fn acquire(counter: &'a AtomicUsize) -> Self {
        counter.fetch_add(1, Ordering::Relaxed);
        Self { counter }
    }
}

impl Drop for SseClientGuard<'_> {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Running handle to a bound Protocol v2 [`BridgeServer`].
pub struct BridgeServer {
    addr: SocketAddr,
    runtime: Arc<BridgeRuntime>,
    shutdown_tx: broadcast::Sender<()>,
    task: tokio::task::JoinHandle<()>,
}

impl BridgeServer {
    /// Binds to `cfg.bind_addr` (refusing any non-loopback address) and spawns the accept loop.
    pub async fn start(
        cfg: BridgeServerConfig,
        service: Arc<dyn BridgeService>,
        webauthn: Arc<WebAuthnManager>,
    ) -> Result<Self> {
        if !is_loopback_ip(cfg.bind_addr.ip()) {
            return Err(BridgeError::Forbidden(format!(
                "refusing to bind Wingwalk bridge on non-loopback address {}",
                cfg.bind_addr
            )));
        }

        let listener = TcpListener::bind(cfg.bind_addr).await?;
        let addr = listener.local_addr()?;
        let bound_origin = match addr.ip() {
            IpAddr::V4(v4) => format!("http://{v4}:{}", addr.port()),
            IpAddr::V6(v6) => format!("http://[{v6}]:{}", addr.port()),
        };

        let (event_tx, _) = broadcast::channel(256);
        let (revocation_tx, _) = broadcast::channel(64);
        let (shutdown_tx, mut shutdown_rx) = broadcast::channel(4);

        let runtime = Arc::new(BridgeRuntime {
            api_permits: Arc::new(Semaphore::new(cfg.max_api_concurrency.max(1))),
            sse_permits: Arc::new(Semaphore::new(cfg.max_sse_concurrency.max(1))),
            cfg,
            bound_origin,
            service,
            webauthn,
            event_tx,
            revocation_tx,
            auth_notify: Arc::new(Notify::new()),
            challenge_infos: Mutex::new(HashMap::new()),
            chunk_uploads: Mutex::new(HashMap::new()),
            started_at: Instant::now(),
            api_requests_total: AtomicU64::new(0),
            errors_total: AtomicU64::new(0),
            sse_clients_active: AtomicUsize::new(0),
        });

        let accept_rt = runtime.clone();
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown_rx.recv() => break,
                    res = listener.accept() => {
                        match res {
                            Ok((stream, _peer)) => {
                                let rt = accept_rt.clone();
                                tokio::spawn(async move {
                                    let _ = handle_connection(stream, rt).await;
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
            runtime,
            shutdown_tx,
            task,
        })
    }

    /// Actual bound loopback socket address (e.g. `127.0.0.1:54321`).
    #[must_use]
    pub const fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Base HTTP origin of this bridge (`http://127.0.0.1:<port>`).
    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.runtime.bound_origin
    }

    /// Publishes a push event to all matching `/api/events` SSE subscribers.
    pub fn publish_event(&self, event: BridgeEvent) -> usize {
        self.runtime.event_tx.send(event).unwrap_or(0)
    }

    /// Notifies all open SSE streams to immediately re-check session liveness (called on logout).
    pub fn broadcast_revocation(&self) {
        let _ = self.runtime.revocation_tx.send(());
    }

    /// Returns a reference to the server's [`WebAuthnManager`].
    #[must_use]
    pub fn webauthn(&self) -> &Arc<WebAuthnManager> {
        &self.runtime.webauthn
    }

    /// Gracefully shuts down the accept loop.
    pub fn shutdown(self) {
        let _ = self.shutdown_tx.send(());
        self.task.abort();
    }
}

impl Drop for BridgeServer {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(());
        self.task.abort();
    }
}

fn is_loopback_ip(ip: IpAddr) -> bool {
    ip.is_loopback()
}

fn normalize_origin(raw: &str) -> String {
    raw.trim().trim_end_matches('/').to_ascii_lowercase()
}

/// Checks whether a request `Origin` header is explicitly allowlisted (loopback bridge self,
/// configured `allow_origins`, or `chrome-extension://<allowlisted-id>`).
fn check_cors_origin(rt: &BridgeRuntime, head: &HttpRequestHead) -> Result<Option<String>> {
    let Some(raw_origin) = head.header("origin") else {
        return Ok(None);
    };
    let norm = normalize_origin(raw_origin);
    if norm == normalize_origin(&rt.bound_origin) {
        return Ok(Some(raw_origin.trim().to_owned()));
    }
    if rt
        .cfg
        .allow_origins
        .iter()
        .any(|o| normalize_origin(o) == norm)
    {
        return Ok(Some(raw_origin.trim().to_owned()));
    }
    if let Some(ext_id) = norm.strip_prefix("chrome-extension://")
        && rt
            .cfg
            .extension_ids
            .iter()
            .any(|id| id.trim().eq_ignore_ascii_case(ext_id))
    {
        return Ok(Some(raw_origin.trim().to_owned()));
    }
    // Also permit explicit loopback localhost alias matching our own bound port (`http://localhost:<port>`).
    if let Ok(validated) = validate_loopback_origin(raw_origin) {
        let self_port = rt
            .bound_origin
            .rsplit_once(':')
            .map(|(_, p)| p)
            .unwrap_or("");
        if validated == format!("http://localhost:{self_port}")
            || validated == format!("http://127.0.0.1:{self_port}")
        {
            return Ok(Some(raw_origin.trim().to_owned()));
        }
    }

    Err(BridgeError::Forbidden(format!(
        "Origin `{raw_origin}` is not in the bridge allowlist"
    )))
}

/// Computes canonical caller origin (header `Origin` if present, otherwise bridge's own origin).
fn effective_caller_origin(rt: &BridgeRuntime, head: &HttpRequestHead) -> String {
    head.header("origin")
        .map(normalize_origin)
        .unwrap_or_else(|| normalize_origin(&rt.bound_origin))
}

#[derive(Clone, Debug)]
struct AuthIdentity {
    caller_origin: String,
    site: Option<String>,
    key_id: Option<String>,
    token_raw: String,
    is_webauthn_session: bool,
}

/// Extracts optional site scope from `X-Wingwalk-Site` header or `?site=` query parameter.
fn request_site_hint(head: &HttpRequestHead) -> Option<&str> {
    head.header("x-wingwalk-site")
        .or_else(|| head.query.get("site").map(String::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

/// Verifies bearer authentication according to `WebAuthnMode`:
/// - `Strict`: requires a valid origin/site-scoped WebAuthn `EphemeralSession` token.
/// - `GatesOnly`: accepts either a valid WebAuthn `EphemeralSession` OR the static `bridge_token`.
/// - `Off`: accepts the static `bridge_token` (or WebAuthn session if one exists).
fn authenticate_request(
    rt: &BridgeRuntime,
    head: &HttpRequestHead,
    site: Option<&str>,
    refresh_idle: bool,
) -> Result<AuthIdentity> {
    let site = site.or_else(|| request_site_hint(head));
    let caller_origin = effective_caller_origin(rt, head);
    let token = head
        .bearer_token()
        .ok_or_else(|| BridgeError::Unauthorized("missing Authorization: Bearer token".into()))?;

    // Check WebAuthn session first.
    if refresh_idle {
        if let Some(snap) = rt.webauthn.validate_session(token, &caller_origin, site) {
            return Ok(AuthIdentity {
                caller_origin,
                site: snap.site,
                key_id: Some(snap.key_id),
                token_raw: token.to_owned(),
                is_webauthn_session: true,
            });
        }
    } else if rt.webauthn.is_session_active(token, &caller_origin, site) {
        return Ok(AuthIdentity {
            caller_origin,
            site: site.map(str::to_owned),
            key_id: None,
            token_raw: token.to_owned(),
            is_webauthn_session: true,
        });
    }

    // In Strict mode, static bridge token is NOT sufficient for protected endpoints.
    if rt.webauthn.policy().mode == WebAuthnMode::Strict {
        return Err(BridgeError::Unauthorized(
            "WebAuthn Strict mode requires an active hardware-key session".into(),
        ));
    }

    if ct_eq(token.as_bytes(), rt.cfg.bridge_token.expose_secret()) {
        return Ok(AuthIdentity {
            caller_origin,
            site: site.map(str::to_owned),
            key_id: None,
            token_raw: token.to_owned(),
            is_webauthn_session: false,
        });
    }

    Err(BridgeError::Unauthorized(
        "invalid, expired, or wrong-origin bearer token".into(),
    ))
}

/// Normalizes a PKCE `resultChallenge` into a 64-char lowercase hex SHA-256 digest.
/// Accepts BOTH RFC 7636 S256 base64url (32 raw bytes encoded as 43 chars) AND 64-char hex.
fn normalize_pkce_challenge_to_hex(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok(trimmed.to_ascii_lowercase());
    }
    let decoded = decode_b64_any(trimmed).map_err(|_| {
        BridgeError::BadRequest(
            "resultChallenge must be a 64-char hex SHA-256 or RFC 7636 S256 base64url digest"
                .into(),
        )
    })?;
    if decoded.len() != 32 {
        return Err(BridgeError::BadRequest(format!(
            "resultChallenge decoded to {} bytes (expected 32-byte SHA-256)",
            decoded.len()
        )));
    }
    Ok(to_hex(&decoded))
}

fn error_http_status(e: &BridgeError) -> (u16, &'static str) {
    if let BridgeError::Io(io_err) = e
        && io_err.kind() == std::io::ErrorKind::TimedOut
    {
        return (408, "Request Timeout");
    }
    e.http_status()
}

async fn handle_connection(mut stream: TcpStream, rt: Arc<BridgeRuntime>) -> Result<()> {
    let mut reader = BufReader::new(&mut stream);

    // Stage 1: Parse strictly bounded HTTP request head with read timeout BEFORE allocating any body.
    let head = match read_request_head_with_timeout(&mut reader, rt.cfg.request_head_timeout).await
    {
        Ok(Some(h)) => h,
        Ok(None) => return Ok(()),
        Err(e) => {
            let (code, reason) = error_http_status(&e);
            let _ = write_json_response(
                reader.get_mut(),
                code,
                reason,
                None,
                &json!({ "error": e.to_string(), "protocolVersion": PROTOCOL_VERSION }),
            )
            .await;
            let _ = reader.get_mut().shutdown().await;
            return Ok(());
        }
    };

    // Stage 2: DNS-rebinding Host validation + CORS allowlist validation.
    if let Err(e) = validate_loopback_host_header(&head) {
        let (code, reason) = e.http_status();
        let _ = write_json_response(
            reader.get_mut(),
            code,
            reason,
            None,
            &json!({ "error": e.to_string(), "protocolVersion": PROTOCOL_VERSION }),
        )
        .await;
        return Ok(());
    }

    let cors_origin = match check_cors_origin(&rt, &head) {
        Ok(o) => o,
        Err(e) => {
            let (code, reason) = e.http_status();
            let _ = write_json_response(
                reader.get_mut(),
                code,
                reason,
                None,
                &json!({ "error": e.to_string(), "protocolVersion": PROTOCOL_VERSION }),
            )
            .await;
            return Ok(());
        }
    };

    // CORS Preflight.
    if head.method == "OPTIONS" {
        let _ = write_raw_response(
            reader.get_mut(),
            204,
            "No Content",
            "text/plain",
            cors_origin.as_deref(),
            b"",
        )
        .await;
        return Ok(());
    }

    // Separate permit pool for SSE streams vs regular API requests!
    if head.path == "/api/events" {
        let Ok(_sse_permit) = rt.sse_permits.clone().try_acquire_owned() else {
            let _ = write_json_response(
                reader.get_mut(),
                503,
                "Service Unavailable",
                cors_origin.as_deref(),
                &json!({ "error": "SSE stream capacity reached", "protocolVersion": PROTOCOL_VERSION }),
            )
            .await;
            return Ok(());
        };
        return handle_sse_stream(&mut reader, &head, &rt, cors_origin.as_deref()).await;
    }

    let Ok(_api_permit) = rt.api_permits.clone().try_acquire_owned() else {
        let _ = write_json_response(
            reader.get_mut(),
            503,
            "Service Unavailable",
            cors_origin.as_deref(),
            &json!({ "error": "API concurrency capacity reached", "protocolVersion": PROTOCOL_VERSION }),
        )
        .await;
        return Ok(());
    };

    rt.api_requests_total.fetch_add(1, Ordering::Relaxed);

    // Binary image / 204 endpoint for live surface viewport frames.
    if head.path == "/api/surface/frame" {
        handle_surface_frame(reader.get_mut(), &head, &rt, cors_origin.as_deref()).await;
        let _ = reader.get_mut().shutdown().await;
        return Ok(());
    }

    let outcome = dispatch_api(&mut reader, &head, &rt).await;
    match outcome {
        Ok((status, reason, payload)) => {
            if status >= 500 {
                rt.errors_total.fetch_add(1, Ordering::Relaxed);
            }
            let _ = write_json_response(
                reader.get_mut(),
                status,
                reason,
                cors_origin.as_deref(),
                &payload,
            )
            .await;
        }
        Err(e) => {
            let (code, reason) = error_http_status(&e);
            if code >= 500 {
                rt.errors_total.fetch_add(1, Ordering::Relaxed);
            }
            let mut body = json!({
                "error": e.to_string(),
                "protocolVersion": PROTOCOL_VERSION,
            });
            if code == 401 && rt.webauthn.policy().mode == WebAuthnMode::Strict {
                body["webauthnRequired"] = json!(true);
            }
            let _ = write_json_response(
                reader.get_mut(),
                code,
                reason,
                cors_origin.as_deref(),
                &body,
            )
            .await;
        }
    }
    let _ = reader.get_mut().shutdown().await;
    Ok(())
}

async fn handle_surface_frame(
    stream: &mut TcpStream,
    head: &HttpRequestHead,
    rt: &BridgeRuntime,
    cors_origin: Option<&str>,
) {
    if head.method != "GET" {
        let _ = write_json_response(
            stream,
            405,
            "Method Not Allowed",
            cors_origin,
            &json!({ "error": "/api/surface/frame requires GET", "protocolVersion": PROTOCOL_VERSION }),
        )
        .await;
        return;
    }

    let auth = match authenticate_request(rt, head, None, false) {
        Ok(a) => a,
        Err(e) => {
            let (code, reason) = error_http_status(&e);
            let mut body = json!({
                "error": e.to_string(),
                "protocolVersion": PROTOCOL_VERSION,
            });
            if code == 401 && rt.webauthn.policy().mode == WebAuthnMode::Strict {
                body["webauthnRequired"] = json!(true);
            }
            let _ = write_json_response(stream, code, reason, cors_origin, &body).await;
            return;
        }
    };

    let ctx = RequestContext {
        caller_origin: auth.caller_origin,
        site: auth.site,
        key_id: auth.key_id,
        mutations_enabled: rt.cfg.allow_mutations,
    };

    match rt.service.latest_surface_frame(ctx).await {
        Ok(Some(frame)) => {
            let mut resp_head = format!(
                "HTTP/1.1 200 OK\r\n\
                 Content-Type: {}\r\n\
                 Content-Length: {}\r\n\
                 {PROTOCOL_HEADER}: {PROTOCOL_VERSION}\r\n\
                 X-Wingwalk-Frame-Seq: {}\r\n\
                 X-Wingwalk-Frame-Width: {}\r\n\
                 X-Wingwalk-Frame-Height: {}\r\n\
                 Cache-Control: no-store\r\n\
                 X-Content-Type-Options: nosniff\r\n\
                 Referrer-Policy: no-referrer\r\n\
                 Vary: Origin\r\n\
                 Connection: close\r\n",
                frame.mime_type,
                frame.bytes.len(),
                frame.seq,
                frame.width,
                frame.height,
            );
            if let Some(origin) = cors_origin {
                resp_head.push_str(&format!(
                    "Access-Control-Allow-Origin: {origin}\r\n\
                     Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n\
                     Access-Control-Allow-Headers: Authorization, Content-Type, {PROTOCOL_HEADER}, X-Wingwalk-Filename, X-Wingwalk-Site\r\n\
                     Access-Control-Expose-Headers: {PROTOCOL_HEADER}, X-Wingwalk-Frame-Seq, X-Wingwalk-Frame-Width, X-Wingwalk-Frame-Height\r\n"
                ));
            }
            resp_head.push_str("\r\n");
            let _ = stream.write_all(resp_head.as_bytes()).await;
            let _ = stream.write_all(&frame.bytes).await;
            let _ = stream.flush().await;
        }
        Ok(None) => {
            let mut resp_head = format!(
                "HTTP/1.1 204 No Content\r\n\
                 Content-Length: 0\r\n\
                 {PROTOCOL_HEADER}: {PROTOCOL_VERSION}\r\n\
                 Cache-Control: no-store\r\n\
                 X-Content-Type-Options: nosniff\r\n\
                 Referrer-Policy: no-referrer\r\n\
                 Vary: Origin\r\n\
                 Connection: close\r\n"
            );
            if let Some(origin) = cors_origin {
                resp_head.push_str(&format!(
                    "Access-Control-Allow-Origin: {origin}\r\n\
                     Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n\
                     Access-Control-Allow-Headers: Authorization, Content-Type, {PROTOCOL_HEADER}, X-Wingwalk-Filename, X-Wingwalk-Site\r\n\
                     Access-Control-Expose-Headers: {PROTOCOL_HEADER}, X-Wingwalk-Frame-Seq, X-Wingwalk-Frame-Width, X-Wingwalk-Frame-Height\r\n"
                ));
            }
            resp_head.push_str("\r\n");
            let _ = stream.write_all(resp_head.as_bytes()).await;
            let _ = stream.flush().await;
        }
        Err(e) => {
            let (code, reason) = error_http_status(&e);
            if code >= 500 {
                rt.errors_total.fetch_add(1, Ordering::Relaxed);
            }
            let _ = write_json_response(
                stream,
                code,
                reason,
                cors_origin,
                &json!({ "error": e.to_string(), "protocolVersion": PROTOCOL_VERSION }),
            )
            .await;
        }
    }
}

async fn handle_sse_stream(
    reader: &mut BufReader<&mut TcpStream>,
    head: &HttpRequestHead,
    rt: &BridgeRuntime,
    cors_origin: Option<&str>,
) -> Result<()> {
    if head.method != "GET" {
        return write_json_response(
            reader.get_mut(),
            405,
            "Method Not Allowed",
            cors_origin,
            &json!({ "error": "/api/events requires GET", "protocolVersion": PROTOCOL_VERSION }),
        )
        .await;
    }

    let site = head.query.get("site").map(String::as_str);
    let canonical_filter = head.query.get("id").cloned();

    // Authenticate BEFORE upgrading to SSE (do NOT refresh idle timeout on SSE poll/connect).
    let auth = match authenticate_request(rt, head, site, false) {
        Ok(a) => a,
        Err(e) => {
            let (code, reason) = e.http_status();
            return write_json_response(
                reader.get_mut(),
                code,
                reason,
                cors_origin,
                &json!({ "error": e.to_string(), "protocolVersion": PROTOCOL_VERSION }),
            )
            .await;
        }
    };

    let mut event_rx = rt.event_tx.subscribe();
    let mut revoke_rx = rt.revocation_tx.subscribe();
    let _sse_guard = SseClientGuard::acquire(&rt.sse_clients_active);
    let check_period = Duration::from_millis(rt.cfg.sse_liveness_check_ms.clamp(50, 500));
    let mut liveness_tick = tokio::time::interval(check_period);
    liveness_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let stream = reader.get_mut();
    write_sse_headers(stream, cors_origin).await?;
    stream.write_all(b": connected\n\n").await?;
    stream.flush().await?;

    let mut keepalive_counter: u32 = 0;

    loop {
        tokio::select! {
            // 1. Instant logout / revocation wakeup -> close SSE within milliseconds!
            _ = revoke_rx.recv() => {
                if auth.is_webauthn_session
                    && !rt.webauthn.is_session_active(
                        &auth.token_raw,
                        &auth.caller_origin,
                        auth.site.as_deref(),
                    )
                {
                    let _ = stream.write_all(b"event: unauthorized\ndata: {\"reason\":\"session_revoked\"}\n\n").await;
                    let _ = stream.flush().await;
                    break;
                }
            }
            // 2. Push event broadcast (zero 250ms polling!).
            evt = event_rx.recv() => {
                match evt {
                    Ok(ev) => {
                        let matches = match (&canonical_filter, &ev.canonical_id) {
                            (Some(want), Some(got)) => want == got,
                            _ => true,
                        };
                        if matches {
                            let frame = format!("event: {}\ndata: {}\n\n", ev.event_name, ev.data_json);
                            if stream.write_all(frame.as_bytes()).await.is_err()
                                || stream.flush().await.is_err()
                            {
                                break;
                            }
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        let _ = stream.write_all(b"event: resync\ndata: {\"lagged\":true}\n\n").await;
                        let _ = stream.flush().await;
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
            // 3. Periodic non-refreshing session expiry check (guaranteed <= 1s disconnect on TTL/idle expiry).
            _ = liveness_tick.tick() => {
                if auth.is_webauthn_session
                    && !rt.webauthn.is_session_active(
                        &auth.token_raw,
                        &auth.caller_origin,
                        auth.site.as_deref(),
                    )
                {
                    let _ = stream.write_all(b"event: unauthorized\ndata: {\"reason\":\"session_expired\"}\n\n").await;
                    let _ = stream.flush().await;
                    break;
                }
                keepalive_counter = keepalive_counter.wrapping_add(1);
                if keepalive_counter.is_multiple_of(50)
                    && (stream.write_all(b": keep-alive\n\n").await.is_err()
                        || stream.flush().await.is_err())
                {
                    break;
                }
            }
        }
    }
    Ok(())
}

async fn read_json_body(
    reader: &mut BufReader<&mut TcpStream>,
    head: &HttpRequestHead,
    max_bytes: usize,
    timeout: Duration,
) -> Result<Value> {
    let raw = read_bounded_body_with_timeout(reader, head, max_bytes, timeout).await?;
    if raw.is_empty() {
        return Ok(json!({}));
    }
    serde_json::from_slice(&raw)
        .map_err(|e| BridgeError::BadRequest(format!("invalid JSON body: {e}")))
}

fn require_post(head: &HttpRequestHead) -> Result<()> {
    if head.method != "POST" {
        return Err(BridgeError::MethodNotAllowed(format!(
            "{} requires POST",
            head.path
        )));
    }
    Ok(())
}

fn require_mutations(rt: &BridgeRuntime) -> Result<()> {
    if !rt.cfg.allow_mutations {
        return Err(BridgeError::Forbidden(
            "workspace mutations are disabled on this bridge".into(),
        ));
    }
    Ok(())
}

/// Checks Gate 1/2 WebAuthn approval when `WebAuthnMode != Off`. If no valid approval token is
/// presented, issues a WYSIWYS challenge and returns `Ok(Err(gate_202_payload))` so the client
/// completes the ceremony and retries with `webauthnApprovalToken`.
async fn enforce_or_issue_gate(
    rt: &BridgeRuntime,
    auth: &AuthIdentity,
    intent: ActionIntent,
    canonical_id: Option<&str>,
    artifact_digest: Option<&str>,
    required_risk: RiskTier,
    body: &Value,
) -> Result<std::result::Result<Option<GateApprovalReceipt>, Value>> {
    if rt.webauthn.policy().mode == WebAuthnMode::Off {
        return Ok(Ok(None));
    }

    let presented = body
        .get("webauthnApprovalToken")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let ctx = RequestContext {
        caller_origin: auth.caller_origin.clone(),
        site: auth.site.clone(),
        key_id: auth.key_id.clone(),
        mutations_enabled: rt.cfg.allow_mutations,
    };
    let wysiwys = rt
        .service
        .challenge_context(ctx, intent, canonical_id.map(str::to_owned))
        .await?;
    let effective_site = if wysiwys.site.is_empty() {
        auth.site.clone()
    } else {
        Some(wysiwys.site.clone())
    };
    let effective_canonical = canonical_id
        .map(str::to_owned)
        .or_else(|| (!wysiwys.canonical_id.is_empty()).then(|| wysiwys.canonical_id.clone()));
    let effective_digest = artifact_digest
        .map(str::to_owned)
        .or_else(|| (!wysiwys.artifact_digest.is_empty()).then(|| wysiwys.artifact_digest.clone()));
    let effective_risk = wysiwys.risk_tier.max(required_risk);

    if let Some(tok) = presented {
        let receipt = rt.webauthn.consume_gate_approval(
            tok,
            intent,
            effective_site.as_deref(),
            effective_canonical.as_deref(),
            effective_digest.as_deref(),
            effective_risk,
        )?;
        return Ok(Ok(Some(receipt)));
    }

    // No gate approval token yet -> issue a WYSIWYS challenge and return HTTP 202 `gateRequired`.
    let pkce_hex = match body.get("resultChallenge").and_then(Value::as_str) {
        Some(raw) if !raw.trim().is_empty() => Some(normalize_pkce_challenge_to_hex(raw)?),
        _ => None,
    };
    let issued = rt.webauthn.issue_challenge(ChallengeIssueRequest {
        intent,
        site: effective_site.clone(),
        canonical_id: effective_canonical.clone(),
        artifact_digest: effective_digest.clone(),
        risk_tier: effective_risk,
        summary: if wysiwys.summary.is_empty() {
            format!("Approve {}", intent.as_str())
        } else {
            wysiwys.summary.clone()
        },
        rp_id: "localhost".to_owned(),
        ceremony_origin: rt.bound_origin.clone(),
        caller_origin: auth.caller_origin.clone(),
        result_challenge_sha256_hex: pkce_hex,
    })?;

    let info = AuthChallengeInfo {
        protocol_version: PROTOCOL_VERSION,
        challenge_id: issued.request_id.clone(),
        intent: intent.as_str().to_owned(),
        site: effective_site.unwrap_or_else(|| "default".to_owned()),
        canonical_id: effective_canonical.unwrap_or_default(),
        workspace_path: wysiwys.workspace_path,
        artifact_digest: effective_digest.clone().unwrap_or_default(),
        risk_tier: effective_risk,
        auth_tier: rt.webauthn.policy().auth_tier,
        files: wysiwys.files,
        risk_flags: wysiwys.risk_flags,
        commands_to_run: wysiwys.commands_to_run,
        challenge: issued.challenge_b64url.clone(),
        user_verification: issued.user_verification.clone(),
    };
    {
        let mut map = rt.challenge_infos.lock().unwrap_or_else(|e| e.into_inner());
        map.insert(issued.request_id.clone(), info);
    }

    let auth_url = format!("{}/auth?cid={}", rt.bound_origin, issued.request_id);
    Ok(Err(json!({
        "protocolVersion": PROTOCOL_VERSION,
        "webauthnRequired": true,
        "gateRequired": {
            "kind": "webauthn",
            "challengeId": issued.request_id,
            "authUrl": auth_url,
            "intent": intent.as_str(),
            "artifactDigest": effective_digest.unwrap_or_default(),
            "riskTier": effective_risk,
        }
    })))
}

async fn dispatch_api(
    reader: &mut BufReader<&mut TcpStream>,
    head: &HttpRequestHead,
    rt: &BridgeRuntime,
) -> Result<(u16, &'static str, Value)> {
    match head.path.as_str() {
        // ------------------------------------------------------------------
        // Unauthenticated / Pre-Auth Routes (STRICT 16 KiB body cap!)
        // ------------------------------------------------------------------
        "/api/handshake" => {
            if head.method != "GET" {
                return Err(BridgeError::MethodNotAllowed(
                    "/api/handshake requires GET".into(),
                ));
            }
            let nonce = head
                .query
                .get("nonce")
                .map(String::as_str)
                .map(str::trim)
                .filter(|s| s.len() >= 16 && s.len() <= 128)
                .ok_or_else(|| {
                    BridgeError::BadRequest(
                        "nonce query parameter must be 16..128 characters".into(),
                    )
                })?;
            let caller_origin = effective_caller_origin(rt, head);
            let site = head
                .query
                .get("site")
                .map(String::as_str)
                .unwrap_or("default");

            // HMAC proof compatible with `LoopbackHttpTransport.verifyBridgeHandshake`
            let proof_msg = format!("wingwalk-server-proof:{nonce}:{caller_origin}");
            let proof = hmac_sha256_hex(rt.cfg.bridge_token.expose_secret(), proof_msg.as_bytes());

            // HKDF-SHA256 origin+site bound key derivation proof (Protocol v2)
            let hkdf_info = format!("wingwalk-v2-session:{caller_origin}:{site}");
            let derived = hkdf_sha256(
                rt.cfg.bridge_token.expose_secret(),
                Some(nonce.as_bytes()),
                hkdf_info.as_bytes(),
                32,
            )
            .map_err(|e| BridgeError::Internal(format!("HKDF derivation failed: {e}")))?;
            let hkdf_binding = to_hex(derived.expose_secret());

            Ok((
                200,
                "OK",
                json!({
                    "ok": true,
                    "protocolVersion": PROTOCOL_VERSION,
                    "protocol": "wingwalk-bridge-v2",
                    "bridgeId": rt.cfg.bridge_id,
                    "origin": caller_origin,
                    "site": site,
                    "proof": proof,
                    "hkdfSessionBinding": hkdf_binding,
                }),
            ))
        }

        "/api/auth/challenge" => {
            require_post(head)?;
            let body = read_json_body(
                reader,
                head,
                PRE_AUTH_MAX_BODY_BYTES,
                rt.cfg.request_body_timeout,
            )
            .await?;
            let intent_str = body
                .get("intent")
                .and_then(Value::as_str)
                .unwrap_or("session:unlock");
            let intent = ActionIntent::parse(intent_str)?;
            let caller_origin = effective_caller_origin(rt, head);
            let canonical_id = body
                .get("canonicalId")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let pkce_hex = match body.get("resultChallenge").and_then(Value::as_str) {
                Some(raw) if !raw.trim().is_empty() => Some(normalize_pkce_challenge_to_hex(raw)?),
                _ => None,
            };

            let wysiwys = rt
                .service
                .challenge_context(
                    RequestContext {
                        caller_origin: caller_origin.clone(),
                        site: body.get("site").and_then(Value::as_str).map(str::to_owned),
                        key_id: None,
                        mutations_enabled: rt.cfg.allow_mutations,
                    },
                    intent,
                    canonical_id.clone(),
                )
                .await?;

            let site_val = body
                .get("site")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .or_else(|| (!wysiwys.site.is_empty()).then(|| wysiwys.site.clone()));
            let digest_val = body
                .get("artifactDigest")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .or_else(|| {
                    (!wysiwys.artifact_digest.is_empty()).then(|| wysiwys.artifact_digest.clone())
                });

            let issued = rt.webauthn.issue_challenge(ChallengeIssueRequest {
                intent,
                site: site_val.clone(),
                canonical_id: canonical_id.clone().or_else(|| {
                    (!wysiwys.canonical_id.is_empty()).then(|| wysiwys.canonical_id.clone())
                }),
                artifact_digest: digest_val.clone(),
                risk_tier: wysiwys.risk_tier,
                summary: if wysiwys.summary.is_empty() {
                    format!("Authorize {}", intent.as_str())
                } else {
                    wysiwys.summary.clone()
                },
                rp_id: "localhost".to_owned(),
                ceremony_origin: rt.bound_origin.clone(),
                caller_origin,
                result_challenge_sha256_hex: pkce_hex,
            })?;

            let info = AuthChallengeInfo {
                protocol_version: PROTOCOL_VERSION,
                challenge_id: issued.request_id.clone(),
                intent: intent.as_str().to_owned(),
                site: site_val.unwrap_or_else(|| "session".to_owned()),
                canonical_id: canonical_id.unwrap_or(wysiwys.canonical_id),
                workspace_path: wysiwys.workspace_path,
                artifact_digest: digest_val.unwrap_or_default(),
                risk_tier: wysiwys.risk_tier,
                auth_tier: rt.webauthn.policy().auth_tier,
                files: wysiwys.files,
                risk_flags: wysiwys.risk_flags,
                commands_to_run: wysiwys.commands_to_run,
                challenge: issued.challenge_b64url.clone(),
                user_verification: issued.user_verification.clone(),
            };
            {
                let mut map = rt.challenge_infos.lock().unwrap_or_else(|e| e.into_inner());
                map.insert(issued.request_id.clone(), info.clone());
            }

            let auth_url = format!("{}/auth?cid={}", rt.bound_origin, issued.request_id);
            let mut resp =
                serde_json::to_value(&info).map_err(|e| BridgeError::Internal(e.to_string()))?;
            if let Some(obj) = resp.as_object_mut() {
                obj.insert("authUrl".into(), json!(auth_url));
                obj.insert("rpId".into(), json!(issued.rp_id));
                obj.insert(
                    "allowCredentials".into(),
                    json!(issued.allow_credential_ids),
                );
                obj.insert("expiresInSecs".into(), json!(issued.expires_in_secs));
            }
            Ok((200, "OK", resp))
        }

        "/api/auth/challenge-info" => {
            if head.method != "GET" {
                return Err(BridgeError::MethodNotAllowed(
                    "/api/auth/challenge-info requires GET".into(),
                ));
            }
            let cid = head
                .query
                .get("cid")
                .map(String::as_str)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| BridgeError::BadRequest("missing cid query parameter".into()))?;
            let info = {
                let map = rt.challenge_infos.lock().unwrap_or_else(|e| e.into_inner());
                map.get(cid).cloned()
            }
            .ok_or_else(|| BridgeError::NotFound("challenge not found or expired".into()))?;

            let mut resp =
                serde_json::to_value(&info).map_err(|e| BridgeError::Internal(e.to_string()))?;
            let allow_creds: Vec<Value> = rt
                .webauthn
                .enrolled_keys()
                .into_iter()
                .map(|k| {
                    json!({
                        "type": "public-key",
                        "id": k.credential_id_b64url,
                        "transports": k.transports,
                    })
                })
                .collect();
            if let Some(obj) = resp.as_object_mut() {
                obj.insert("allowCredentials".into(), Value::Array(allow_creds));
            }
            Ok((200, "OK", resp))
        }

        "/api/auth/verify" => {
            require_post(head)?;
            let body = read_json_body(
                reader,
                head,
                PRE_AUTH_MAX_BODY_BYTES,
                rt.cfg.request_body_timeout,
            )
            .await?;
            let cid = body
                .get("challengeId")
                .or_else(|| body.get("requestId"))
                .and_then(Value::as_str)
                .ok_or_else(|| BridgeError::BadRequest("missing challengeId".into()))?;
            let cred_id = body
                .get("credentialId")
                .and_then(Value::as_str)
                .ok_or_else(|| BridgeError::BadRequest("missing credentialId".into()))?;
            let auth_data = body
                .get("authenticatorData")
                .and_then(Value::as_str)
                .ok_or_else(|| BridgeError::BadRequest("missing authenticatorData".into()))?;
            let client_data = body
                .get("clientDataJSON")
                .and_then(Value::as_str)
                .ok_or_else(|| BridgeError::BadRequest("missing clientDataJSON".into()))?;
            let sig = body
                .get("signature")
                .and_then(Value::as_str)
                .ok_or_else(|| BridgeError::BadRequest("missing signature".into()))?;

            let done = rt
                .webauthn
                .complete_assertion(cid, cred_id, auth_data, client_data, sig)?;
            {
                let mut map = rt.challenge_infos.lock().unwrap_or_else(|e| e.into_inner());
                map.remove(cid);
            }
            rt.auth_notify.notify_waiters();

            Ok((
                200,
                "OK",
                json!({
                    "ok": true,
                    "protocolVersion": PROTOCOL_VERSION,
                    "intent": done.intent.as_str(),
                    "keyId": done.key_id,
                    "keyLabel": done.key_id,
                    "authTier": done.auth_tier,
                    "riskTier": done.risk_tier,
                    "uvVerified": done.uv_verified,
                }),
            ))
        }

        "/api/auth/result" => {
            // STRICTLY POST ONLY — never GET (prevents URL/history/referer leakage of verifier/tokens).
            require_post(head)?;
            let body = read_json_body(
                reader,
                head,
                PRE_AUTH_MAX_BODY_BYTES,
                rt.cfg.request_body_timeout,
            )
            .await?;
            let cid = body
                .get("cid")
                .or_else(|| body.get("challengeId"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| BridgeError::BadRequest("missing cid".into()))?;
            let verifier = body.get("resultVerifier").and_then(Value::as_str);
            let wait_ms = body
                .get("waitMs")
                .and_then(Value::as_u64)
                .unwrap_or(0)
                .min(MAX_LONG_POLL_WAIT_MS);
            let caller_origin = effective_caller_origin(rt, head);

            let deadline = tokio::time::Instant::now() + Duration::from_millis(wait_ms);
            loop {
                match rt.webauthn.take_result(cid, &caller_origin, verifier) {
                    Ok(completed) => {
                        let token = completed
                            .session_token
                            .clone()
                            .or_else(|| completed.gate_approval_token.clone())
                            .unwrap_or_default();
                        return Ok((
                            200,
                            "OK",
                            json!({
                                "status": "completed",
                                "protocolVersion": PROTOCOL_VERSION,
                                "intent": completed.intent.as_str(),
                                "keyId": completed.key_id,
                                "keyLabel": completed.key_id,
                                "token": token,
                                "sessionToken": completed.session_token,
                                "gateApprovalToken": completed.gate_approval_token,
                                "expiresInSecs": completed.expires_in_secs,
                            }),
                        ));
                    }
                    Err(wingwalk_auth::AuthError::Expired(_)) => {
                        let still_pending = {
                            let map = rt.challenge_infos.lock().unwrap_or_else(|e| e.into_inner());
                            map.contains_key(cid)
                        };
                        if !still_pending {
                            return Ok((
                                410,
                                "Gone",
                                json!({
                                    "status": "expired",
                                    "error": "challenge expired or unknown",
                                    "protocolVersion": PROTOCOL_VERSION,
                                }),
                            ));
                        }
                        let now = tokio::time::Instant::now();
                        if now >= deadline {
                            return Ok((
                                202,
                                "Accepted",
                                json!({
                                    "status": "pending",
                                    "protocolVersion": PROTOCOL_VERSION,
                                }),
                            ));
                        }
                        let rem = deadline.saturating_duration_since(now);
                        let _ = tokio::time::timeout(rem, rt.auth_notify.notified()).await;
                    }
                    Err(e) => return Err(BridgeError::Auth(e)),
                }
            }
        }

        "/api/auth/enroll/challenge" => {
            require_post(head)?;
            let _body = read_json_body(
                reader,
                head,
                PRE_AUTH_MAX_BODY_BYTES,
                rt.cfg.request_body_timeout,
            )
            .await?;
            let caller_origin = effective_caller_origin(rt, head);
            let issued = rt.webauthn.issue_enroll_challenge(
                "localhost",
                &rt.bound_origin,
                &caller_origin,
            )?;
            let val =
                serde_json::to_value(&issued).map_err(|e| BridgeError::Internal(e.to_string()))?;
            Ok((200, "OK", val))
        }

        "/api/auth/enroll/verify" => {
            require_post(head)?;
            let body = read_json_body(
                reader,
                head,
                PRE_AUTH_MAX_BODY_BYTES,
                rt.cfg.request_body_timeout,
            )
            .await?;
            let req_id = body
                .get("requestId")
                .or_else(|| body.get("challengeId"))
                .and_then(Value::as_str)
                .ok_or_else(|| BridgeError::BadRequest("missing requestId".into()))?;
            let label = body
                .get("label")
                .and_then(Value::as_str)
                .unwrap_or("Security Key");
            let att_obj = body
                .get("attestationObject")
                .and_then(Value::as_str)
                .ok_or_else(|| BridgeError::BadRequest("missing attestationObject".into()))?;
            let client_data = body
                .get("clientDataJSON")
                .and_then(Value::as_str)
                .ok_or_else(|| BridgeError::BadRequest("missing clientDataJSON".into()))?;
            let transports: Vec<String> = body
                .get("transports")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();

            let key = rt.webauthn.complete_registration(
                req_id,
                label,
                att_obj,
                client_data,
                &transports,
            )?;
            Ok((
                200,
                "OK",
                json!({
                    "ok": true,
                    "protocolVersion": PROTOCOL_VERSION,
                    "key": key,
                }),
            ))
        }

        "/api/auth/logout" => {
            require_post(head)?;
            let _body = read_json_body(
                reader,
                head,
                PRE_AUTH_MAX_BODY_BYTES,
                rt.cfg.request_body_timeout,
            )
            .await?;
            let auth = authenticate_request(rt, head, None, false)?;
            let revoked = if auth.is_webauthn_session {
                rt.webauthn.revoke_session(&auth.token_raw)
            } else {
                rt.webauthn.revoke_all_sessions() > 0
            };
            // Immediately wake all SSE streams so revoked sessions disconnect << 1s!
            let _ = rt.revocation_tx.send(());
            Ok((
                200,
                "OK",
                json!({
                    "ok": true,
                    "revoked": revoked,
                    "protocolVersion": PROTOCOL_VERSION,
                }),
            ))
        }

        // ------------------------------------------------------------------
        // Authenticated Routes (headers & auth checked BEFORE reading >16 KiB!)
        // ------------------------------------------------------------------
        "/api/health" => {
            if !matches!(head.method.as_str(), "GET" | "POST") {
                return Err(BridgeError::MethodNotAllowed(
                    "/api/health requires GET or POST".into(),
                ));
            }
            let auth = authenticate_request(rt, head, None, true)?;
            let _body = if head.method == "POST" {
                read_json_body(
                    reader,
                    head,
                    AUTH_JSON_MAX_BODY_BYTES,
                    rt.cfg.request_body_timeout,
                )
                .await?
            } else {
                json!({})
            };
            let ctx = RequestContext {
                caller_origin: auth.caller_origin,
                site: auth.site,
                key_id: auth.key_id,
                mutations_enabled: rt.cfg.allow_mutations,
            };
            let mut val = rt.service.health(ctx).await?;
            if let Some(obj) = val.as_object_mut() {
                obj.insert("protocolVersion".into(), json!(PROTOCOL_VERSION));
                obj.insert("mutationsEnabled".into(), json!(rt.cfg.allow_mutations));
                obj.insert(
                    "enrolledKeys".into(),
                    json!(rt.webauthn.enrolled_keys().len()),
                );
                obj.insert(
                    "capabilities".into(),
                    json!({
                        "binaryMediaUpload": true,
                        "authLongPoll": true,
                        "sessionsApi": true,
                        "nativeMessaging": true,
                    }),
                );
            }
            Ok((200, "OK", val))
        }

        "/api/sessions" => {
            if !matches!(head.method.as_str(), "GET" | "POST") {
                return Err(BridgeError::MethodNotAllowed(
                    "/api/sessions requires GET or POST".into(),
                ));
            }
            let auth = authenticate_request(rt, head, None, true)?;
            if head.method == "POST" {
                let _ = read_json_body(
                    reader,
                    head,
                    AUTH_JSON_MAX_BODY_BYTES,
                    rt.cfg.request_body_timeout,
                )
                .await?;
            }
            let val = rt
                .service
                .list_sessions(RequestContext {
                    caller_origin: auth.caller_origin,
                    site: auth.site,
                    key_id: auth.key_id,
                    mutations_enabled: rt.cfg.allow_mutations,
                })
                .await?;
            Ok((200, "OK", val))
        }

        "/api/session" => {
            if !matches!(head.method.as_str(), "GET" | "POST") {
                return Err(BridgeError::MethodNotAllowed(
                    "/api/session requires GET or POST".into(),
                ));
            }
            let auth = authenticate_request(rt, head, None, true)?;
            let canonical_id = if head.method == "POST" {
                let body = read_json_body(
                    reader,
                    head,
                    AUTH_JSON_MAX_BODY_BYTES,
                    rt.cfg.request_body_timeout,
                )
                .await?;
                body.get("id")
                    .or_else(|| body.get("canonicalId"))
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            } else {
                head.query.get("id").cloned()
            }
            .filter(|s| !s.is_empty())
            .ok_or_else(|| BridgeError::BadRequest("missing session id".into()))?;

            let val = rt
                .service
                .get_session(
                    RequestContext {
                        caller_origin: auth.caller_origin,
                        site: auth.site,
                        key_id: auth.key_id,
                        mutations_enabled: rt.cfg.allow_mutations,
                    },
                    canonical_id,
                )
                .await?;
            Ok((200, "OK", val))
        }

        "/api/session/delete" => {
            require_post(head)?;
            let auth = authenticate_request(rt, head, None, true)?;
            let body = read_json_body(
                reader,
                head,
                AUTH_JSON_MAX_BODY_BYTES,
                rt.cfg.request_body_timeout,
            )
            .await?;
            let canonical_id = body
                .get("canonicalId")
                .or_else(|| body.get("id"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| BridgeError::BadRequest("missing canonicalId".into()))?
                .to_owned();
            let val = rt
                .service
                .delete_session(
                    RequestContext {
                        caller_origin: auth.caller_origin,
                        site: auth.site,
                        key_id: auth.key_id,
                        mutations_enabled: rt.cfg.allow_mutations,
                    },
                    canonical_id,
                )
                .await?;
            Ok((200, "OK", val))
        }

        "/api/media/upload" => {
            require_post(head)?;
            // Authenticate BEFORE reading up to 16 MiB binary body!
            let auth = authenticate_request(rt, head, None, true)?;
            let mime_hdr = head
                .header("content-type")
                .ok_or_else(|| BridgeError::BadRequest("missing Content-Type header".into()))?;
            let filename = head.header("x-wingwalk-filename").map(str::to_owned);
            let bytes = read_bounded_body_with_timeout(
                reader,
                head,
                AUTH_MEDIA_MAX_BODY_BYTES,
                rt.cfg.request_body_timeout,
            )
            .await?;
            if bytes.is_empty() {
                return Err(BridgeError::BadRequest("empty media upload body".into()));
            }
            let canonical_mime = validate_media_magic(mime_hdr, &bytes)?;
            let res = rt
                .service
                .store_media(
                    RequestContext {
                        caller_origin: auth.caller_origin,
                        site: auth.site,
                        key_id: auth.key_id,
                        mutations_enabled: rt.cfg.allow_mutations,
                    },
                    canonical_mime.to_owned(),
                    filename,
                    bytes,
                )
                .await?;
            let val =
                serde_json::to_value(&res).map_err(|e| BridgeError::Internal(e.to_string()))?;
            Ok((200, "OK", val))
        }

        "/api/media/upload/chunk" => {
            require_post(head)?;
            let auth = authenticate_request(rt, head, None, true)?;
            let body = read_json_body(
                reader,
                head,
                AUTH_JSON_MAX_BODY_BYTES,
                rt.cfg.request_body_timeout,
            )
            .await?;
            let upload_id = body
                .get("uploadId")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty() && s.len() <= 128)
                .ok_or_else(|| BridgeError::BadRequest("invalid uploadId".into()))?
                .to_owned();
            let chunk_index = body
                .get("chunkIndex")
                .and_then(Value::as_u64)
                .ok_or_else(|| BridgeError::BadRequest("missing chunkIndex".into()))?
                as usize;
            let total_chunks = body
                .get("totalChunks")
                .and_then(Value::as_u64)
                .ok_or_else(|| BridgeError::BadRequest("missing totalChunks".into()))?
                as usize;
            if total_chunks == 0
                || total_chunks > CHUNK_UPLOAD_MAX_PARTS
                || chunk_index >= total_chunks
            {
                return Err(BridgeError::BadRequest(
                    "invalid chunkIndex/totalChunks".into(),
                ));
            }
            let mime_type = body
                .get("mimeType")
                .and_then(Value::as_str)
                .ok_or_else(|| BridgeError::BadRequest("missing mimeType".into()))?
                .to_owned();
            let filename = body
                .get("filename")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let chunk_b64 = body
                .get("chunkBase64")
                .and_then(Value::as_str)
                .ok_or_else(|| BridgeError::BadRequest("missing chunkBase64".into()))?;
            let chunk_bytes = decode_b64_any(chunk_b64)?;

            let assembled: Option<(String, Option<String>, Vec<u8>)> = {
                let mut map = rt.chunk_uploads.lock().unwrap_or_else(|e| e.into_inner());
                let entry = map
                    .entry(upload_id.clone())
                    .or_insert_with(|| ChunkUploadBuffer {
                        mime_type: mime_type.clone(),
                        filename: filename.clone(),
                        total_chunks,
                        received: vec![None; total_chunks],
                        total_bytes: 0,
                    });
                if entry.total_chunks != total_chunks {
                    return Err(BridgeError::BadRequest("mismatched totalChunks".into()));
                }
                if entry.received[chunk_index].is_none() {
                    let next_total = entry.total_bytes.saturating_add(chunk_bytes.len());
                    if next_total > AUTH_MEDIA_MAX_BODY_BYTES {
                        map.remove(&upload_id);
                        return Err(BridgeError::PayloadTooLarge(
                            "chunked media upload exceeded 16 MiB".into(),
                        ));
                    }
                    entry.total_bytes = next_total;
                    entry.received[chunk_index] = Some(chunk_bytes);
                }
                if entry.received.iter().all(Option::is_some) {
                    let done = map.remove(&upload_id).expect("entry present");
                    let mut all = Vec::with_capacity(done.total_bytes);
                    for part in done.received.into_iter().flatten() {
                        all.extend_from_slice(&part);
                    }
                    Some((done.mime_type, done.filename, all))
                } else {
                    None
                }
            };

            if let Some((mt, fnm, full_bytes)) = assembled {
                let canonical_mime = validate_media_magic(&mt, &full_bytes)?;
                let res = rt
                    .service
                    .store_media(
                        RequestContext {
                            caller_origin: auth.caller_origin,
                            site: auth.site,
                            key_id: auth.key_id,
                            mutations_enabled: rt.cfg.allow_mutations,
                        },
                        canonical_mime.to_owned(),
                        fnm,
                        full_bytes,
                    )
                    .await?;
                let val =
                    serde_json::to_value(&res).map_err(|e| BridgeError::Internal(e.to_string()))?;
                Ok((200, "OK", val))
            } else {
                Ok((
                    202,
                    "Accepted",
                    json!({
                        "status": "chunk_received",
                        "uploadId": upload_id,
                        "chunkIndex": chunk_index,
                        "protocolVersion": PROTOCOL_VERSION,
                    }),
                ))
            }
        }

        "/api/explain" => {
            require_post(head)?;
            let auth = authenticate_request(rt, head, None, true)?;
            let body = read_json_body(
                reader,
                head,
                AUTH_JSON_MAX_BODY_BYTES,
                rt.cfg.request_body_timeout,
            )
            .await?;
            let val = rt
                .service
                .explain(
                    RequestContext {
                        caller_origin: auth.caller_origin,
                        site: auth.site,
                        key_id: auth.key_id,
                        mutations_enabled: rt.cfg.allow_mutations,
                    },
                    body,
                )
                .await?;
            let cid = val
                .get("canonicalId")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let _ = rt.event_tx.send(BridgeEvent {
                canonical_id: cid,
                event_name: "session".into(),
                data_json: val.to_string(),
            });
            Ok((200, "OK", val))
        }

        "/api/repair" => {
            require_post(head)?;
            let auth = authenticate_request(rt, head, None, true)?;
            require_mutations(rt)?;
            let body = read_json_body(
                reader,
                head,
                AUTH_JSON_MAX_BODY_BYTES,
                rt.cfg.request_body_timeout,
            )
            .await?;
            let val = rt
                .service
                .stage_repair(
                    RequestContext {
                        caller_origin: auth.caller_origin,
                        site: auth.site,
                        key_id: auth.key_id,
                        mutations_enabled: rt.cfg.allow_mutations,
                    },
                    body,
                )
                .await?;
            let cid = val
                .get("canonicalId")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let _ = rt.event_tx.send(BridgeEvent {
                canonical_id: cid,
                event_name: "repair".into(),
                data_json: val.to_string(),
            });
            Ok((200, "OK", val))
        }

        "/api/repair/approve" => {
            require_post(head)?;
            let auth = authenticate_request(rt, head, None, true)?;
            require_mutations(rt)?;
            let body = read_json_body(
                reader,
                head,
                AUTH_JSON_MAX_BODY_BYTES,
                rt.cfg.request_body_timeout,
            )
            .await?;
            let canonical_id = body.get("canonicalId").and_then(Value::as_str);
            let patch_sha = body.get("patchSha256").and_then(Value::as_str);

            match enforce_or_issue_gate(
                rt,
                &auth,
                ActionIntent::Gate1Approve,
                canonical_id,
                patch_sha,
                RiskTier::T1LocalSource,
                &body,
            )
            .await?
            {
                Ok(receipt) => {
                    let val = rt
                        .service
                        .approve_repair(
                            RequestContext {
                                caller_origin: auth.caller_origin,
                                site: auth.site,
                                key_id: auth.key_id,
                                mutations_enabled: rt.cfg.allow_mutations,
                            },
                            body,
                            receipt,
                        )
                        .await?;
                    Ok((200, "OK", val))
                }
                Err(gate_payload) => Ok((202, "Accepted", gate_payload)),
            }
        }

        "/api/repair/reject" => {
            require_post(head)?;
            let auth = authenticate_request(rt, head, None, true)?;
            require_mutations(rt)?;
            let body = read_json_body(
                reader,
                head,
                AUTH_JSON_MAX_BODY_BYTES,
                rt.cfg.request_body_timeout,
            )
            .await?;
            let val = rt
                .service
                .reject_repair(
                    RequestContext {
                        caller_origin: auth.caller_origin,
                        site: auth.site,
                        key_id: auth.key_id,
                        mutations_enabled: rt.cfg.allow_mutations,
                    },
                    body,
                )
                .await?;
            Ok((200, "OK", val))
        }

        "/api/revert" => {
            require_post(head)?;
            let auth = authenticate_request(rt, head, None, true)?;
            require_mutations(rt)?;
            let body = read_json_body(
                reader,
                head,
                AUTH_JSON_MAX_BODY_BYTES,
                rt.cfg.request_body_timeout,
            )
            .await?;
            let canonical_id = body.get("canonicalId").and_then(Value::as_str);

            match enforce_or_issue_gate(
                rt,
                &auth,
                ActionIntent::Gate1Revert,
                canonical_id,
                None,
                RiskTier::T2HighImpact,
                &body,
            )
            .await?
            {
                Ok(receipt) => {
                    let val = rt
                        .service
                        .revert_repair(
                            RequestContext {
                                caller_origin: auth.caller_origin,
                                site: auth.site,
                                key_id: auth.key_id,
                                mutations_enabled: rt.cfg.allow_mutations,
                            },
                            body,
                            receipt,
                        )
                        .await?;
                    Ok((200, "OK", val))
                }
                Err(gate_payload) => Ok((202, "Accepted", gate_payload)),
            }
        }

        "/api/deploy" => {
            require_post(head)?;
            let auth = authenticate_request(rt, head, None, true)?;
            require_mutations(rt)?;
            let body = read_json_body(
                reader,
                head,
                AUTH_JSON_MAX_BODY_BYTES,
                rt.cfg.request_body_timeout,
            )
            .await?;
            let canonical_id = body.get("canonicalId").and_then(Value::as_str);
            let digest = body.get("artifactDigest").and_then(Value::as_str);

            match enforce_or_issue_gate(
                rt,
                &auth,
                ActionIntent::Gate2Deploy,
                canonical_id,
                digest,
                RiskTier::T3CriticalBlastRadius,
                &body,
            )
            .await?
            {
                Ok(receipt) => {
                    let val = rt
                        .service
                        .deploy(
                            RequestContext {
                                caller_origin: auth.caller_origin,
                                site: auth.site,
                                key_id: auth.key_id,
                                mutations_enabled: rt.cfg.allow_mutations,
                            },
                            body,
                            receipt,
                        )
                        .await?;
                    Ok((200, "OK", val))
                }
                Err(gate_payload) => Ok((202, "Accepted", gate_payload)),
            }
        }

        "/metrics" | "/api/metrics" => {
            if head.method != "GET" {
                return Err(BridgeError::MethodNotAllowed(format!(
                    "{} requires GET",
                    head.path
                )));
            }
            let auth = authenticate_request(rt, head, None, false)?;
            let mut val = rt
                .service
                .metrics(RequestContext {
                    caller_origin: auth.caller_origin,
                    site: auth.site,
                    key_id: auth.key_id,
                    mutations_enabled: rt.cfg.allow_mutations,
                })
                .await?;
            if let Some(obj) = val.as_object_mut() {
                obj.insert(
                    "uptime_secs".into(),
                    json!(rt.started_at.elapsed().as_secs()),
                );
                obj.insert(
                    "sse_clients".into(),
                    json!(rt.sse_clients_active.load(Ordering::Relaxed)),
                );
                obj.insert(
                    "api_requests_total".into(),
                    json!(rt.api_requests_total.load(Ordering::Relaxed)),
                );
                obj.insert(
                    "errors_total".into(),
                    json!(rt.errors_total.load(Ordering::Relaxed)),
                );
                obj.insert("protocolVersion".into(), json!(PROTOCOL_VERSION));
            }
            Ok((200, "OK", val))
        }

        "/api/studio/state" => {
            if head.method != "GET" {
                return Err(BridgeError::MethodNotAllowed(
                    "/api/studio/state requires GET".into(),
                ));
            }
            let auth = authenticate_request(rt, head, None, true)?;
            let val = rt
                .service
                .studio_state(RequestContext {
                    caller_origin: auth.caller_origin,
                    site: auth.site,
                    key_id: auth.key_id,
                    mutations_enabled: rt.cfg.allow_mutations,
                })
                .await?;
            Ok((200, "OK", val))
        }

        "/api/studio/profile" => {
            require_post(head)?;
            let auth = authenticate_request(rt, head, None, true)?;
            let body = read_json_body(
                reader,
                head,
                AUTH_JSON_MAX_BODY_BYTES,
                rt.cfg.request_body_timeout,
            )
            .await?;
            let val = rt
                .service
                .switch_studio_profile(
                    RequestContext {
                        caller_origin: auth.caller_origin,
                        site: auth.site,
                        key_id: auth.key_id,
                        mutations_enabled: rt.cfg.allow_mutations,
                    },
                    body,
                )
                .await?;
            let _ = rt.event_tx.send(BridgeEvent {
                canonical_id: None,
                event_name: "studio_profile".into(),
                data_json: val.to_string(),
            });
            Ok((200, "OK", val))
        }

        "/api/watch/start" => {
            require_post(head)?;
            let auth = authenticate_request(rt, head, None, true)?;
            let body = read_json_body(
                reader,
                head,
                AUTH_JSON_MAX_BODY_BYTES,
                rt.cfg.request_body_timeout,
            )
            .await?;
            let val = rt
                .service
                .watch_start(
                    RequestContext {
                        caller_origin: auth.caller_origin,
                        site: auth.site,
                        key_id: auth.key_id,
                        mutations_enabled: rt.cfg.allow_mutations,
                    },
                    body,
                )
                .await?;
            let _ = rt.event_tx.send(BridgeEvent {
                canonical_id: None,
                event_name: "watch".into(),
                data_json: val.to_string(),
            });
            Ok((200, "OK", val))
        }

        "/api/watch/event" => {
            require_post(head)?;
            let auth = authenticate_request(rt, head, None, true)?;
            let body = read_json_body(
                reader,
                head,
                AUTH_JSON_MAX_BODY_BYTES,
                rt.cfg.request_body_timeout,
            )
            .await?;
            let val = rt
                .service
                .watch_event(
                    RequestContext {
                        caller_origin: auth.caller_origin,
                        site: auth.site,
                        key_id: auth.key_id,
                        mutations_enabled: rt.cfg.allow_mutations,
                    },
                    body,
                )
                .await?;
            Ok((200, "OK", val))
        }

        "/api/watch/stop" => {
            require_post(head)?;
            let auth = authenticate_request(rt, head, None, true)?;
            let body = read_json_body(
                reader,
                head,
                AUTH_JSON_MAX_BODY_BYTES,
                rt.cfg.request_body_timeout,
            )
            .await?;
            let val = rt
                .service
                .watch_stop(
                    RequestContext {
                        caller_origin: auth.caller_origin,
                        site: auth.site,
                        key_id: auth.key_id,
                        mutations_enabled: rt.cfg.allow_mutations,
                    },
                    body,
                )
                .await?;
            let _ = rt.event_tx.send(BridgeEvent {
                canonical_id: None,
                event_name: "watch".into(),
                data_json: val.to_string(),
            });
            Ok((200, "OK", val))
        }

        "/api/watch/panic-discard" => {
            require_post(head)?;
            let auth = authenticate_request(rt, head, None, true)?;
            let body = read_json_body(
                reader,
                head,
                AUTH_JSON_MAX_BODY_BYTES,
                rt.cfg.request_body_timeout,
            )
            .await?;
            let val = rt
                .service
                .watch_panic_discard(
                    RequestContext {
                        caller_origin: auth.caller_origin,
                        site: auth.site,
                        key_id: auth.key_id,
                        mutations_enabled: rt.cfg.allow_mutations,
                    },
                    body,
                )
                .await?;
            let _ = rt.event_tx.send(BridgeEvent {
                canonical_id: None,
                event_name: "watch".into(),
                data_json: val.to_string(),
            });
            Ok((200, "OK", val))
        }

        "/api/surface/connect" => {
            require_post(head)?;
            let auth = authenticate_request(rt, head, None, true)?;
            let body = read_json_body(
                reader,
                head,
                AUTH_JSON_MAX_BODY_BYTES,
                rt.cfg.request_body_timeout,
            )
            .await?;
            let val = rt
                .service
                .connect_surface(
                    RequestContext {
                        caller_origin: auth.caller_origin,
                        site: auth.site,
                        key_id: auth.key_id,
                        mutations_enabled: rt.cfg.allow_mutations,
                    },
                    body,
                )
                .await?;
            let _ = rt.event_tx.send(BridgeEvent {
                canonical_id: None,
                event_name: "surface".into(),
                data_json: val.to_string(),
            });
            Ok((200, "OK", val))
        }

        "/api/surface/disconnect" => {
            require_post(head)?;
            let auth = authenticate_request(rt, head, None, true)?;
            let body = read_json_body(
                reader,
                head,
                AUTH_JSON_MAX_BODY_BYTES,
                rt.cfg.request_body_timeout,
            )
            .await?;
            let val = rt
                .service
                .disconnect_surface(
                    RequestContext {
                        caller_origin: auth.caller_origin,
                        site: auth.site,
                        key_id: auth.key_id,
                        mutations_enabled: rt.cfg.allow_mutations,
                    },
                    body,
                )
                .await?;
            let _ = rt.event_tx.send(BridgeEvent {
                canonical_id: None,
                event_name: "surface".into(),
                data_json: val.to_string(),
            });
            Ok((200, "OK", val))
        }

        "/api/surface/capture-region" => {
            require_post(head)?;
            let auth = authenticate_request(rt, head, None, true)?;
            let body = read_json_body(
                reader,
                head,
                AUTH_JSON_MAX_BODY_BYTES,
                rt.cfg.request_body_timeout,
            )
            .await?;
            let val = rt
                .service
                .capture_region(
                    RequestContext {
                        caller_origin: auth.caller_origin,
                        site: auth.site,
                        key_id: auth.key_id,
                        mutations_enabled: rt.cfg.allow_mutations,
                    },
                    body,
                )
                .await?;
            Ok((200, "OK", val))
        }

        "/api/voice/transcribe" => {
            require_post(head)?;
            let auth = authenticate_request(rt, head, None, true)?;
            let body = read_json_body(
                reader,
                head,
                AUTH_JSON_MAX_BODY_BYTES,
                rt.cfg.request_body_timeout,
            )
            .await?;
            let val = rt
                .service
                .transcribe_voice(
                    RequestContext {
                        caller_origin: auth.caller_origin,
                        site: auth.site,
                        key_id: auth.key_id,
                        mutations_enabled: rt.cfg.allow_mutations,
                    },
                    body,
                )
                .await?;
            Ok((200, "OK", val))
        }

        other if other.starts_with("/api/sessions/") => {
            if head.method != "GET" {
                return Err(BridgeError::MethodNotAllowed(
                    "/api/sessions/<id> requires GET".into(),
                ));
            }
            let auth = authenticate_request(rt, head, None, true)?;
            let raw_seg = &other["/api/sessions/".len()..];
            if raw_seg.is_empty() || raw_seg.contains('/') {
                return Err(BridgeError::BadRequest(
                    "invalid session id path segment".into(),
                ));
            }
            let canonical_id = percent_decode_path_segment(raw_seg);
            if canonical_id.is_empty()
                || canonical_id.contains("..")
                || canonical_id.contains('/')
                || canonical_id.contains('\\')
                || canonical_id.bytes().any(|b| b < 0x20 || b == 0x7F)
            {
                return Err(BridgeError::BadRequest("invalid session id".into()));
            }
            let val = rt
                .service
                .get_session(
                    RequestContext {
                        caller_origin: auth.caller_origin,
                        site: auth.site,
                        key_id: auth.key_id,
                        mutations_enabled: rt.cfg.allow_mutations,
                    },
                    canonical_id,
                )
                .await?;
            Ok((200, "OK", val))
        }

        other => Err(BridgeError::NotFound(format!("unknown route `{other}`"))),
    }
}

#[cfg(test)]
mod batch1_regression_tests {
    use super::*;
    use crate::service::{BoxFuture, ChallengeWysiwysContext, MediaUploadResult};
    use std::fs;
    use std::path::PathBuf;
    use tokio::io::AsyncReadExt;
    use wingwalk_auth::WebAuthnPolicy;
    use wingwalk_core::clock::MockClock;
    use wingwalk_core::config::WebAuthnMode;

    struct RegressionMockService;

    impl BridgeService for RegressionMockService {
        fn health<'a>(&'a self, _ctx: RequestContext) -> BoxFuture<'a, Result<Value>> {
            Box::pin(async { Ok(json!({ "ok": true })) })
        }
        fn list_sessions<'a>(&'a self, _ctx: RequestContext) -> BoxFuture<'a, Result<Value>> {
            Box::pin(async { Ok(json!({ "sessions": [] })) })
        }
        fn get_session<'a>(
            &'a self,
            _ctx: RequestContext,
            canonical_id: String,
        ) -> BoxFuture<'a, Result<Value>> {
            Box::pin(async move { Ok(json!({ "canonicalId": canonical_id, "found": true })) })
        }
        fn delete_session<'a>(
            &'a self,
            _ctx: RequestContext,
            canonical_id: String,
        ) -> BoxFuture<'a, Result<Value>> {
            Box::pin(async move { Ok(json!({ "deleted": true, "canonicalId": canonical_id })) })
        }
        fn explain<'a>(
            &'a self,
            _ctx: RequestContext,
            _body: Value,
        ) -> BoxFuture<'a, Result<Value>> {
            Box::pin(async { Ok(json!({ "canonicalId": "studio:panel" })) })
        }
        fn stage_repair<'a>(
            &'a self,
            _ctx: RequestContext,
            _body: Value,
        ) -> BoxFuture<'a, Result<Value>> {
            Box::pin(async { Ok(json!({ "staged": true })) })
        }
        fn approve_repair<'a>(
            &'a self,
            _ctx: RequestContext,
            _body: Value,
            _gate: Option<GateApprovalReceipt>,
        ) -> BoxFuture<'a, Result<Value>> {
            Box::pin(async { Ok(json!({ "approved": true })) })
        }
        fn reject_repair<'a>(
            &'a self,
            _ctx: RequestContext,
            _body: Value,
        ) -> BoxFuture<'a, Result<Value>> {
            Box::pin(async { Ok(json!({ "rejected": true })) })
        }
        fn revert_repair<'a>(
            &'a self,
            _ctx: RequestContext,
            _body: Value,
            _gate: Option<GateApprovalReceipt>,
        ) -> BoxFuture<'a, Result<Value>> {
            Box::pin(async { Ok(json!({ "reverted": true })) })
        }
        fn deploy<'a>(
            &'a self,
            _ctx: RequestContext,
            _body: Value,
            _gate: Option<GateApprovalReceipt>,
        ) -> BoxFuture<'a, Result<Value>> {
            Box::pin(async { Ok(json!({ "deployed": true })) })
        }
        fn store_media<'a>(
            &'a self,
            _ctx: RequestContext,
            mime_type: String,
            _filename: Option<String>,
            bytes: Vec<u8>,
        ) -> BoxFuture<'a, Result<MediaUploadResult>> {
            Box::pin(async move {
                Ok(MediaUploadResult {
                    media_ref_id: "m-reg".into(),
                    sha256: "00".into(),
                    bytes: bytes.len(),
                    mime_type,
                })
            })
        }
        fn challenge_context<'a>(
            &'a self,
            _ctx: RequestContext,
            _intent: ActionIntent,
            _cid: Option<String>,
        ) -> BoxFuture<'a, Result<ChallengeWysiwysContext>> {
            Box::pin(async { Ok(ChallengeWysiwysContext::default()) })
        }
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("ww-bridge-reg-{tag}-{}", random_hex(8)));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    async fn simple_raw_http(addr: SocketAddr, req: &[u8]) -> (u16, Value) {
        let mut s = TcpStream::connect(addr).await.unwrap();
        let _ = s.write_all(req).await;
        let mut resp = Vec::new();
        let _ = s.read_to_end(&mut resp).await;
        let text = String::from_utf8_lossy(&resp);
        let (hdr, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let status = hdr
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse::<u16>().ok())
            .unwrap_or(0);
        (status, serde_json::from_str(body).unwrap_or(Value::Null))
    }

    #[tokio::test]
    async fn f004_get_api_sessions_by_id_handles_encoded_and_literal_canonical_ids_and_rejects_traversal()
     {
        let dir = temp_dir("f004");
        let token = "tok-f004-regression";
        let mgr = Arc::new(
            WebAuthnManager::with_clock(
                WebAuthnPolicy {
                    mode: WebAuthnMode::Off,
                    keys_path: dir.join("keys.toml"),
                    ..Default::default()
                },
                Arc::new(MockClock::new(1_767_225_600_000)),
            )
            .unwrap(),
        );
        let srv = BridgeServer::start(
            BridgeServerConfig {
                bridge_token: SecretBytes::new(token.as_bytes().to_vec()),
                ..Default::default()
            },
            Arc::new(RegressionMockService),
            mgr,
        )
        .await
        .unwrap();

        let port = srv.addr().port();

        // 1. Percent-encoded canonical ID (`studio%3Apanel`) -> 200 OK with decoded `studio:panel`.
        let (st_enc, body_enc) = simple_raw_http(
            srv.addr(),
            format!(
                "GET /api/sessions/studio%3Apanel HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await;
        assert_eq!(st_enc, 200);
        assert_eq!(body_enc["canonicalId"], "studio:panel");

        // 2. Literal canonical ID (`studio:panel`) -> 200 OK.
        let (st_lit, body_lit) = simple_raw_http(
            srv.addr(),
            format!(
                "GET /api/sessions/studio:panel HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await;
        assert_eq!(st_lit, 200);
        assert_eq!(body_lit["canonicalId"], "studio:panel");

        // 3. Unauthenticated -> 401.
        let (st_unauth, _) = simple_raw_http(
            srv.addr(),
            format!(
                "GET /api/sessions/studio:panel HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await;
        assert_eq!(st_unauth, 401);

        // 4. Traversal / empty / multi-segment rejected with 400.
        for bad in [
            "/api/sessions/",
            "/api/sessions/..%2fetc",
            "/api/sessions/a/b",
        ] {
            let (st_bad, _) = simple_raw_http(
                srv.addr(),
                format!(
                    "GET {bad} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await;
            assert_eq!(st_bad, 400, "bad path `{bad}` must return 400");
        }

        // 5. POST on /api/sessions/<id> -> 405.
        let (st_post, _) = simple_raw_http(
            srv.addr(),
            format!(
                "POST /api/sessions/studio:panel HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await;
        assert_eq!(st_post, 405);

        srv.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn chaos_seed_0x5eedww04_slowloris_body_times_out_408_and_releases_api_permit() {
        let dir = temp_dir("f007-slowloris");
        let token = "tok-f007-slowloris";
        let mgr = Arc::new(
            WebAuthnManager::with_clock(
                WebAuthnPolicy {
                    mode: WebAuthnMode::Off,
                    keys_path: dir.join("keys.toml"),
                    ..Default::default()
                },
                Arc::new(MockClock::new(1_767_225_600_000)),
            )
            .unwrap(),
        );
        let srv = BridgeServer::start(
            BridgeServerConfig {
                bridge_token: SecretBytes::new(token.as_bytes().to_vec()),
                // Small pool (4) so 4 concurrent stalled body sockets saturate ALL api_permits!
                max_api_concurrency: 4,
                request_head_timeout: Duration::from_millis(200),
                request_body_timeout: Duration::from_millis(200),
                ..Default::default()
            },
            Arc::new(RegressionMockService),
            mgr,
        )
        .await
        .unwrap();

        let addr = srv.addr();
        let port = addr.port();

        // 1. Fire 4 concurrent slowloris body sockets sending only 4 of 64 promised bytes.
        let t0 = Instant::now();
        let mut handles = Vec::new();
        for _ in 0..4 {
            handles.push(tokio::spawn(async move {
                let mut s = TcpStream::connect(addr).await.unwrap();
                let partial = format!(
                    "POST /api/auth/challenge HTTP/1.1\r\n\
                     Host: 127.0.0.1:{port}\r\n\
                     Content-Type: application/json\r\n\
                     Content-Length: 64\r\n\
                     Connection: close\r\n\r\n\
                     {{\"a\""
                );
                s.write_all(partial.as_bytes()).await.unwrap();
                let mut resp = Vec::new();
                tokio::time::timeout(Duration::from_secs(1), s.read_to_end(&mut resp))
                    .await
                    .expect("slowloris body socket must close within < 1s")
                    .unwrap();
                String::from_utf8_lossy(&resp).into_owned()
            }));
        }

        for h in handles {
            let text = h.await.unwrap();
            assert!(
                text.starts_with("HTTP/1.1 408 Request Timeout"),
                "expected 408 Request Timeout on stalled body, got: {text}"
            );
        }
        assert!(
            t0.elapsed() < Duration::from_secs(1),
            "all 4 slowloris sockets must time out in < 1s, took {:?}",
            t0.elapsed()
        );

        // 2. Header slowloris socket (incomplete headers) must ALSO receive 408 Request Timeout.
        let mut hdr_sock = TcpStream::connect(addr).await.unwrap();
        hdr_sock
            .write_all(
                format!("GET /api/health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Slow: ")
                    .as_bytes(),
            )
            .await
            .unwrap();
        let mut hdr_resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(1), hdr_sock.read_to_end(&mut hdr_resp))
            .await
            .expect("header slowloris must close within < 1s")
            .unwrap();
        assert!(
            String::from_utf8_lossy(&hdr_resp).starts_with("HTTP/1.1 408 Request Timeout"),
            "expected 408 on stalled headers, got: {}",
            String::from_utf8_lossy(&hdr_resp)
        );

        // 3. All api_permits are cleanly released -> honest GET /api/health returns 200 OK!
        let (st_ok, body_ok) = simple_raw_http(
            addr,
            format!(
                "GET /api/health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await;
        assert_eq!(st_ok, 200);
        assert_eq!(body_ok["ok"], true);

        srv.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }
}
