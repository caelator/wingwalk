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
    DEFAULT_REQUEST_HEAD_TIMEOUT, DEFAULT_WRITE_TIMEOUT, HttpRequestHead, PRE_AUTH_MAX_BODY_BYTES,
    linger_close_stream, percent_decode_path_segment, read_bounded_body_with_timeout,
    read_request_head_with_timeout, validate_loopback_host_header, validate_media_magic,
    write_json_response, write_raw_response, write_sse_headers,
};
use crate::service::{BridgeEvent, BridgeService, CaptureSession, RequestContext};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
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
const MAX_ACTIVE_CHUNK_UPLOADS: usize = 16;
const CHUNK_UPLOAD_TTL: Duration = Duration::from_secs(300);
const MAX_CHALLENGE_INFOS: usize = 128;
const MAX_AUTHORIZED_ENROLLS: usize = 64;
const AUTHORIZED_ENROLL_TTL: Duration = Duration::from_secs(300);

/// Configuration for [`BridgeServer`].
#[derive(Clone)]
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
    /// Maximum total concurrent TCP connections accepted by the server.
    pub max_total_connections: usize,
    /// Maximum concurrent pre-auth / long-poll requests (isolated from authenticated API permits).
    pub max_preauth_concurrency: usize,
    /// Maximum concurrent regular authenticated API requests (independent of SSE and pre-auth).
    pub max_api_concurrency: usize,
    /// Maximum concurrent SSE streams (independent of regular API).
    pub max_sse_concurrency: usize,
    /// Maximum interval (ms) between non-refreshing session expiry checks on open SSE streams.
    pub sse_liveness_check_ms: u64,
    /// Per-request deadline for receiving the full HTTP request line + headers (mitigates header slowloris).
    pub request_head_timeout: Duration,
    /// Per-request deadline for receiving the full HTTP request body (mitigates body slowloris).
    pub request_body_timeout: Duration,
    /// Per-write deadline for sending HTTP responses and SSE frames.
    pub write_timeout: Duration,
    /// Optional explicit origin hosting the `/auth` WebAuthn ceremony page (defaults to `http://localhost:<bridge_port>`).
    pub auth_origin: Option<String>,
    /// Optional single-use bootstrap token authorizing initial WebAuthn key enrollment when `enrolled_keys` is empty.
    pub enroll_bootstrap_token: Option<String>,
    /// Optional explicit bridge identifier returned by `/api/handshake`.
    pub bridge_id: String,
}

impl fmt::Debug for BridgeServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BridgeServerConfig")
            .field("bind_addr", &self.bind_addr)
            .field("bridge_token", &"[REDACTED]")
            .field("allow_origins", &self.allow_origins)
            .field("extension_ids", &self.extension_ids)
            .field("allow_mutations", &self.allow_mutations)
            .field("max_total_connections", &self.max_total_connections)
            .field("max_preauth_concurrency", &self.max_preauth_concurrency)
            .field("max_api_concurrency", &self.max_api_concurrency)
            .field("max_sse_concurrency", &self.max_sse_concurrency)
            .field("sse_liveness_check_ms", &self.sse_liveness_check_ms)
            .field("request_head_timeout", &self.request_head_timeout)
            .field("request_body_timeout", &self.request_body_timeout)
            .field("write_timeout", &self.write_timeout)
            .field("auth_origin", &self.auth_origin)
            .field(
                "enroll_bootstrap_token",
                &self.enroll_bootstrap_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("bridge_id", &self.bridge_id)
            .finish()
    }
}

impl Default for BridgeServerConfig {
    fn default() -> Self {
        Self {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            bridge_token: SecretBytes::new(format!("wwb-{}", random_hex(32)).into_bytes()),
            allow_origins: Vec::new(),
            extension_ids: Vec::new(),
            allow_mutations: false,
            max_total_connections: 128,
            max_preauth_concurrency: 16,
            max_api_concurrency: 32,
            max_sse_concurrency: 16,
            sse_liveness_check_ms: 200,
            request_head_timeout: DEFAULT_REQUEST_HEAD_TIMEOUT,
            request_body_timeout: DEFAULT_REQUEST_BODY_TIMEOUT,
            write_timeout: DEFAULT_WRITE_TIMEOUT,
            auth_origin: None,
            enroll_bootstrap_token: None,
            bridge_id: format!("bridge-{}", random_hex(8)),
        }
    }
}

#[derive(Clone, Eq, Hash, PartialEq)]
struct ChunkUploadKey {
    caller_origin: String,
    site: Option<String>,
    session_hash: String,
    upload_id: String,
}

struct ChunkUploadBuffer {
    mime_type: String,
    filename: Option<String>,
    total_chunks: usize,
    received: Vec<Option<Vec<u8>>>,
    total_bytes: usize,
    created_at: Instant,
}

#[derive(Clone)]
struct StoredChallengeInfo {
    summary: String,
    info: AuthChallengeInfo,
    allow_credential_ids: Vec<String>,
    expires_at: Instant,
}

#[derive(Clone, Debug)]
struct ScopedBridgeEvent {
    site: Option<String>,
    event: BridgeEvent,
}

#[derive(Clone, Copy, Debug)]
struct RevocationSignal {
    revoke_all: bool,
}

struct BridgeRuntime {
    native_key: SecretBytes,
    cfg: BridgeServerConfig,
    bound_origin: String,
    ceremony_origin: String,
    service: Arc<dyn BridgeService>,
    webauthn: Arc<WebAuthnManager>,
    preauth_permits: Arc<Semaphore>,
    api_permits: Arc<Semaphore>,
    sse_permits: Arc<Semaphore>,
    event_tx: broadcast::Sender<ScopedBridgeEvent>,
    revocation_tx: broadcast::Sender<RevocationSignal>,
    shutdown_tx: broadcast::Sender<()>,
    auth_notify: Arc<Notify>,
    challenge_infos: Mutex<HashMap<String, StoredChallengeInfo>>,
    chunk_uploads: Mutex<HashMap<ChunkUploadKey, ChunkUploadBuffer>>,
    profile_barrier: tokio::sync::RwLock<()>,
    enroll_bootstrap_token: Mutex<Option<SecretBytes>>,
    enroll_verify_in_flight: AtomicBool,
    authorized_enrolls: Mutex<HashMap<String, (String, Instant)>>,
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
        mut cfg: BridgeServerConfig,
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
        let ceremony_origin = match cfg.auth_origin.as_deref().map(str::trim) {
            Some(raw) if !raw.is_empty() => validate_loopback_origin(raw)
                .map_err(|e| BridgeError::Forbidden(format!("invalid auth_origin `{raw}`: {e}")))?,
            _ => localhost_origin_of(&bound_origin),
        };
        let enroll_bootstrap = cfg
            .enroll_bootstrap_token
            .take()
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| SecretBytes::new(s.as_bytes().to_vec()));

        let (event_tx, _) = broadcast::channel(256);
        let (revocation_tx, _) = broadcast::channel(64);
        let (shutdown_tx, mut shutdown_rx) = broadcast::channel(4);
        let connection_permits = Arc::new(Semaphore::new(cfg.max_total_connections.max(1)));

        let runtime = Arc::new(BridgeRuntime {
            native_key: SecretBytes::new(random_hex(32).into_bytes()),
            preauth_permits: Arc::new(Semaphore::new(cfg.max_preauth_concurrency.max(1))),
            api_permits: Arc::new(Semaphore::new(cfg.max_api_concurrency.max(1))),
            sse_permits: Arc::new(Semaphore::new(cfg.max_sse_concurrency.max(1))),
            cfg,
            bound_origin,
            ceremony_origin,
            service,
            webauthn,
            event_tx,
            revocation_tx,
            shutdown_tx: shutdown_tx.clone(),
            auth_notify: Arc::new(Notify::new()),
            challenge_infos: Mutex::new(HashMap::new()),
            chunk_uploads: Mutex::new(HashMap::new()),
            profile_barrier: tokio::sync::RwLock::new(()),
            enroll_bootstrap_token: Mutex::new(enroll_bootstrap),
            enroll_verify_in_flight: AtomicBool::new(false),
            authorized_enrolls: Mutex::new(HashMap::new()),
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
                                let Ok(conn_permit) = connection_permits.clone().try_acquire_owned() else {
                                    drop(stream);
                                    continue;
                                };
                                let rt = accept_rt.clone();
                                tokio::spawn(async move {
                                    let _conn_permit = conn_permit;
                                    let _ = handle_connection(stream, rt).await;
                                });
                            }
                            Err(e) => {
                                eprintln!("wingwalk-bridge: transient accept error: {e}");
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
            runtime,
            shutdown_tx,
            task,
        })
    }

    /// Private launch descriptor consumed exclusively by the native host.
    /// This separate key can authenticate the server, never a bearer request.
    pub fn native_descriptor(&self) -> SecretBytes {
        SecretBytes::new(
            serde_json::to_vec(&json!({
                "bridgeId":self.runtime.cfg.bridge_id,
                "addr":self.addr,
                "key":String::from_utf8_lossy(self.runtime.native_key.expose_secret())
            }))
            .expect("native discovery document"),
        )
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

    /// Canonical WebAuthn ceremony origin (`http://localhost:<port>` or configured `auth_origin`).
    #[must_use]
    pub fn ceremony_origin(&self) -> &str {
        &self.runtime.ceremony_origin
    }

    /// Publishes an unscoped push event to all matching `/api/events` SSE subscribers.
    pub fn publish_event(&self, event: BridgeEvent) -> usize {
        self.publish_event_for_site(None, event)
    }

    /// Publishes a site-scoped push event to matching `/api/events` SSE subscribers.
    pub fn publish_event_for_site(&self, site: Option<String>, event: BridgeEvent) -> usize {
        self.runtime
            .event_tx
            .send(ScopedBridgeEvent { site, event })
            .unwrap_or(0)
    }

    /// Notifies all open SSE streams to immediately re-check session liveness (called on logout).
    pub fn broadcast_revocation(&self) {
        let _ = self
            .runtime
            .revocation_tx
            .send(RevocationSignal { revoke_all: false });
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

fn origin_port(origin: &str) -> Option<&str> {
    origin
        .trim_end_matches('/')
        .rsplit_once(':')
        .map(|(_, p)| p)
        .filter(|p| p.parse::<u16>().is_ok())
}

fn localhost_origin_of(origin: &str) -> String {
    match origin_port(origin) {
        Some(port) => format!("http://localhost:{port}"),
        None => "http://localhost".to_owned(),
    }
}

fn normalize_origin(raw: &str) -> String {
    raw.trim().trim_end_matches('/').to_ascii_lowercase()
}

fn matches_loopback_port_alias(validated: &str, reference_origin: &str) -> bool {
    let Some(port) = origin_port(reference_origin) else {
        return false;
    };
    validated == format!("http://localhost:{port}")
        || validated == format!("http://127.0.0.1:{port}")
        || validated == format!("http://[::1]:{port}")
}

/// Checks whether a request `Origin` header is explicitly allowlisted (loopback bridge self,
/// configured `ceremony_origin`, configured `allow_origins`, or `chrome-extension://<allowlisted-id>`).
fn check_cors_origin(rt: &BridgeRuntime, head: &HttpRequestHead) -> Result<Option<String>> {
    let Some(raw_origin) = head.header("origin") else {
        return Ok(None);
    };
    let norm = normalize_origin(raw_origin);
    if norm == normalize_origin(&rt.bound_origin) || norm == normalize_origin(&rt.ceremony_origin) {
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
    // Also permit explicit loopback aliases (`localhost` / `127.0.0.1` / `[::1]`) matching either
    // our bound bridge port or our configured `/auth` ceremony origin port.
    if let Ok(validated) = validate_loopback_origin(raw_origin)
        && (matches_loopback_port_alias(&validated, &rt.bound_origin)
            || matches_loopback_port_alias(&validated, &rt.ceremony_origin))
    {
        return Ok(Some(raw_origin.trim().to_owned()));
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

impl AuthIdentity {
    fn capture_session(&self, rt: &BridgeRuntime) -> CaptureSession {
        let origin = self.caller_origin.clone();
        let site = self.site.clone();
        let id = hmac_sha256_hex(
            self.token_raw.as_bytes(),
            &serde_json::to_vec(&(&origin, &site)).expect("serializable session scope"),
        );
        let active: Arc<dyn Fn() -> bool + Send + Sync> = if self.is_webauthn_session {
            let token = SecretBytes::new(self.token_raw.as_bytes().to_vec());
            let manager = Arc::downgrade(&rt.webauthn);
            Arc::new(move || {
                manager.upgrade().is_some_and(|auth| {
                    std::str::from_utf8(token.expose_secret())
                        .is_ok_and(|token| auth.is_session_active(token, &origin, site.as_deref()))
                })
            })
        } else {
            Arc::new(|| true)
        };
        CaptureSession { id, active }
    }

    fn capture_context(self, rt: &BridgeRuntime) -> RequestContext {
        RequestContext {
            capture_session: Some(self.capture_session(rt)),
            page_origin: None,
            caller_origin: self.caller_origin,
            site: self.site,
            key_id: self.key_id,
            mutations_enabled: rt.cfg.allow_mutations,
        }
    }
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
    let session = if refresh_idle {
        rt.webauthn.validate_session(token, &caller_origin, site)
    } else {
        rt.webauthn.session_snapshot(token, &caller_origin, site)
    };
    if let Some(snap) = session {
        return Ok(AuthIdentity {
            caller_origin,
            site: snap.site,
            key_id: Some(snap.key_id),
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

fn required_result_commitment(body: &Value) -> Result<String> {
    let raw = body
        .get("resultChallenge")
        .and_then(Value::as_str)
        .ok_or_else(|| BridgeError::BadRequest("missing S256 resultChallenge".into()))?;
    normalize_pkce_challenge_to_hex(raw)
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

fn is_preauth_route(path: &str) -> bool {
    matches!(
        path,
        "/api/handshake"
            | "/api/auth/challenge"
            | "/api/auth/challenge-info"
            | "/api/auth/verify"
            | "/api/auth/result"
            | "/api/auth/enroll/challenge"
            | "/api/auth/enroll/verify"
    )
}

fn validate_canonical_id_value(raw: &str) -> Result<String> {
    let s = raw.trim();
    if s.is_empty()
        || s.len() > 128
        || s == "."
        || s.contains("..")
        || s.contains('/')
        || s.contains('\\')
        || s.bytes().any(|b| b < 0x20 || b == 0x7F)
    {
        return Err(BridgeError::BadRequest("invalid session id".into()));
    }
    Ok(s.to_owned())
}

fn allow_credential_descriptors(rt: &BridgeRuntime, allowed_ids: Option<&[String]>) -> Vec<Value> {
    rt.webauthn
        .enrolled_keys()
        .into_iter()
        .filter(|k| {
            allowed_ids
                .map(|ids| ids.iter().any(|id| id == &k.credential_id_b64url))
                .unwrap_or(true)
        })
        .map(|k| {
            json!({
                "type": "public-key",
                "id": k.credential_id_b64url,
                "transports": k.transports,
            })
        })
        .collect()
}

fn store_challenge_info(
    rt: &BridgeRuntime,
    cid: String,
    summary: String,
    info: AuthChallengeInfo,
    allow_credential_ids: Vec<String>,
    expires_in_secs: u64,
) {
    let now = Instant::now();
    let expires_at = now + Duration::from_secs(expires_in_secs.clamp(5, 600));
    let mut map = rt.challenge_infos.lock().unwrap_or_else(|e| e.into_inner());
    map.retain(|id, entry| entry.expires_at > now && rt.webauthn.is_challenge_pending(id));
    if map.len() >= MAX_CHALLENGE_INFOS
        && let Some(oldest_key) = map
            .iter()
            .min_by_key(|(_, v)| v.expires_at)
            .map(|(k, _)| k.clone())
    {
        map.remove(&oldest_key);
    }
    map.insert(
        cid,
        StoredChallengeInfo {
            summary,
            info,
            allow_credential_ids,
            expires_at,
        },
    );
}

fn verify_bootstrap_token(rt: &BridgeRuntime, head: &HttpRequestHead, body: &Value) -> Result<()> {
    let guard = rt
        .enroll_bootstrap_token
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let Some(expected) = guard.as_ref() else {
        return Err(BridgeError::Forbidden(
            "initial key enrollment requires a configured enroll_bootstrap_token".into(),
        ));
    };
    let presented = head
        .header("x-wingwalk-bootstrap-token")
        .or_else(|| body.get("bootstrapToken").and_then(Value::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| BridgeError::Unauthorized("missing enrollment bootstrap token".into()))?;
    if !ct_eq(presented.as_bytes(), expected.expose_secret()) {
        return Err(BridgeError::Unauthorized(
            "invalid enrollment bootstrap token".into(),
        ));
    }
    Ok(())
}

fn error_http_status(e: &BridgeError) -> (u16, &'static str) {
    e.http_status()
}

async fn handle_connection(mut stream: TcpStream, rt: Arc<BridgeRuntime>) -> Result<()> {
    // Native messaging proves server identity on this exact TCP connection
    // before the host forwards any bearer token. Bind the nonce to both socket
    // endpoints so an old listener cannot relay it to the current bridge.
    if !rt.cfg.extension_ids.is_empty() {
        use tokio::io::AsyncReadExt;
        let negotiate = async {
            let mut prefix = [0u8; 1];
            if stream.peek(&mut prefix).await? == 1 && prefix[0] == 0 {
                let mut nonce = [0u8; 33];
                stream.read_exact(&mut nonce).await?;
                let msg = format!(
                    "ww-nmh-v2:{}:{}:{}:{}",
                    rt.cfg.bridge_id,
                    stream.local_addr()?,
                    stream.peer_addr()?,
                    to_hex(&nonce[1..])
                );
                let proof = hmac_sha256_hex(rt.native_key.expose_secret(), msg.as_bytes());
                stream.write_all(proof.as_bytes()).await?;
            }
            Ok::<(), std::io::Error>(())
        };
        if !matches!(
            tokio::time::timeout(rt.cfg.request_head_timeout, negotiate).await,
            Ok(Ok(()))
        ) {
            return Ok(());
        }
    }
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
            linger_close_stream(&mut reader).await;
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
        linger_close_stream(&mut reader).await;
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
            linger_close_stream(&mut reader).await;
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
        let _ = reader.get_mut().shutdown().await;
        return Ok(());
    }

    // Separate permit pool for SSE streams vs pre-auth/long-poll vs authenticated API requests!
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
            let _ = reader.get_mut().shutdown().await;
            return Ok(());
        };
        return handle_sse_stream(&mut reader, &head, &rt, cors_origin.as_deref()).await;
    }

    let _permit = if is_preauth_route(&head.path) {
        match rt.preauth_permits.clone().try_acquire_owned() {
            Ok(p) => p,
            Err(_) => {
                let _ = write_json_response(
                    reader.get_mut(),
                    503,
                    "Service Unavailable",
                    cors_origin.as_deref(),
                    &json!({ "error": "pre-auth concurrency capacity reached", "protocolVersion": PROTOCOL_VERSION }),
                )
                .await;
                linger_close_stream(&mut reader).await;
                return Ok(());
            }
        }
    } else {
        match rt.api_permits.clone().try_acquire_owned() {
            Ok(p) => p,
            Err(_) => {
                let _ = write_json_response(
                    reader.get_mut(),
                    503,
                    "Service Unavailable",
                    cors_origin.as_deref(),
                    &json!({ "error": "API concurrency capacity reached", "protocolVersion": PROTOCOL_VERSION }),
                )
                .await;
                linger_close_stream(&mut reader).await;
                return Ok(());
            }
        }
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
            let _ = reader.get_mut().shutdown().await;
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
            if matches!(e, BridgeError::RetiredOperation) {
                body["operationRetired"] = json!(true);
            }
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
            if matches!(code, 400 | 401 | 403 | 405 | 413 | 431) && head.content_length > 0 {
                linger_close_stream(&mut reader).await;
            } else {
                let _ = reader.get_mut().shutdown().await;
            }
        }
    }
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

    let profile = rt.profile_barrier.read().await;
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

    let ctx = auth.capture_context(rt);

    let frame = rt.service.latest_surface_frame(ctx).await;
    drop(profile);
    match frame {
        Ok(Some(frame)) => {
            let mut resp_head = format!(
                "HTTP/1.1 200 OK\r\n\
                 Content-Type: {}\r\n\
                 Content-Length: {}\r\n\
                 {PROTOCOL_HEADER}: {PROTOCOL_VERSION}\r\n\
                 X-Wingwalk-Frame-Seq: {}\r\n\
                 X-Wingwalk-Frame-Width: {}\r\n\
                 X-Wingwalk-Frame-Height: {}\r\n\
                 Cache-Control: private, no-store\r\n\
                 X-Frame-Options: DENY\r\n\
                 Cross-Origin-Resource-Policy: same-origin\r\n\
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
                     Access-Control-Allow-Headers: Authorization, Content-Type, {PROTOCOL_HEADER}, X-Wingwalk-Filename, X-Wingwalk-Site, X-Wingwalk-Bootstrap-Token\r\n\
                     Access-Control-Expose-Headers: {PROTOCOL_HEADER}, X-Wingwalk-Frame-Seq, X-Wingwalk-Frame-Width, X-Wingwalk-Frame-Height\r\n"
                ));
            }
            resp_head.push_str("\r\n");
            let _ = tokio::time::timeout(rt.cfg.write_timeout, async {
                stream.write_all(resp_head.as_bytes()).await?;
                stream.write_all(&frame.bytes).await?;
                stream.flush().await
            })
            .await;
        }
        Ok(None) => {
            // RFC 9110 §8.6: MUST NOT include Content-Length on 204 No Content.
            let mut resp_head = format!(
                "HTTP/1.1 204 No Content\r\n\
                 {PROTOCOL_HEADER}: {PROTOCOL_VERSION}\r\n\
                 Cache-Control: private, no-store\r\n\
                 X-Frame-Options: DENY\r\n\
                 Cross-Origin-Resource-Policy: same-origin\r\n\
                 X-Content-Type-Options: nosniff\r\n\
                 Referrer-Policy: no-referrer\r\n\
                 Vary: Origin\r\n\
                 Connection: close\r\n"
            );
            if let Some(origin) = cors_origin {
                resp_head.push_str(&format!(
                    "Access-Control-Allow-Origin: {origin}\r\n\
                     Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n\
                     Access-Control-Allow-Headers: Authorization, Content-Type, {PROTOCOL_HEADER}, X-Wingwalk-Filename, X-Wingwalk-Site, X-Wingwalk-Bootstrap-Token\r\n\
                     Access-Control-Expose-Headers: {PROTOCOL_HEADER}, X-Wingwalk-Frame-Seq, X-Wingwalk-Frame-Width, X-Wingwalk-Frame-Height\r\n"
                ));
            }
            resp_head.push_str("\r\n");
            let _ = tokio::time::timeout(rt.cfg.write_timeout, async {
                stream.write_all(resp_head.as_bytes()).await?;
                stream.flush().await
            })
            .await;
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

    // Subscribe within the same profile as the session check. The stream
    // cannot hold this guard for its whole lifetime, so revocation closes it.
    let profile = rt.profile_barrier.read().await;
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
    drop(profile);
    let mut shutdown_rx = rt.shutdown_tx.subscribe();
    let _sse_guard = SseClientGuard::acquire(&rt.sse_clients_active);
    let check_period = Duration::from_millis(rt.cfg.sse_liveness_check_ms.clamp(50, 500));
    let mut liveness_tick = tokio::time::interval(check_period);
    liveness_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let stream = reader.get_mut();
    write_sse_headers(stream, cors_origin).await?;
    if tokio::time::timeout(rt.cfg.write_timeout, async {
        stream.write_all(b": connected\n\n").await?;
        stream.flush().await
    })
    .await
    .is_err()
    {
        return Ok(());
    }

    let mut keepalive_counter: u32 = 0;

    loop {
        tokio::select! {
            biased;
            _ = shutdown_rx.recv() => break,
            // 1. Instant logout / revocation wakeup -> close SSE within milliseconds!
            sig = revoke_rx.recv() => {
                let revoked = if auth.is_webauthn_session {
                    !rt.webauthn.is_session_active(
                        &auth.token_raw,
                        &auth.caller_origin,
                        auth.site.as_deref(),
                    )
                } else {
                    !matches!(sig, Ok(RevocationSignal { revoke_all: false }))
                };
                if revoked {
                    let _ = tokio::time::timeout(rt.cfg.write_timeout, async {
                        stream.write_all(b"event: unauthorized\ndata: {\"reason\":\"session_revoked\"}\n\n").await?;
                        stream.flush().await
                    }).await;
                    break;
                }
            }
            // 2. Periodic non-refreshing session expiry check (guaranteed <= 1s disconnect on TTL/idle expiry).
            _ = liveness_tick.tick() => {
                if auth.is_webauthn_session
                    && !rt.webauthn.is_session_active(
                        &auth.token_raw,
                        &auth.caller_origin,
                        auth.site.as_deref(),
                    )
                {
                    let _ = tokio::time::timeout(rt.cfg.write_timeout, async {
                        stream.write_all(b"event: unauthorized\ndata: {\"reason\":\"session_expired\"}\n\n").await?;
                        stream.flush().await
                    }).await;
                    break;
                }
                keepalive_counter = keepalive_counter.wrapping_add(1);
                if keepalive_counter.is_multiple_of(50) {
                    let write_ok = matches!(
                        tokio::time::timeout(rt.cfg.write_timeout, async {
                            stream.write_all(b": keep-alive\n\n").await?;
                            stream.flush().await
                        }).await,
                        Ok(Ok(()))
                    );
                    if !write_ok {
                        break;
                    }
                }
            }
            // 3. Push event broadcast (zero 250ms polling!), scoped by site and canonical_id.
            evt = event_rx.recv() => {
                match evt {
                    Ok(scoped) => {
                        let site_matches = match (&auth.site, &scoped.site) {
                            (Some(want), Some(got)) => want == got,
                            (None, Some(_)) => !auth.is_webauthn_session,
                            _ => true,
                        };
                        let cid_matches = match (&canonical_filter, &scoped.event.canonical_id) {
                            (Some(want), Some(got)) => want == got,
                            _ => true,
                        };
                        if site_matches && cid_matches {
                            let ev_name = scoped.event.event_name.replace(['\r', '\n'], "");
                            let ev_data = scoped.event.data_json.replace(['\r', '\n'], " ");
                            let frame = format!("event: {ev_name}\ndata: {ev_data}\n\n");
                            let write_ok = matches!(
                                tokio::time::timeout(rt.cfg.write_timeout, async {
                                    stream.write_all(frame.as_bytes()).await?;
                                    stream.flush().await
                                }).await,
                                Ok(Ok(()))
                            );
                            if !write_ok {
                                break;
                            }
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        let write_ok = matches!(
                            tokio::time::timeout(rt.cfg.write_timeout, async {
                                stream.write_all(b"event: resync\ndata: {\"lagged\":true}\n\n").await?;
                                stream.flush().await
                            }).await,
                            Ok(Ok(()))
                        );
                        if !write_ok {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        }
    }
    let _ = stream.shutdown().await;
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
        capture_session: None,
        page_origin: None,
        caller_origin: auth.caller_origin.clone(),
        site: auth.site.clone(),
        key_id: auth.key_id.clone(),
        mutations_enabled: rt.cfg.allow_mutations,
    };
    let wysiwys = if intent == ActionIntent::EnrollKey {
        crate::service::ChallengeWysiwysContext {
            site: ctx.site.clone().unwrap_or_default(),
            canonical_id: "enroll:key".into(),
            summary: "Register an additional WebAuthn key for Wingwalk".into(),
            risk_tier: RiskTier::T3CriticalBlastRadius,
            ..Default::default()
        }
    } else if intent == ActionIntent::Gate1Revert && body.get("backupId").is_some() {
        rt.service.undo_context(ctx, body.clone()).await?
    } else {
        rt.service
            .challenge_context(ctx, intent, canonical_id.map(str::to_owned))
            .await?
    };
    // Server-computed WYSIWYS `site` and `artifact_digest` are authoritative: reject client mismatch.
    let client_site = body
        .get("site")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if !wysiwys.site.is_empty()
        && let Some(cs) = client_site
        && cs != wysiwys.site
    {
        return Err(BridgeError::BadRequest(format!(
            "site `{cs}` does not match authoritative WYSIWYS site `{}`",
            wysiwys.site
        )));
    }
    if !wysiwys.site.is_empty() && auth.site.as_ref().is_some_and(|site| site != &wysiwys.site) {
        return Err(BridgeError::Forbidden(
            "authenticated site does not match active project".into(),
        ));
    }
    let effective_site = if !wysiwys.site.is_empty() {
        Some(wysiwys.site.clone())
    } else {
        auth.site.clone().or_else(|| client_site.map(str::to_owned))
    };

    let effective_canonical = if !wysiwys.canonical_id.is_empty() {
        if let Some(cid) = canonical_id
            && !cid.is_empty()
            && cid != wysiwys.canonical_id
        {
            return Err(BridgeError::BadRequest(format!(
                "canonicalId `{cid}` does not match authoritative WYSIWYS canonicalId `{}`",
                wysiwys.canonical_id
            )));
        }
        Some(wysiwys.canonical_id.clone())
    } else {
        canonical_id.map(str::to_owned)
    };

    let client_digest = artifact_digest.map(str::trim).filter(|s| !s.is_empty());
    if !wysiwys.artifact_digest.is_empty()
        && let Some(cd) = client_digest
        && cd != wysiwys.artifact_digest
    {
        return Err(BridgeError::BadRequest(format!(
            "artifactDigest `{cd}` does not match authoritative WYSIWYS digest"
        )));
    }
    let effective_digest = if !wysiwys.artifact_digest.is_empty() {
        Some(wysiwys.artifact_digest.clone())
    } else {
        client_digest.map(str::to_owned)
    };
    let effective_risk = wysiwys.risk_tier.max(required_risk);

    if let Some(tok) = presented {
        let receipt = rt.webauthn.consume_gate_approval_for_origin(
            tok,
            &auth.caller_origin,
            intent,
            effective_site.as_deref(),
            effective_canonical.as_deref(),
            effective_digest.as_deref(),
            effective_risk,
        )?;
        if receipt.action_binding.as_deref() != Some(wysiwys.binding_digest().as_str()) {
            return Err(BridgeError::Forbidden(
                "approved action changed, request a new approval".into(),
            ));
        }
        return Ok(Ok(Some(receipt)));
    }

    // No gate approval token yet -> issue a WYSIWYS challenge and return HTTP 202 `gateRequired`.
    let pkce_hex = required_result_commitment(body)?;
    let issued = rt.webauthn.issue_bound_challenge(
        ChallengeIssueRequest {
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
            ceremony_origin: rt.ceremony_origin.clone(),
            caller_origin: auth.caller_origin.clone(),
            result_challenge_sha256_hex: Some(pkce_hex),
        },
        Some(wysiwys.binding_digest()),
    )?;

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
    store_challenge_info(
        rt,
        issued.request_id.clone(),
        issued.summary,
        info,
        issued.allow_credential_ids,
        issued.expires_in_secs,
    );

    let auth_url = format!("{}/auth?cid={}", rt.ceremony_origin, issued.request_id);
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
    // A request can authenticate, stall while streaming its body and then
    // submit an operation to a different profile. Hold a shared lease until
    // dispatch completes. Pre-auth ceremonies acquire theirs after the small
    // body arrives, and result long polls must never hold up a switch.
    let _profile = if head.path == "/api/studio/profile" || is_preauth_route(&head.path) {
        None
    } else {
        Some(rt.profile_barrier.read().await)
    };
    match head.path.as_str() {
        // ------------------------------------------------------------------
        // Unauthenticated / Pre-Auth Routes (STRICT 16 KiB body cap!)
        // ------------------------------------------------------------------
        "/api/handshake" => {
            // Chromium can omit Origin on host-permitted extension GETs. Accept
            // a bodyless POST only for an allowlisted extension's scoped proof.
            // The CORS check above and the session match below remain mandatory.
            let caller_origin = effective_caller_origin(rt, head);
            let extension_proof = head.method == "POST"
                && caller_origin.starts_with("chrome-extension://")
                && head.content_length == 0
                && head.query.contains_key("sessionHint")
                && head.query.contains_key("site");
            if head.method != "GET" && !extension_proof {
                return Err(BridgeError::MethodNotAllowed(
                    "/api/handshake requires GET or a scoped extension POST".into(),
                ));
            }
            let nonce = head
                .query
                .get("nonce")
                .map(String::as_str)
                .map(str::trim)
                .filter(|s| {
                    s.len() >= 16
                        && s.len() <= 128
                        && s.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                })
                .ok_or_else(|| {
                    BridgeError::BadRequest(
                        "nonce query parameter must be 16..128 characters in [A-Za-z0-9_-]".into(),
                    )
                })?;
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
            let (proof, hkdf_binding) = if let Some(hint) = head.query.get("sessionHint") {
                rt.webauthn
                    .handshake_proof(hint, &caller_origin, site, nonce)?
            } else {
                (proof, to_hex(derived.expose_secret()))
            };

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
            let _profile = rt.profile_barrier.read().await;
            let intent_str = body
                .get("intent")
                .and_then(Value::as_str)
                .unwrap_or("session:unlock");
            let intent = ActionIntent::parse(intent_str)?;
            if intent == ActionIntent::EnrollKey {
                return Err(BridgeError::BadRequest(
                    "use /api/auth/enroll/challenge".into(),
                ));
            }
            // Only `session:unlock` may be initiated unauthenticated; all Gate 1/2 intents require auth.
            let authed = if intent != ActionIntent::SessionUnlock {
                Some(authenticate_request(rt, head, None, true)?)
            } else {
                None
            };
            let caller_origin = authed
                .as_ref()
                .map(|a| a.caller_origin.clone())
                .unwrap_or_else(|| effective_caller_origin(rt, head));
            let canonical_id = body
                .get("canonicalId")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let pkce_hex = required_result_commitment(&body)?;
            let client_site = body
                .get("site")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let client_digest = body
                .get("artifactDigest")
                .or_else(|| body.get("patchSha256"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);

            let wysiwys = rt
                .service
                .challenge_context(
                    RequestContext {
                        capture_session: None,
                        page_origin: None,
                        caller_origin: caller_origin.clone(),
                        site: client_site
                            .clone()
                            .or_else(|| authed.as_ref().and_then(|a| a.site.clone())),
                        key_id: authed.as_ref().and_then(|a| a.key_id.clone()),
                        mutations_enabled: rt.cfg.allow_mutations,
                    },
                    intent,
                    canonical_id.clone(),
                )
                .await?;

            // Server-computed `wysiwys.site` and `wysiwys.artifact_digest` are authoritative.
            if !wysiwys.site.is_empty()
                && let Some(ref cs) = client_site
                && cs != &wysiwys.site
            {
                return Err(BridgeError::BadRequest(format!(
                    "site `{cs}` does not match authoritative WYSIWYS site `{}`",
                    wysiwys.site
                )));
            }
            if !wysiwys.artifact_digest.is_empty()
                && let Some(ref cd) = client_digest
                && cd != &wysiwys.artifact_digest
            {
                return Err(BridgeError::BadRequest(
                    "artifactDigest does not match authoritative WYSIWYS digest".into(),
                ));
            }
            if !wysiwys.site.is_empty()
                && authed
                    .as_ref()
                    .and_then(|auth| auth.site.as_ref())
                    .is_some_and(|site| site != &wysiwys.site)
            {
                return Err(BridgeError::Forbidden(
                    "authenticated site does not match active project".into(),
                ));
            }
            let site_val = if !wysiwys.site.is_empty() {
                Some(wysiwys.site.clone())
            } else {
                client_site
            };
            let digest_val = if !wysiwys.artifact_digest.is_empty() {
                Some(wysiwys.artifact_digest.clone())
            } else {
                client_digest
            };

            let issued = rt.webauthn.issue_bound_challenge(
                ChallengeIssueRequest {
                    intent,
                    site: site_val.clone(),
                    canonical_id: if !wysiwys.canonical_id.is_empty() {
                        Some(wysiwys.canonical_id.clone())
                    } else {
                        canonical_id.clone()
                    },
                    artifact_digest: digest_val.clone(),
                    risk_tier: wysiwys.risk_tier,
                    summary: if wysiwys.summary.is_empty() {
                        format!("Authorize {}", intent.as_str())
                    } else {
                        wysiwys.summary.clone()
                    },
                    rp_id: "localhost".to_owned(),
                    ceremony_origin: rt.ceremony_origin.clone(),
                    caller_origin,
                    result_challenge_sha256_hex: Some(pkce_hex),
                },
                Some(wysiwys.binding_digest()),
            )?;

            let info = AuthChallengeInfo {
                protocol_version: PROTOCOL_VERSION,
                challenge_id: issued.request_id.clone(),
                intent: intent.as_str().to_owned(),
                site: site_val.unwrap_or_else(|| "session".to_owned()),
                canonical_id: if !wysiwys.canonical_id.is_empty() {
                    wysiwys.canonical_id
                } else {
                    canonical_id.unwrap_or_default()
                },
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
            let allow_creds = allow_credential_descriptors(rt, Some(&issued.allow_credential_ids));
            store_challenge_info(
                rt,
                issued.request_id.clone(),
                issued.summary,
                info.clone(),
                issued.allow_credential_ids,
                issued.expires_in_secs,
            );

            let auth_url = format!("{}/auth?cid={}", rt.ceremony_origin, issued.request_id);
            let mut resp =
                serde_json::to_value(&info).map_err(|e| BridgeError::Internal(e.to_string()))?;
            if let Some(obj) = resp.as_object_mut() {
                obj.insert("authUrl".into(), json!(auth_url));
                obj.insert("rpId".into(), json!(issued.rp_id));
                obj.insert("allowCredentials".into(), Value::Array(allow_creds));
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
            let now = Instant::now();
            let stored = {
                let mut map = rt.challenge_infos.lock().unwrap_or_else(|e| e.into_inner());
                map.retain(|id, e| e.expires_at > now && rt.webauthn.is_challenge_pending(id));
                map.get(cid).cloned()
            }
            .filter(|_| rt.webauthn.is_challenge_pending(cid))
            .ok_or_else(|| BridgeError::NotFound("challenge not found or expired".into()))?;

            let mut resp = serde_json::to_value(&stored.info)
                .map_err(|e| BridgeError::Internal(e.to_string()))?;
            let allow_creds = allow_credential_descriptors(rt, Some(&stored.allow_credential_ids));
            if let Some(obj) = resp.as_object_mut() {
                obj.insert("rpId".into(), json!("localhost"));
                obj.insert("summary".into(), json!(stored.summary));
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
            let _profile = rt.profile_barrier.read().await;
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
                // Pre-arm Notify BEFORE checking take_result so a concurrent /api/auth/verify
                // notify_waiters() can never cause a lost wakeup!
                let notified = rt.auth_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();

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
                                "site": completed.site,
                                "bridgeId": rt.cfg.bridge_id,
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
                        let still_pending = rt.webauthn.is_challenge_pending(cid);
                        if !still_pending {
                            let mut map =
                                rt.challenge_infos.lock().unwrap_or_else(|e| e.into_inner());
                            map.remove(cid);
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
                        let _ = tokio::time::timeout(rem, notified).await;
                    }
                    Err(e) => return Err(BridgeError::Auth(e)),
                }
            }
        }

        "/api/auth/enroll/challenge" => {
            require_post(head)?;
            let body = read_json_body(
                reader,
                head,
                PRE_AUTH_MAX_BODY_BYTES,
                rt.cfg.request_body_timeout,
            )
            .await?;
            let _profile = rt.profile_barrier.read().await;
            let has_enrolled = !rt.webauthn.needs_enrollment();
            let caller_origin = if !has_enrolled {
                verify_bootstrap_token(rt, head, &body)?;
                effective_caller_origin(rt, head)
            } else {
                let auth = authenticate_request(rt, head, None, true)?;
                if !auth.is_webauthn_session {
                    return Err(BridgeError::Unauthorized(
                        "enrolling additional keys requires an active WebAuthn session".into(),
                    ));
                }
                match enforce_or_issue_gate(
                    rt,
                    &auth,
                    ActionIntent::EnrollKey,
                    Some("enroll:key"),
                    None,
                    RiskTier::T3CriticalBlastRadius,
                    &body,
                )
                .await?
                {
                    Ok(_receipt) => auth.caller_origin,
                    Err(gate_payload) => return Ok((202, "Accepted", gate_payload)),
                }
            };
            if !rt.webauthn.enrollment_ready() {
                return Err(BridgeError::Forbidden("configure trusted attestation roots or pinned leaf SHA-256 fingerprints in [webauthn] before enrollment".into()));
            }
            let issued = rt.webauthn.issue_enroll_challenge(
                "localhost",
                &rt.ceremony_origin,
                &caller_origin,
            )?;
            if has_enrolled {
                let now = Instant::now();
                let mut map = rt
                    .authorized_enrolls
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                map.retain(|_, (_, exp)| *exp > now);
                if map.len() >= MAX_AUTHORIZED_ENROLLS
                    && let Some(oldest) = map
                        .iter()
                        .min_by_key(|(_, (_, exp))| *exp)
                        .map(|(k, _)| k.clone())
                {
                    map.remove(&oldest);
                }
                map.insert(
                    issued.request_id.clone(),
                    (caller_origin, now + AUTHORIZED_ENROLL_TTL),
                );
            }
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
            let _profile = rt.profile_barrier.read().await;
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

            // Serialize enrollment verification so single-use bootstrap tokens cannot race.
            if rt
                .enroll_verify_in_flight
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                return Err(BridgeError::TooManyRequests(
                    "another key enrollment verification is already in progress".into(),
                ));
            }
            struct EnrollInFlightGuard<'a>(&'a AtomicBool);
            impl Drop for EnrollInFlightGuard<'_> {
                fn drop(&mut self) {
                    self.0.store(false, Ordering::Release);
                }
            }
            let _in_flight = EnrollInFlightGuard(&rt.enroll_verify_in_flight);

            let initial_bootstrap = rt.webauthn.needs_enrollment();
            if initial_bootstrap {
                verify_bootstrap_token(rt, head, &body)?;
            } else {
                let auth = authenticate_request(rt, head, None, true)?;
                if !auth.is_webauthn_session {
                    return Err(BridgeError::Unauthorized(
                        "enrolling additional keys requires an active WebAuthn session".into(),
                    ));
                }
                let preauthorized = {
                    let now = Instant::now();
                    let mut map = rt
                        .authorized_enrolls
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    map.retain(|_, (_, exp)| *exp > now);
                    matches!(map.get(req_id), Some((orig, _)) if orig == &auth.caller_origin)
                        && map.remove(req_id).is_some()
                };
                if !preauthorized {
                    match enforce_or_issue_gate(
                        rt,
                        &auth,
                        ActionIntent::EnrollKey,
                        Some("enroll:key"),
                        None,
                        RiskTier::T3CriticalBlastRadius,
                        &body,
                    )
                    .await?
                    {
                        Ok(_receipt) => {}
                        Err(gate_payload) => return Ok((202, "Accepted", gate_payload)),
                    }
                }
            }

            let key = rt.webauthn.complete_registration(
                req_id,
                label,
                att_obj,
                client_data,
                &transports,
            )?;
            if initial_bootstrap {
                // Atomically consume & zeroize single-use bootstrap token on success.
                let mut guard = rt
                    .enroll_bootstrap_token
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                let _ = guard.take();
            }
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
            // Authenticate BEFORE reading body so unauthenticated callers cannot hold body timeouts.
            let auth = authenticate_request(rt, head, None, false)?;
            let _body = read_json_body(
                reader,
                head,
                PRE_AUTH_MAX_BODY_BYTES,
                rt.cfg.request_body_timeout,
            )
            .await?;
            let revoked = if auth.is_webauthn_session {
                rt.webauthn.revoke_session(&auth.token_raw)
            } else {
                rt.webauthn.revoke_all_sessions() > 0
            };
            // Immediately wake all SSE streams so revoked/static sessions disconnect << 1s!
            let _ = rt.revocation_tx.send(RevocationSignal {
                revoke_all: !auth.is_webauthn_session,
            });
            rt.service.release_capture(auth.capture_session(rt)).await?;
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
            let body = if head.method == "POST" {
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
                capture_session: None,
                page_origin: body
                    .get("pageOrigin")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                caller_origin: auth.caller_origin,
                site: auth.site,
                key_id: auth.key_id,
                mutations_enabled: rt.cfg.allow_mutations,
            };
            let mut val = rt.service.health(ctx).await?;
            if let Some(obj) = val.as_object_mut() {
                obj.insert("bridgeId".into(), json!(rt.cfg.bridge_id));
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
            let auth = authenticate_request(rt, head, None, false)?;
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
                    capture_session: None,
                    page_origin: None,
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
            let auth = authenticate_request(rt, head, None, false)?;
            let raw_id = if head.method == "POST" {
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
            let canonical_id = validate_canonical_id_value(&raw_id)?;

            let val = rt
                .service
                .get_session(
                    RequestContext {
                        capture_session: None,
                        page_origin: None,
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
            let raw_id = body
                .get("canonicalId")
                .or_else(|| body.get("id"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| BridgeError::BadRequest("missing canonicalId".into()))?;
            let canonical_id = validate_canonical_id_value(raw_id)?;
            let event_site = auth.site.clone();
            let val = rt
                .service
                .delete_session(
                    RequestContext {
                        capture_session: None,
                        page_origin: None,
                        caller_origin: auth.caller_origin,
                        site: auth.site,
                        key_id: auth.key_id,
                        mutations_enabled: rt.cfg.allow_mutations,
                    },
                    canonical_id.clone(),
                )
                .await?;
            let _ = rt.event_tx.send(ScopedBridgeEvent {
                site: event_site,
                event: BridgeEvent {
                    canonical_id: Some(canonical_id),
                    event_name: "session".into(),
                    data_json: val.to_string(),
                },
            });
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
                    auth.capture_context(rt),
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

            let upload_key = ChunkUploadKey {
                caller_origin: auth.caller_origin.clone(),
                site: auth.site.clone(),
                session_hash: wingwalk_core::crypto::sha256_hex(auth.token_raw.as_bytes()),
                upload_id: upload_id.clone(),
            };
            let assembled: Option<(String, Option<String>, Vec<u8>)> = {
                let now = Instant::now();
                let mut map = rt.chunk_uploads.lock().unwrap_or_else(|e| e.into_inner());
                map.retain(|_, buf| {
                    now.saturating_duration_since(buf.created_at) < CHUNK_UPLOAD_TTL
                });
                if !map.contains_key(&upload_key) && map.len() >= MAX_ACTIVE_CHUNK_UPLOADS {
                    return Err(BridgeError::TooManyRequests(
                        "too many concurrent in-flight chunked media uploads".into(),
                    ));
                }
                let entry = map
                    .entry(upload_key.clone())
                    .or_insert_with(|| ChunkUploadBuffer {
                        mime_type: mime_type.clone(),
                        filename: filename.clone(),
                        total_chunks,
                        received: vec![None; total_chunks],
                        total_bytes: 0,
                        created_at: now,
                    });
                if entry.total_chunks != total_chunks {
                    return Err(BridgeError::BadRequest("mismatched totalChunks".into()));
                }
                if entry.received[chunk_index].is_none() {
                    let next_total = entry.total_bytes.saturating_add(chunk_bytes.len());
                    if next_total > AUTH_MEDIA_MAX_BODY_BYTES {
                        map.remove(&upload_key);
                        return Err(BridgeError::PayloadTooLarge(
                            "chunked media upload exceeded 16 MiB".into(),
                        ));
                    }
                    entry.total_bytes = next_total;
                    entry.received[chunk_index] = Some(chunk_bytes);
                }
                if entry.received.iter().all(Option::is_some) {
                    let done = map.remove(&upload_key).expect("entry present");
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
                        auth.capture_context(rt),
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

        "/api/undo/history" => {
            require_post(head)?;
            let auth = authenticate_request(rt, head, None, false)?;
            let body = read_json_body(
                reader,
                head,
                PRE_AUTH_MAX_BODY_BYTES,
                rt.cfg.request_body_timeout,
            )
            .await?;
            let ctx = RequestContext {
                capture_session: None,
                page_origin: None,
                caller_origin: auth.caller_origin,
                site: auth.site,
                key_id: auth.key_id,
                mutations_enabled: rt.cfg.allow_mutations,
            };
            let history = rt.service.undo_history(ctx, body).await?;
            Ok((200, "OK", history))
        }
        "/api/jobs" | "/api/jobs/cancel" => {
            require_post(head)?;
            let auth = authenticate_request(rt, head, None, head.path == "/api/jobs/cancel")?;
            let body = read_json_body(
                reader,
                head,
                PRE_AUTH_MAX_BODY_BYTES,
                rt.cfg.request_body_timeout,
            )
            .await?;
            if !body.is_object() {
                return Err(BridgeError::BadRequest("expected job lookup object".into()));
            }
            let val = rt
                .service
                .jobs(
                    RequestContext {
                        capture_session: None,
                        page_origin: None,
                        caller_origin: auth.caller_origin,
                        site: auth.site,
                        key_id: auth.key_id,
                        mutations_enabled: rt.cfg.allow_mutations,
                    },
                    body,
                    head.path == "/api/jobs/cancel",
                )
                .await?;
            Ok((200, "OK", val))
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
            let event_site = auth.site.clone();
            let val = rt.service.explain(auth.capture_context(rt), body).await?;
            let cid = val
                .get("canonicalId")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let _ = rt.event_tx.send(ScopedBridgeEvent {
                site: event_site,
                event: BridgeEvent {
                    canonical_id: cid,
                    event_name: "session".into(),
                    data_json: val.to_string(),
                },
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
            let event_site = auth.site.clone();
            let val = rt
                .service
                .stage_repair(
                    RequestContext {
                        capture_session: None,
                        page_origin: None,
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
            let _ = rt.event_tx.send(ScopedBridgeEvent {
                site: event_site,
                event: BridgeEvent {
                    canonical_id: cid,
                    event_name: "repair".into(),
                    data_json: val.to_string(),
                },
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
                    let event_site = auth.site.clone();
                    let fallback_cid = canonical_id.map(str::to_owned);
                    let val = rt
                        .service
                        .approve_repair(
                            RequestContext {
                                capture_session: None,
                                page_origin: None,
                                caller_origin: auth.caller_origin,
                                site: auth.site,
                                key_id: auth.key_id,
                                mutations_enabled: rt.cfg.allow_mutations,
                            },
                            body,
                            receipt,
                        )
                        .await?;
                    let cid = val
                        .get("canonicalId")
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                        .or(fallback_cid);
                    let _ = rt.event_tx.send(ScopedBridgeEvent {
                        site: event_site,
                        event: BridgeEvent {
                            canonical_id: cid,
                            event_name: "repair".into(),
                            data_json: val.to_string(),
                        },
                    });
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
            let event_site = auth.site.clone();
            let fallback_cid = body
                .get("canonicalId")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let val = rt
                .service
                .reject_repair(
                    RequestContext {
                        capture_session: None,
                        page_origin: None,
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
                .map(str::to_owned)
                .or(fallback_cid);
            let _ = rt.event_tx.send(ScopedBridgeEvent {
                site: event_site,
                event: BridgeEvent {
                    canonical_id: cid,
                    event_name: "repair".into(),
                    data_json: val.to_string(),
                },
            });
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
                    let event_site = auth.site.clone();
                    let fallback_cid = canonical_id.map(str::to_owned);
                    let val = rt
                        .service
                        .revert_repair(
                            RequestContext {
                                capture_session: None,
                                page_origin: None,
                                caller_origin: auth.caller_origin,
                                site: auth.site,
                                key_id: auth.key_id,
                                mutations_enabled: rt.cfg.allow_mutations,
                            },
                            body,
                            receipt,
                        )
                        .await?;
                    let cid = val
                        .get("canonicalId")
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                        .or(fallback_cid);
                    let _ = rt.event_tx.send(ScopedBridgeEvent {
                        site: event_site,
                        event: BridgeEvent {
                            canonical_id: cid,
                            event_name: "repair".into(),
                            data_json: val.to_string(),
                        },
                    });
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
                    let event_site = auth.site.clone();
                    let fallback_cid = canonical_id.map(str::to_owned);
                    let val = rt
                        .service
                        .deploy(
                            RequestContext {
                                capture_session: None,
                                page_origin: None,
                                caller_origin: auth.caller_origin,
                                site: auth.site,
                                key_id: auth.key_id,
                                mutations_enabled: rt.cfg.allow_mutations,
                            },
                            body,
                            receipt,
                        )
                        .await?;
                    let cid = val
                        .get("canonicalId")
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                        .or(fallback_cid);
                    let _ = rt.event_tx.send(ScopedBridgeEvent {
                        site: event_site,
                        event: BridgeEvent {
                            canonical_id: cid,
                            event_name: "deploy".into(),
                            data_json: val.to_string(),
                        },
                    });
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
                    capture_session: None,
                    page_origin: None,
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
            let auth = authenticate_request(rt, head, None, false)?;
            let val = rt.service.studio_state(auth.capture_context(rt)).await?;
            Ok((200, "OK", val))
        }

        "/api/studio/profile" => {
            require_post(head)?;
            authenticate_request(rt, head, None, false)?;
            let body = read_json_body(
                reader,
                head,
                AUTH_JSON_MAX_BODY_BYTES,
                rt.cfg.request_body_timeout,
            )
            .await?;
            // A long-running job stays in its original workspace. Fail quickly
            // when busy, and reauthenticate after any concurrent switch.
            let _switch =
                tokio::time::timeout(Duration::from_millis(500), rt.profile_barrier.write())
                    .await
                    .map_err(|_| {
                        BridgeError::ServiceUnavailable(
                            "project is busy, finish pending requests before switching".into(),
                        )
                    })?;
            let auth = authenticate_request(rt, head, None, true)?;
            let val = rt
                .service
                .switch_studio_profile(
                    RequestContext {
                        capture_session: None,
                        page_origin: None,
                        caller_origin: auth.caller_origin,
                        site: auth.site,
                        key_id: auth.key_id,
                        mutations_enabled: rt.cfg.allow_mutations,
                    },
                    body,
                )
                .await?;
            // Invalidate all authority tied to the previous project, including
            // approvals that have not yet been picked up by the client.
            rt.webauthn.revoke_all_sessions();
            rt.challenge_infos
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clear();
            rt.authorized_enrolls
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clear();
            rt.chunk_uploads
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clear();
            let _ = rt.revocation_tx.send(RevocationSignal { revoke_all: true });
            rt.auth_notify.notify_waiters();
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
            let event_site = auth.site.clone();
            let val = rt
                .service
                .watch_start(auth.capture_context(rt), body)
                .await?;
            let _ = rt.event_tx.send(ScopedBridgeEvent {
                site: event_site,
                event: BridgeEvent {
                    canonical_id: None,
                    event_name: "watch".into(),
                    data_json: json!({"watchLive": val["watchLive"]}).to_string(),
                },
            });
            Ok((200, "OK", val))
        }

        "/api/watch/event" | "/api/watch/heartbeat" => {
            require_post(head)?;
            let heartbeat = head.path == "/api/watch/heartbeat";
            let auth = authenticate_request(rt, head, None, !heartbeat)?;
            let body = read_json_body(
                reader,
                head,
                AUTH_JSON_MAX_BODY_BYTES,
                rt.cfg.request_body_timeout,
            )
            .await?;
            let body = if heartbeat {
                json!({"watchId": body.get("watchId"), "heartbeat": true})
            } else {
                body
            };
            let val = rt
                .service
                .watch_event(auth.capture_context(rt), body)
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
            let event_site = auth.site.clone();
            let val = rt
                .service
                .watch_stop(auth.capture_context(rt), body)
                .await?;
            let _ = rt.event_tx.send(ScopedBridgeEvent {
                site: event_site,
                event: BridgeEvent {
                    canonical_id: None,
                    event_name: "watch".into(),
                    data_json: json!({"watchLive": val["watchLive"]}).to_string(),
                },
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
            let event_site = auth.site.clone();
            let val = rt
                .service
                .watch_panic_discard(auth.capture_context(rt), body)
                .await?;
            let _ = rt.event_tx.send(ScopedBridgeEvent {
                site: event_site,
                event: BridgeEvent {
                    canonical_id: None,
                    event_name: "watch".into(),
                    data_json: json!({"watchLive": val["watchLive"]}).to_string(),
                },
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
            let event_site = auth.site.clone();
            let val = rt
                .service
                .connect_surface(auth.capture_context(rt), body)
                .await?;
            let _ = rt.event_tx.send(ScopedBridgeEvent {
                site: event_site,
                event: BridgeEvent {
                    canonical_id: None,
                    event_name: "surface".into(),
                    data_json: json!({"connected": val["connected"]}).to_string(),
                },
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
            let event_site = auth.site.clone();
            let val = rt
                .service
                .disconnect_surface(auth.capture_context(rt), body)
                .await?;
            let _ = rt.event_tx.send(ScopedBridgeEvent {
                site: event_site,
                event: BridgeEvent {
                    canonical_id: None,
                    event_name: "surface".into(),
                    data_json: json!({"connected": val["connected"]}).to_string(),
                },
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
                .capture_region(auth.capture_context(rt), body)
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
                        capture_session: None,
                        page_origin: None,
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
            let auth = authenticate_request(rt, head, None, false)?;
            let raw_seg = &other["/api/sessions/".len()..];
            if raw_seg.is_empty() || raw_seg.contains('/') {
                return Err(BridgeError::BadRequest(
                    "invalid session id path segment".into(),
                ));
            }
            let decoded = percent_decode_path_segment(raw_seg);
            let canonical_id = validate_canonical_id_value(&decoded)?;
            let val = rt
                .service
                .get_session(
                    RequestContext {
                        capture_session: None,
                        page_origin: None,
                        caller_origin: auth.caller_origin,
                        site: auth.site,
                        key_id: auth.key_id,
                        mutations_enabled: rt.cfg.allow_mutations,
                    },
                    canonical_id.clone(),
                )
                .await?;
            if val.get("session").is_none_or(Value::is_null) {
                return Err(BridgeError::NotFound(format!(
                    "session `{canonical_id}` not found"
                )));
            }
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
            Box::pin(async move {
                match canonical_id.as_str() {
                    "missing" | "deleted" => {
                        Ok(json!({ "canonicalId": canonical_id, "session": null }))
                    }
                    "absent" => Ok(json!({ "canonicalId": canonical_id })),
                    _ => Ok(json!({
                        "canonicalId": canonical_id,
                        "found": true,
                        "session": { "canonicalId": canonical_id },
                    })),
                }
            })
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
    async fn profile_switch_cannot_overtake_an_authenticated_body() {
        let dir = temp_dir("switch");
        let token = "tok-profile-switch";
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
                request_body_timeout: Duration::from_secs(3),
                ..Default::default()
            },
            Arc::new(RegressionMockService),
            mgr,
        )
        .await
        .unwrap();
        let addr = srv.addr();
        let headers = format!(
            "HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n"
        );
        let mut upload = TcpStream::connect(addr).await.unwrap();
        upload
            .write_all(format!("POST /api/explain {headers}{{").as_bytes())
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            while srv.runtime.profile_barrier.try_write().is_ok() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("authenticated request must hold the profile during body read");
        let switch = format!("POST /api/studio/profile {headers}{{}}");
        assert_eq!(simple_raw_http(addr, switch.as_bytes()).await.0, 503);
        upload.write_all(b"}").await.unwrap();
        let mut response = Vec::new();
        upload.read_to_end(&mut response).await.unwrap();
        assert!(response.starts_with(b"HTTP/1.1 200"));
        // Mock service uses the default 404 once the request can reach it.
        assert_eq!(simple_raw_http(addr, switch.as_bytes()).await.0, 404);
        srv.shutdown();
        let _ = fs::remove_dir_all(dir);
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

        // 6. Missing/deleted/absent session on GET /api/sessions/<id> -> 404.
        for missing_id in ["missing", "deleted", "absent"] {
            let (st_miss, _) = simple_raw_http(
                srv.addr(),
                format!(
                    "GET /api/sessions/{missing_id} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await;
            assert_eq!(
                st_miss, 404,
                "GET /api/sessions/{missing_id} must return 404"
            );
        }

        // 7. POST /api/session polling contract stays 200 with session: null.
        let (st_poll, body_poll) = simple_raw_http(
            srv.addr(),
            format!(
                "POST /api/session HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: 16\r\nConnection: close\r\n\r\n{{\"id\":\"missing\"}}"
            )
            .as_bytes(),
        )
        .await;
        assert_eq!(st_poll, 200);
        assert!(body_poll["session"].is_null());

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
                // Small pools (4) so 4 concurrent stalled body sockets saturate preauth_permits!
                max_preauth_concurrency: 4,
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

    #[tokio::test]
    async fn v021_enrollment_gate_wysiwys_authority_410_gone_headers_and_sse_isolation() {
        let dir = temp_dir("v021-invariants");
        let token = "tok-v021-secret";
        let clock = Arc::new(MockClock::new(1_767_225_600_000));

        // 1. Empty key store without bootstrap token -> /api/auth/enroll/challenge MUST fail closed 403!
        let mgr_empty = Arc::new(
            WebAuthnManager::with_clock(
                WebAuthnPolicy {
                    mode: WebAuthnMode::GatesOnly,
                    keys_path: dir.join("empty-keys.toml"),
                    pinned_leaf_fingerprints_sha256: vec!["a".repeat(64)],
                    ..Default::default()
                },
                clock.clone(),
            )
            .unwrap(),
        );
        let srv_no_boot = BridgeServer::start(
            BridgeServerConfig {
                bridge_token: SecretBytes::new(token.as_bytes().to_vec()),
                ..Default::default()
            },
            Arc::new(RegressionMockService),
            mgr_empty.clone(),
        )
        .await
        .unwrap();
        let p0 = srv_no_boot.addr().port();
        let (st_no_boot, _) = simple_raw_http(
            srv_no_boot.addr(),
            format!(
                "POST /api/auth/enroll/challenge HTTP/1.1\r\nHost: 127.0.0.1:{p0}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
            )
            .as_bytes(),
        )
        .await;
        assert_eq!(
            st_no_boot, 403,
            "enrollment without bootstrap token must return 403"
        );
        srv_no_boot.shutdown();

        // 2. With bootstrap token -> wrong token 401, valid token 200; auth_origin honored; debug redacted.
        let cfg_boot = BridgeServerConfig {
            bridge_token: SecretBytes::new(token.as_bytes().to_vec()),
            auth_origin: Some("http://localhost:55555".into()),
            extension_ids: vec!["abcdefghijklmnopabcdefghijklmnop".into()],
            enroll_bootstrap_token: Some("boot-secret-xyz".into()),
            max_preauth_concurrency: 1,
            max_api_concurrency: 4,
            allow_mutations: true,
            ..Default::default()
        };
        let dbg_str = format!("{cfg_boot:?}");
        assert!(!dbg_str.contains("boot-secret-xyz"));
        assert!(!dbg_str.contains(token));

        struct StrictWysiwysMock;
        impl BridgeService for StrictWysiwysMock {
            fn health<'a>(&'a self, _ctx: RequestContext) -> BoxFuture<'a, Result<Value>> {
                Box::pin(async { Ok(json!({ "ok": true })) })
            }
            fn list_sessions<'a>(&'a self, _ctx: RequestContext) -> BoxFuture<'a, Result<Value>> {
                Box::pin(async { Ok(json!({ "sessions": [] })) })
            }
            fn get_session<'a>(
                &'a self,
                _ctx: RequestContext,
                id: String,
            ) -> BoxFuture<'a, Result<Value>> {
                Box::pin(async move { Ok(json!({ "canonicalId": id })) })
            }
            fn delete_session<'a>(
                &'a self,
                _ctx: RequestContext,
                id: String,
            ) -> BoxFuture<'a, Result<Value>> {
                Box::pin(async move { Ok(json!({ "deleted": true, "canonicalId": id })) })
            }
            fn explain<'a>(
                &'a self,
                _ctx: RequestContext,
                _b: Value,
            ) -> BoxFuture<'a, Result<Value>> {
                Box::pin(async { Ok(json!({ "canonicalId": "p1" })) })
            }
            fn stage_repair<'a>(
                &'a self,
                _ctx: RequestContext,
                _b: Value,
            ) -> BoxFuture<'a, Result<Value>> {
                Box::pin(async { Ok(json!({ "staged": true })) })
            }
            fn approve_repair<'a>(
                &'a self,
                _ctx: RequestContext,
                _b: Value,
                _g: Option<GateApprovalReceipt>,
            ) -> BoxFuture<'a, Result<Value>> {
                Box::pin(async { Ok(json!({ "approved": true })) })
            }
            fn reject_repair<'a>(
                &'a self,
                _ctx: RequestContext,
                _b: Value,
            ) -> BoxFuture<'a, Result<Value>> {
                Box::pin(async { Ok(json!({ "rejected": true })) })
            }
            fn revert_repair<'a>(
                &'a self,
                _ctx: RequestContext,
                _b: Value,
                _g: Option<GateApprovalReceipt>,
            ) -> BoxFuture<'a, Result<Value>> {
                Box::pin(async { Ok(json!({ "reverted": true })) })
            }
            fn deploy<'a>(
                &'a self,
                _ctx: RequestContext,
                _b: Value,
                _g: Option<GateApprovalReceipt>,
            ) -> BoxFuture<'a, Result<Value>> {
                Box::pin(async { Ok(json!({ "deployed": true })) })
            }
            fn store_media<'a>(
                &'a self,
                _ctx: RequestContext,
                mt: String,
                _f: Option<String>,
                b: Vec<u8>,
            ) -> BoxFuture<'a, Result<MediaUploadResult>> {
                Box::pin(async move {
                    Ok(MediaUploadResult {
                        media_ref_id: "m".into(),
                        sha256: "00".into(),
                        bytes: b.len(),
                        mime_type: mt,
                    })
                })
            }
            fn challenge_context<'a>(
                &'a self,
                _ctx: RequestContext,
                _i: ActionIntent,
                cid: Option<String>,
            ) -> BoxFuture<'a, Result<ChallengeWysiwysContext>> {
                Box::pin(async move {
                    Ok(ChallengeWysiwysContext {
                        site: "auth-site".into(),
                        canonical_id: cid.unwrap_or_else(|| "prob-1".into()),
                        artifact_digest: "sha256:server-authoritative".into(),
                        ..Default::default()
                    })
                })
            }
        }

        let srv = BridgeServer::start(cfg_boot, Arc::new(StrictWysiwysMock), mgr_empty)
            .await
            .unwrap();
        assert_eq!(srv.ceremony_origin(), "http://localhost:55555");
        let port = srv.addr().port();

        let (st_bad_boot, _) = simple_raw_http(
            srv.addr(),
            format!(
                "POST /api/auth/enroll/challenge HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Wingwalk-Bootstrap-Token: wrong\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
            )
            .as_bytes(),
        )
        .await;
        assert_eq!(st_bad_boot, 401);

        let (st_ok_boot, _) = simple_raw_http(
            srv.addr(),
            format!(
                "POST /api/auth/enroll/challenge HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Wingwalk-Bootstrap-Token: boot-secret-xyz\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
            )
            .as_bytes(),
        )
        .await;
        assert_eq!(st_ok_boot, 200);

        // 3. Unauthenticated Gate 2 /api/auth/challenge MUST return 401.
        let g2_body = br#"{"intent":"gate2:deploy","canonicalId":"prob-1"}"#;
        let (st_unauth_g2, _) = simple_raw_http(
            srv.addr(),
            format!(
                "POST /api/auth/challenge HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                g2_body.len(),
                std::str::from_utf8(g2_body).unwrap()
            )
            .as_bytes(),
        )
        .await;
        assert_eq!(st_unauth_g2, 401);

        let stale_site = br#"{"intent":"gate2:deploy","canonicalId":"prob-1","resultChallenge":"75dfb0fe5dd443e70a42189a01b225e32e1aa470c0ab4430b7d0e7d32e692a56"}"#;
        let (status, _) = simple_raw_http(
            srv.addr(),
            format!(
                "POST /api/auth/challenge HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nX-Wingwalk-Site: old-project\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                stale_site.len(),
                std::str::from_utf8(stale_site).unwrap()
            ).as_bytes(),
        ).await;
        assert_eq!(status, 403);

        // 4. Client digest override mismatch -> 400 Bad Request.
        let bad_dig = br#"{"intent":"session:unlock","artifactDigest":"sha256:spoofed","resultChallenge":"75dfb0fe5dd443e70a42189a01b225e32e1aa470c0ab4430b7d0e7d32e692a56"}"#;
        let (st_dig, _) = simple_raw_http(
            srv.addr(),
            format!(
                "POST /api/auth/challenge HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                bad_dig.len(),
                std::str::from_utf8(bad_dig).unwrap()
            )
            .as_bytes(),
        )
        .await;
        assert_eq!(st_dig, 400);

        // A scoped extension POST must reach session verification. It must
        // never fall back to static bridge proof, even when GatesOnly is set.
        let extension = "chrome-extension://abcdefghijklmnopabcdefghijklmnop";
        let hint = "0".repeat(64);
        let scope = format!("&site=auth-site&sessionHint={hint}");
        for (origin, query, body, expected) in [
            (extension, scope.as_str(), "", 401),
            (extension, "", "", 405),
            (extension, scope.as_str(), "{}", 405),
            ("http://localhost:55555", scope.as_str(), "", 405),
            (
                "chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                scope.as_str(),
                "",
                403,
            ),
        ] {
            let req = format!(
                "POST /api/handshake?nonce=0123456789abcdef{query} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: {origin}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let (status, reply) = simple_raw_http(srv.addr(), req.as_bytes()).await;
            assert_eq!(status, expected, "{reply}");
            assert!(reply.get("proof").is_none());
        }

        // 5. HTTP parser hardening: obs-ws before `:`, `+5` Content-Length, duplicate Origin, `:` in nonce, `..` in /api/session?id=.
        for bad_req in [
            format!(
                "GET /api/health HTTP/1.1\r\nHost : 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
            ),
            format!(
                "POST /api/health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nContent-Length: +2\r\nConnection: close\r\n\r\n{{}}"
            ),
            format!(
                "GET /api/health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\nOrigin: http://localhost:{port}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
            ),
            format!(
                "GET /api/handshake?nonce=bad:colon:nonce:123456 HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
            ),
            format!(
                "GET /api/session?id=../etc HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
            ),
            format!(
                "GET /api/health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Test: a\rb\r\nConnection: close\r\n\r\n"
            ),
            format!(
                "GET /api/health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Test: a\x00b\r\nConnection: close\r\n\r\n"
            ),
            format!(
                "GET /api/health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Test: a\x01b\r\nConnection: close\r\n\r\n"
            ),
            format!(
                "GET /api/health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Test: a\x7fb\r\nConnection: close\r\n\r\n"
            ),
            format!(
                "GET /api/health HTTP/1.1\r\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
            ),
            format!(
                "GET\t/api/health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
            ),
            format!(
                "GET /api/health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Test: a\r\n\x00: b\r\nConnection: close\r\n\r\n"
            ),
        ] {
            let (st, _) = simple_raw_http(srv.addr(), bad_req.as_bytes()).await;
            assert_eq!(st, 400, "expected 400 for malformed request: {bad_req:?}");
        }
        // Valid HTAB in header value remains allowed per RFC 9110 §5.5.
        let (st_htab, _) = simple_raw_http(
            srv.addr(),
            format!(
                "GET /api/health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nX-Test: a\tb\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await;
        assert_eq!(st_htab, 200);

        // 6. 204 No Content omits Content-Length & security headers present on JSON/204 responses.
        let mut s204 = TcpStream::connect(srv.addr()).await.unwrap();
        s204.write_all(
            format!("GET /api/surface/frame HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n").as_bytes()
        ).await.unwrap();
        let mut r204 = Vec::new();
        let _ = s204.read_to_end(&mut r204).await;
        let t204 = String::from_utf8_lossy(&r204);
        assert!(t204.starts_with("HTTP/1.1 204 No Content\r\n"));
        assert!(!t204.to_ascii_lowercase().contains("content-length:"));
        assert!(t204.contains("X-Frame-Options: DENY"));
        assert!(t204.contains("Cross-Origin-Resource-Policy: same-origin"));
        assert!(t204.contains("Cache-Control: private, no-store"));

        // 7. Site-scoped SSE isolation & static-token logout closes SSE.
        let mut sse_a = TcpStream::connect(srv.addr()).await.unwrap();
        sse_a.write_all(
            format!("GET /api/events?site=site-a HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\n\r\n").as_bytes()
        ).await.unwrap();
        let mut init = [0u8; 512];
        let _ = tokio::time::timeout(Duration::from_secs(1), sse_a.read(&mut init))
            .await
            .unwrap()
            .unwrap();
        srv.publish_event_for_site(
            Some("site-b".into()),
            BridgeEvent {
                canonical_id: None,
                event_name: "secret_b".into(),
                data_json: r#"{"only":"b"}"#.into(),
            },
        );
        srv.publish_event_for_site(
            Some("site-a".into()),
            BridgeEvent {
                canonical_id: None,
                event_name: "visible_a".into(),
                data_json: r#"{"only":"a"}"#.into(),
            },
        );
        let mut got = String::new();
        let dl = tokio::time::Instant::now() + Duration::from_secs(1);
        while !got.contains("event: visible_a") {
            let mut b = [0u8; 256];
            let n = tokio::time::timeout(
                dl.saturating_duration_since(tokio::time::Instant::now()),
                sse_a.read(&mut b),
            )
            .await
            .unwrap()
            .unwrap();
            assert!(n > 0);
            got.push_str(&String::from_utf8_lossy(&b[..n]));
        }
        assert!(
            !got.contains("secret_b"),
            "cross-site SSE event leaked: {got}"
        );

        // Static-token logout disconnects static-token SSE stream cleanly!
        let (st_lo, _) = simple_raw_http(
            srv.addr(),
            format!("POST /api/auth/logout HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}").as_bytes(),
        ).await;
        assert_eq!(st_lo, 200);
        let mut tail = Vec::new();
        tokio::time::timeout(Duration::from_secs(1), sse_a.read_to_end(&mut tail))
            .await
            .expect("static SSE must close on logout")
            .unwrap();
        assert!(String::from_utf8_lossy(&tail).contains("session_revoked"));

        srv.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }
}
