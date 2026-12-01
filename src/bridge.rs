use crate::config::{VoiceConfig, WebAuthnMode, WingwalkConfig};
use crate::council::{CliCouncilBackend, CliDiscovery, CouncilBackend, SimulatedBackend};
use crate::crypto::{ct_eq, hmac_sha256_hex, random_hex, sha256_hex};
use crate::repair::{ExplainSession, WingwalkRuntime};
use crate::sandbox::{private_capture_dir, unique_private_capture_path};
use crate::subject::{
    AppEvent, CalloutSubject, DeliberationMode, RepairPhase, RepairProgress, RoutingMode,
};
use crate::vision::{CapturedFrame, SelectionRegion};
use crate::voice::{VoiceSegment, VoiceTranscriptResult, transcribe_wav};
use crate::watch::{WatchEventKind, WatchSession};
use crate::webauthn::{ActionIntent, WebAuthnManager};
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

const WIDGET_JS: &str = include_str!("widget.js");
const AUTH_HTML: &str = include_str!("auth_page.html");
const AUTH_JS: &str = include_str!("auth_page.js");
const AUTH_CSS: &str = include_str!("auth_page.css");
const MAX_BODY_BYTES: usize = 8 * 1024 * 1024;
const MAX_SCREENSHOT_BYTES: usize = 4 * 1024 * 1024;
const MAX_IMAGE_DIM: u32 = 4096;
const APPROVAL_TTL: Duration = Duration::from_secs(300);
const MAX_CONCURRENT_CONNS: usize = 64;
const HTTP_READ_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Debug)]
struct PendingApproval {
    action: String,
    canonical_id: String,
    origin: String,
    patch_sha256: Option<String>,
    code: String,
    expires_at: Instant,
}

/// Running localhost web/webview bridge handle.
pub struct BridgeHandle {
    addr: SocketAddr,
    token: String,
    bridge_id: String,
    shutdown_tx: watch::Sender<bool>,
    pending_approvals: Arc<Mutex<BTreeMap<String, PendingApproval>>>,
    webauthn: Arc<WebAuthnManager>,
    allowed_origins: Arc<RwLock<BTreeSet<String>>>,
    pinned_extension_origins: Arc<RwLock<BTreeSet<String>>>,
}

impl BridgeHandle {
    /// Bound `127.0.0.1:<port>` address.
    #[must_use]
    pub const fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Loopback `http://localhost:<port>` URL required by WebAuthn Secure Contexts.
    #[must_use]
    pub fn localhost_url(&self) -> String {
        format!("http://localhost:{}", self.addr.port())
    }

    /// Live-pins a 32-letter Chrome extension ID on the running bridge without restarting.
    pub fn pin_extension_id(&self, raw_id: &str) -> Result<String> {
        let trimmed = raw_id.trim().to_ascii_lowercase();
        if trimmed.len() != 32 || !trimmed.bytes().all(|b| b.is_ascii_lowercase()) {
            return Err(Error::Config(
                "Extension ID must be exactly 32 lowercase letters (copy it from the extension popup)."
                    .into(),
            ));
        }
        let origin = format!("chrome-extension://{trimmed}");
        self.allowed_origins
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(origin.clone());
        self.pinned_extension_origins
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(origin.clone());
        Ok(origin)
    }

    /// Live-allows a website `http://` or `https://` origin on the running bridge.
    pub fn allow_origin(&self, origin: &str) -> Result<String> {
        let norm = normalize_origin(origin);
        if !(norm.starts_with("https://") || norm.starts_with("http://")) {
            return Err(Error::Config(
                "Website URL must start with https:// or http://".into(),
            ));
        }
        self.allowed_origins
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(norm.clone());
        Ok(norm)
    }

    /// 256-bit bearer token required by all `/api/*` endpoints.
    #[must_use]
    pub fn token(&self) -> &str {
        &self.token
    }

    /// Ephemeral bridge instance ID returned by `/api/handshake`.
    #[must_use]
    pub fn bridge_id(&self) -> &str {
        &self.bridge_id
    }

    /// Shared WebAuthn key & session manager handle (used by `wingwalk key add` and tests).
    #[must_use]
    pub fn webauthn(&self) -> &Arc<WebAuthnManager> {
        &self.webauthn
    }

    /// In-process accessor for a pending one-time approval code (for tests/local CLI tooling).
    #[must_use]
    pub fn pending_approval_code(&self, challenge_id: &str) -> Option<String> {
        let mut guard = self
            .pending_approvals
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        guard.retain(|_, v| v.expires_at > now);
        guard.get(challenge_id).map(|v| v.code.clone())
    }

    /// Prints the ready-to-paste `<script>` embed tag for dev/dormant usage (never embeds tokens).
    #[must_use]
    pub fn script_tag(&self) -> String {
        format!(
            "<script src=\"http://{}/wingwalk.js\" crossorigin=\"anonymous\" defer></script>",
            self.addr
        )
    }

    /// Shuts down the bridge listener cleanly.
    pub fn shutdown(&self) {
        crate::sandbox::clear_blocked_bridge_port(self.addr.port());
        let _ = self.shutdown_tx.send(true);
    }
}

impl Drop for BridgeHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

struct BridgeState {
    port: u16,
    token: String,
    bridge_id: String,
    allow_mutations: bool,
    voice_config: VoiceConfig,
    allowed_origins: Arc<RwLock<BTreeSet<String>>>,
    pinned_extension_origins: Arc<RwLock<BTreeSet<String>>>,
    default_runtime: WingwalkRuntime,
    site_runtimes: BTreeMap<String, WingwalkRuntime>,
    origin_to_site: BTreeMap<String, String>,
    pending_approvals: Arc<Mutex<BTreeMap<String, PendingApproval>>>,
    webauthn: Arc<WebAuthnManager>,
}

impl BridgeState {
    fn site_runtime(
        &self,
        origin_hdr: Option<&str>,
        page_origin: Option<&str>,
        site_hint: Option<&str>,
    ) -> std::result::Result<(&WingwalkRuntime, Option<&str>), &'static str> {
        let effective_origin = if let Some(org) = origin_hdr {
            let norm = normalize_origin(org);
            let is_pinned_ext = self
                .pinned_extension_origins
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .contains(&norm);
            if is_pinned_ext {
                let Some(po) = page_origin.map(str::trim).filter(|s| !s.is_empty()) else {
                    if !self.site_runtimes.is_empty() {
                        return Err("pageOrigin required from Chrome extension for site routing");
                    }
                    return Ok((&self.default_runtime, None));
                };
                let po_norm = normalize_origin(po);
                let allowed = self
                    .allowed_origins
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .contains(&po_norm);
                if !allowed {
                    return Err("pageOrigin is not in configured allowed origins");
                }
                Some(po)
            } else {
                Some(org)
            }
        } else {
            None
        };
        self.runtime_for(effective_origin, site_hint)
    }

    fn runtime_for(
        &self,
        origin: Option<&str>,
        site_hint: Option<&str>,
    ) -> std::result::Result<(&WingwalkRuntime, Option<&str>), &'static str> {
        let clean_hint = site_hint.map(str::trim).filter(|s| !s.is_empty());
        if let Some(org) = origin {
            let norm = normalize_origin(org);
            if let Some(bound_site) = self.origin_to_site.get(&norm) {
                if let Some(h) = clean_hint
                    && h != bound_site
                {
                    return Err("site does not match Origin");
                }
                if let Some(rt) = self.site_runtimes.get(bound_site) {
                    return Ok((rt, Some(bound_site.as_str())));
                }
            }
            if clean_hint.is_some() {
                return Err("origin is not authorized for named site");
            }
            return Ok((&self.default_runtime, None));
        }

        if clean_hint.is_some() || !self.site_runtimes.is_empty() {
            return Err("Origin header required for site-scoped requests");
        }
        Ok((&self.default_runtime, None))
    }

    fn issue_approval(
        &self,
        action: &str,
        canonical_id: &str,
        origin_norm: &str,
        patch_sha256: Option<String>,
    ) -> String {
        let challenge_id = random_hex(12);
        let code = random_hex(8);
        let entry = PendingApproval {
            action: action.to_owned(),
            canonical_id: canonical_id.to_owned(),
            origin: origin_norm.to_owned(),
            patch_sha256,
            code: code.clone(),
            expires_at: Instant::now() + APPROVAL_TTL,
        };
        {
            let mut guard = self
                .pending_approvals
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            guard.retain(|_, v| v.expires_at > now);
            guard.insert(challenge_id.clone(), entry);
        }
        eprintln!(
            "[WINGWALK APPROVAL REQUIRED] action={action} id={canonical_id} challenge={challenge_id} code={code}"
        );
        challenge_id
    }

    fn verify_and_consume_approval(
        &self,
        challenge_id: &str,
        approval_code: &str,
        action: &str,
        canonical_id: &str,
        origin_norm: &str,
        expected_patch_sha256: Option<&str>,
    ) -> std::result::Result<(), &'static str> {
        let mut guard = self
            .pending_approvals
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        guard.retain(|_, v| v.expires_at > now);

        let Some(entry) = guard.get(challenge_id) else {
            return Err("invalid or expired approval challenge");
        };
        if entry.action != action
            || entry.canonical_id != canonical_id
            || entry.origin != origin_norm
            || entry.patch_sha256.as_deref() != expected_patch_sha256
        {
            return Err("approval challenge does not match requested action or session");
        }
        if !ct_eq(approval_code.trim().as_bytes(), entry.code.as_bytes()) {
            return Err("invalid approval code");
        }
        guard.remove(challenge_id);
        Ok(())
    }
}

/// Starts the hardened `127.0.0.1` HTTP/SSE bridge on an existing Tokio runtime.
pub async fn start_bridge_server(
    config: WingwalkConfig,
    backend_override: Option<Arc<dyn CouncilBackend>>,
    force_sim: bool,
) -> Result<BridgeHandle> {
    let token = config
        .bridge
        .token
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| random_hex(32));
    let bridge_id = random_hex(8);

    let mut allowed_origins = BTreeSet::new();
    for o in &config.bridge.allow_origins {
        let norm = normalize_origin(o);
        if !norm.is_empty() {
            allowed_origins.insert(norm);
        }
    }

    let make_backend = || -> (Arc<dyn CouncilBackend>, bool) {
        if let Some(ref ov) = backend_override {
            let live_override = !force_sim && config.wingwalk.mode.eq_ignore_ascii_case("live");
            return (Arc::clone(ov), live_override);
        }
        let discovery = CliDiscovery::detect();
        let seats = config.resolve_seats(&discovery);
        let use_live = !force_sim
            && !config.wingwalk.mode.eq_ignore_ascii_case("sim")
            && seats.iter().any(|s| s.enabled);
        if use_live {
            (
                Arc::new(CliCouncilBackend::with_seats(discovery, seats)),
                true,
            )
        } else {
            (Arc::new(SimulatedBackend::default()), false)
        }
    };

    let (default_backend, default_live) = make_backend();
    let mut default_policy = config.to_repair_policy();
    if !default_live {
        default_policy.execute_cargo = false;
        default_policy.auto_relaunch = false;
    }
    let default_runtime = WingwalkRuntime::new(default_backend, default_policy)?.with_timeouts(
        [
            config.council.fast_timeout_secs,
            config.council.collaborate_timeout_secs,
            config.council.murderboard_timeout_secs,
        ],
        config.council.checkin_warn_secs,
        config.council.heartbeat_secs,
    );

    let mut site_runtimes = BTreeMap::new();
    let mut origin_to_site = BTreeMap::new();
    for site in &config.sites {
        let (sb, s_live) = make_backend();
        let mut sp = config.site_repair_policy(site);
        if !s_live {
            sp.execute_cargo = false;
            sp.auto_relaunch = false;
        }
        let srt = WingwalkRuntime::new(sb, sp)?.with_timeouts(
            [
                config.council.fast_timeout_secs,
                config.council.collaborate_timeout_secs,
                config.council.murderboard_timeout_secs,
            ],
            config.council.checkin_warn_secs,
            config.council.heartbeat_secs,
        );
        for org in &site.origins {
            let norm = normalize_origin(org);
            if !norm.is_empty() {
                allowed_origins.insert(norm.clone());
                origin_to_site.insert(norm, site.name.clone());
            }
        }
        site_runtimes.insert(site.name.clone(), srt);
    }

    let listener = TcpListener::bind(("127.0.0.1", config.bridge.port))
        .await
        .map_err(|e| Error::Bridge(format!("bind 127.0.0.1:{}: {e}", config.bridge.port)))?;
    let addr = listener.local_addr()?;
    crate::sandbox::set_blocked_bridge_port(addr.port());

    allowed_origins.insert(format!("http://localhost:{}", addr.port()));
    let mut pinned_extension_origins = BTreeSet::new();
    for raw_id in &config.bridge.extension_ids {
        let trimmed = raw_id.trim().to_ascii_lowercase();
        if !trimmed.is_empty()
            && trimmed.len() == 32
            && trimmed.bytes().all(|b| b.is_ascii_lowercase())
        {
            let ext_origin = format!("chrome-extension://{trimmed}");
            allowed_origins.insert(ext_origin.clone());
            pinned_extension_origins.insert(ext_origin);
        }
    }

    let allowed_origins = Arc::new(RwLock::new(allowed_origins));
    let pinned_extension_origins = Arc::new(RwLock::new(pinned_extension_origins));
    let webauthn = Arc::new(WebAuthnManager::new(config.to_webauthn_policy())?);
    let pending_approvals = Arc::new(Mutex::new(BTreeMap::new()));
    let state = Arc::new(BridgeState {
        port: addr.port(),
        token: token.clone(),
        bridge_id: bridge_id.clone(),
        allow_mutations: config.bridge.allow_mutations,
        voice_config: config.voice.clone(),
        allowed_origins: Arc::clone(&allowed_origins),
        pinned_extension_origins: Arc::clone(&pinned_extension_origins),
        default_runtime,
        site_runtimes,
        origin_to_site,
        pending_approvals: Arc::clone(&pending_approvals),
        webauthn: Arc::clone(&webauthn),
    });

    let conn_sem = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_CONNS));
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                res = listener.accept() => {
                    match res {
                        Ok((stream, _)) => {
                            let Ok(permit) = Arc::clone(&conn_sem).try_acquire_owned() else {
                                drop(stream);
                                continue;
                            };
                            let st = Arc::clone(&state);
                            tokio::spawn(async move {
                                let _permit = permit;
                                let _ = handle_connection(stream, st).await;
                            });
                        }
                        Err(_) => break,
                    }
                }
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
            }
        }
    });

    Ok(BridgeHandle {
        addr,
        token,
        bridge_id,
        shutdown_tx,
        pending_approvals,
        webauthn,
        allowed_origins,
        pinned_extension_origins,
    })
}

/// Async CLI runner for `wingwalk serve`.
pub async fn run_bridge(config: WingwalkConfig, force_sim: bool) -> Result<()> {
    let handle = start_bridge_server(config.clone(), None, force_sim).await?;
    println!("wingwalk bridge listening on http://{}", handle.addr());
    if config.webauthn.mode == WebAuthnMode::Strict {
        println!(
            "webauthn: STRICT mode active (YubiKey touch required via http://localhost:{}/auth)",
            handle.addr().port()
        );
    } else {
        println!("session bearer token:\n  {}", handle.token());
        println!("embed tag:\n  {}", handle.script_tag());
    }
    println!("press Ctrl+C to stop");
    tokio::signal::ctrl_c().await?;
    handle.shutdown();
    Ok(())
}

fn normalize_origin(origin: &str) -> String {
    origin.trim().trim_end_matches('/').to_ascii_lowercase()
}

fn is_valid_local_host(host: &str, bound_port: u16) -> bool {
    let h = host.trim().to_ascii_lowercase();
    if h.is_empty() || h.contains('@') || h.contains('/') || h.contains(char::is_whitespace) {
        return false;
    }
    match h.split_once(':') {
        Some((name, port)) => {
            (name == "127.0.0.1" || name == "localhost")
                && port.parse::<u16>().is_ok_and(|p| p == bound_port)
        }
        None => false,
    }
}

fn is_valid_nonce(nonce: &str) -> bool {
    (16..=128).contains(&nonce.len())
        && nonce
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

struct ParsedHttpRequest {
    method: String,
    target: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

enum HttpReadResult {
    Eof,
    TooLarge,
    BadRequest(&'static str),
    Ok(ParsedHttpRequest),
}

async fn read_http_request(stream: &mut TcpStream) -> Result<HttpReadResult> {
    let mut reader = BufReader::new(stream);
    let mut request_line = String::new();
    let n = reader.read_line(&mut request_line).await?;
    if n == 0 {
        return Ok(HttpReadResult::Eof);
    }
    let trimmed_req = request_line.trim_end_matches(['\r', '\n']);
    let mut parts = trimmed_req.split_whitespace();
    let Some(method_raw) = parts.next() else {
        return Ok(HttpReadResult::BadRequest("empty request line"));
    };
    let Some(target_raw) = parts.next() else {
        return Ok(HttpReadResult::BadRequest("missing request target"));
    };
    let Some(version_raw) = parts.next() else {
        return Ok(HttpReadResult::BadRequest("missing HTTP version"));
    };
    if parts.next().is_some() || !version_raw.starts_with("HTTP/1.") {
        return Ok(HttpReadResult::BadRequest("invalid HTTP request line"));
    }
    let method = method_raw.to_ascii_uppercase();
    let target = target_raw.to_owned();

    let mut headers = BTreeMap::new();
    let mut header_count = 0_usize;
    loop {
        let mut line = String::new();
        let bytes = reader.read_line(&mut line).await?;
        if bytes == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        header_count += 1;
        if header_count > 128 || line.len() > 16 * 1024 {
            return Ok(HttpReadResult::BadRequest("header limit exceeded"));
        }
        let Some((k, v)) = line.split_once(':') else {
            return Ok(HttpReadResult::BadRequest("malformed header"));
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim().to_owned();
        if key == "content-length" && headers.contains_key("content-length") {
            return Ok(HttpReadResult::BadRequest("duplicate Content-Length"));
        }
        headers.insert(key, val);
    }

    if let Some(te) = headers.get("transfer-encoding")
        && !te.is_empty()
    {
        return Ok(HttpReadResult::BadRequest(
            "Transfer-Encoding not supported",
        ));
    }

    let content_len = if let Some(raw_len) = headers.get("content-length") {
        let Ok(len) = raw_len.parse::<usize>() else {
            return Ok(HttpReadResult::BadRequest("invalid Content-Length"));
        };
        if len > MAX_BODY_BYTES {
            return Ok(HttpReadResult::TooLarge);
        }
        len
    } else {
        0
    };

    let mut body = vec![0_u8; content_len];
    if content_len > 0 {
        reader.read_exact(&mut body).await?;
    }
    Ok(HttpReadResult::Ok(ParsedHttpRequest {
        method,
        target,
        headers,
        body,
    }))
}

async fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    content_type: &str,
    origin: Option<&str>,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> Result<()> {
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\n\
         X-Frame-Options: DENY\r\n\
         Content-Security-Policy: default-src 'none'; frame-ancestors 'none'\r\n\
         Connection: close\r\n",
        body.len()
    );
    if let Some(org) = origin {
        head.push_str(&format!(
            "Access-Control-Allow-Origin: {org}\r\n\
             Access-Control-Allow-Private-Network: true\r\n\
             Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n\
             Access-Control-Allow-Headers: Authorization, Content-Type\r\n\
             Vary: Origin\r\n"
        ));
    }
    for (k, v) in extra_headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await?;
    Ok(())
}

async fn write_auth_asset(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    content_type: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> Result<()> {
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\n\
         X-Frame-Options: DENY\r\n\
         Referrer-Policy: no-referrer\r\n\
         Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'\r\n\
         Connection: close\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await?;
    Ok(())
}

async fn write_json(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    origin: Option<&str>,
    val: Value,
) -> Result<()> {
    let body = serde_json::to_vec(&val)?;
    write_http_response(
        stream,
        status,
        reason,
        "application/json",
        origin,
        &[],
        &body,
    )
    .await
}

fn split_query(target: &str) -> (&str, BTreeMap<String, String>) {
    let Some((path, qs)) = target.split_once('?') else {
        return (target, BTreeMap::new());
    };
    let mut map = BTreeMap::new();
    for pair in qs.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            map.insert(k.to_owned(), url_decode(v));
        }
    }
    (path, map)
}

fn url_decode(input: &str) -> String {
    let mut bytes = Vec::with_capacity(input.len());
    let raw = input.as_bytes();
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'%'
            && i + 2 < raw.len()
            && let Ok(hex) = std::str::from_utf8(&raw[i + 1..i + 3])
            && let Ok(val) = u8::from_str_radix(hex, 16)
        {
            bytes.push(val);
            i += 3;
            continue;
        }
        if raw[i] == b'+' {
            bytes.push(b' ');
        } else {
            bytes.push(raw[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

fn is_authorized(req: &ParsedHttpRequest, state: &BridgeState) -> bool {
    let Some(auth) = req.headers.get("authorization") else {
        return false;
    };
    let Some(bearer) = auth.strip_prefix("Bearer ") else {
        return false;
    };
    let tok = bearer.trim();
    match state.webauthn.mode() {
        WebAuthnMode::Strict => state.webauthn.validate_session(tok),
        WebAuthnMode::GatesOnly | WebAuthnMode::Off => {
            ct_eq(tok.as_bytes(), state.token.as_bytes()) || state.webauthn.validate_session(tok)
        }
    }
}

fn bearer_token(req: &ParsedHttpRequest) -> Option<&str> {
    req.headers
        .get("authorization")
        .and_then(|a| a.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WatchIngestEvent {
    #[serde(default)]
    t_ms: u64,
    #[serde(flatten)]
    kind: WatchEventKind,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WatchIngestReq {
    title: Option<String>,
    surface: Option<String>,
    target: Option<String>,
    viewport_w: Option<f32>,
    viewport_h: Option<f32>,
    scale_factor: Option<f32>,
    duration_ms: Option<u64>,
    #[serde(default)]
    events: Vec<WatchIngestEvent>,
    #[serde(default)]
    frame_dts_ms: Vec<f32>,
    #[serde(default)]
    voice_segments: Vec<VoiceSegment>,
    transcript: Option<String>,
    user_prompt: Option<String>,
    audio_wav_base64: Option<String>,
    deliberation: Option<DeliberationMode>,
    #[serde(default)]
    selected_seats: Vec<String>,
    seat_count: Option<usize>,
    #[serde(default)]
    app_context: Value,
    site: Option<String>,
    page_origin: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct VoiceTranscribeReq {
    audio_wav_base64: String,
    locale: Option<String>,
}

fn decode_base64(input: &str) -> std::result::Result<Vec<u8>, &'static str> {
    let mut cleaned = Vec::with_capacity(input.len());
    for b in input.bytes() {
        if !b.is_ascii_whitespace() {
            cleaned.push(b);
        }
    }
    if cleaned.len() % 4 != 0 {
        return Err("invalid base64 length");
    }
    let mut out = Vec::with_capacity((cleaned.len() / 4) * 3);
    for chunk in cleaned.chunks_exact(4) {
        let mut vals = [0_u8; 4];
        let mut pad = 0_usize;
        for (idx, &c) in chunk.iter().enumerate() {
            if c == b'=' {
                pad += 1;
                vals[idx] = 0;
            } else {
                vals[idx] = match c {
                    b'A'..=b'Z' => c - b'A',
                    b'a'..=b'z' => c - b'a' + 26,
                    b'0'..=b'9' => c - b'0' + 52,
                    b'+' => 62,
                    b'/' => 63,
                    _ => return Err("invalid base64 character"),
                };
            }
        }
        out.push((vals[0] << 2) | (vals[1] >> 4));
        if pad < 2 {
            out.push((vals[1] << 4) | (vals[2] >> 2));
        }
        if pad < 1 {
            out.push((vals[2] << 6) | vals[3]);
        }
    }
    Ok(out)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ExplainApiReq {
    title: Option<String>,
    category: Option<String>,
    current_value: Option<String>,
    ui_hint: Option<String>,
    user_prompt: Option<String>,
    deliberation: Option<DeliberationMode>,
    #[serde(default)]
    selected_seats: Vec<String>,
    seat_count: Option<usize>,
    #[serde(default)]
    events: Vec<AppEvent>,
    #[serde(default)]
    app_context: Value,
    site: Option<String>,
    page_origin: Option<String>,
    screenshot_png_base64: Option<String>,
    selection_rect: Option<SelectionRegion>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CanonicalIdReq {
    canonical_id: String,
    site: Option<String>,
    page_origin: Option<String>,
    user_notes: Option<String>,
    #[serde(default)]
    override_murderboard: bool,
    challenge_id: Option<String>,
    approval_code: Option<String>,
    patch_sha256: Option<String>,
    webauthn_approval_token: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CheckinApiReq {
    canonical_id: String,
    action: String,
    extra_secs: Option<u64>,
    site: Option<String>,
    page_origin: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EnrollOptionsReq {
    enroll_nonce: String,
    label: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EnrollFinishReq {
    enroll_nonce: String,
    #[serde(rename = "clientDataJSON")]
    client_data_json: String,
    attestation_object: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AuthChallengeReq {
    intent: String,
    site: Option<String>,
    page_origin: Option<String>,
    canonical_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AuthVerifyReq {
    challenge_id: String,
    credential_id: String,
    #[serde(rename = "clientDataJSON")]
    client_data_json: String,
    authenticator_data: String,
    signature: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SessionSnapshot {
    session: Option<ExplainSessionDto>,
    repair: Option<RepairProgress>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ExplainSessionDto {
    canonical_id: String,
    loading: bool,
    current_round: u8,
    total_rounds: u8,
    idle_warning: Option<String>,
    diagnosis: Option<crate::subject::Diagnosis>,
    error: Option<String>,
    live_seats: Vec<crate::subject::SeatLiveStatus>,
}

impl From<&ExplainSession> for ExplainSessionDto {
    fn from(s: &ExplainSession) -> Self {
        Self {
            canonical_id: s.canonical_id.clone(),
            loading: s.loading,
            current_round: s.current_round,
            total_rounds: s.total_rounds,
            idle_warning: s.idle_warning.clone(),
            diagnosis: s.diagnosis.clone(),
            error: s.error.clone(),
            live_seats: s.live_seats.clone(),
        }
    }
}

async fn handle_connection(mut stream: TcpStream, state: Arc<BridgeState>) -> Result<()> {
    let req = match tokio::time::timeout(HTTP_READ_TIMEOUT, read_http_request(&mut stream)).await {
        Ok(Ok(HttpReadResult::Eof)) => return Ok(()),
        Ok(Ok(HttpReadResult::TooLarge)) => {
            return write_json(
                &mut stream,
                413,
                "Payload Too Large",
                None,
                json!({ "error": "request body exceeds maximum allowed size" }),
            )
            .await;
        }
        Ok(Ok(HttpReadResult::BadRequest(msg))) => {
            return write_json(
                &mut stream,
                400,
                "Bad Request",
                None,
                json!({ "error": msg }),
            )
            .await;
        }
        Ok(Ok(HttpReadResult::Ok(r))) => r,
        Ok(Err(e)) => return Err(e),
        Err(_) => return Ok(()),
    };

    // Fail-closed Host check (anti-DNS-rebinding, exact bound port).
    let host = req.headers.get("host").map(String::as_str).unwrap_or("");
    if !is_valid_local_host(host, state.port) {
        return write_json(
            &mut stream,
            403,
            "Forbidden",
            None,
            json!({ "error": "invalid Host header; exact bound localhost port only" }),
        )
        .await;
    }

    // Fail-closed Origin check.
    let origin_hdr = req.headers.get("origin").map(String::as_str);
    if let Some(org) = origin_hdr {
        let norm = normalize_origin(org);
        let allowed = state
            .allowed_origins
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&norm);
        if !allowed {
            return write_json(
                &mut stream,
                403,
                "Forbidden",
                None,
                json!({ "error": "origin not in bridge.allow_origins or extension_ids" }),
            )
            .await;
        }
    }

    if req.method == "OPTIONS" {
        return write_http_response(
            &mut stream,
            204,
            "No Content",
            "text/plain",
            origin_hdr,
            &[],
            &[],
        )
        .await;
    }

    let (path, query) = split_query(&req.target);
    let ceremony_origin = format!("http://localhost:{}", state.port);
    let is_localhost_host = host.trim().to_ascii_lowercase().starts_with("localhost:");

    if req.method == "GET" && matches!(path, "/auth" | "/auth.js" | "/auth.css") {
        if !is_localhost_host {
            let location = format!("{ceremony_origin}{}", req.target);
            return write_auth_asset(
                &mut stream,
                302,
                "Found",
                "text/plain",
                &[("Location", location.as_str())],
                b"Redirecting to localhost WebAuthn origin",
            )
            .await;
        }
        return match path {
            "/auth" => {
                write_auth_asset(
                    &mut stream,
                    200,
                    "OK",
                    "text/html; charset=utf-8",
                    &[],
                    AUTH_HTML.as_bytes(),
                )
                .await
            }
            "/auth.js" => {
                write_auth_asset(
                    &mut stream,
                    200,
                    "OK",
                    "application/javascript; charset=utf-8",
                    &[],
                    AUTH_JS.as_bytes(),
                )
                .await
            }
            "/auth.css" => {
                write_auth_asset(
                    &mut stream,
                    200,
                    "OK",
                    "text/css; charset=utf-8",
                    &[],
                    AUTH_CSS.as_bytes(),
                )
                .await
            }
            _ => Ok(()),
        };
    }

    if req.method == "POST" && path == "/api/auth/enroll/options" {
        if !is_localhost_host
            || !origin_hdr
                .is_some_and(|o| normalize_origin(o).eq_ignore_ascii_case(&ceremony_origin))
        {
            return write_json(
                &mut stream,
                403,
                "Forbidden",
                origin_hdr,
                json!({ "error": "enrollment requires http://localhost origin" }),
            )
            .await;
        }
        let parsed: EnrollOptionsReq = match serde_json::from_slice(&req.body) {
            Ok(v) => v,
            Err(e) => {
                return write_json(
                    &mut stream,
                    400,
                    "Bad Request",
                    origin_hdr,
                    json!({ "error": e.to_string() }),
                )
                .await;
            }
        };
        return match state.webauthn.begin_enrollment(
            &parsed.enroll_nonce,
            &ceremony_origin,
            parsed.label.as_deref(),
        ) {
            Ok(opts) => write_json(&mut stream, 200, "OK", origin_hdr, opts).await,
            Err(e) => {
                write_json(
                    &mut stream,
                    403,
                    "Forbidden",
                    origin_hdr,
                    json!({ "error": e.to_string() }),
                )
                .await
            }
        };
    }

    if req.method == "POST" && path == "/api/auth/enroll/finish" {
        if !is_localhost_host
            || !origin_hdr
                .is_some_and(|o| normalize_origin(o).eq_ignore_ascii_case(&ceremony_origin))
        {
            return write_json(
                &mut stream,
                403,
                "Forbidden",
                origin_hdr,
                json!({ "error": "enrollment requires http://localhost origin" }),
            )
            .await;
        }
        let parsed: EnrollFinishReq = match serde_json::from_slice(&req.body) {
            Ok(v) => v,
            Err(e) => {
                return write_json(
                    &mut stream,
                    400,
                    "Bad Request",
                    origin_hdr,
                    json!({ "error": e.to_string() }),
                )
                .await;
            }
        };
        return match state.webauthn.finish_enrollment(
            &parsed.enroll_nonce,
            &ceremony_origin,
            &parsed.client_data_json,
            &parsed.attestation_object,
        ) {
            Ok(key) => {
                write_json(
                    &mut stream,
                    200,
                    "OK",
                    origin_hdr,
                    serde_json::to_value(key)?,
                )
                .await
            }
            Err(e) => {
                write_json(
                    &mut stream,
                    403,
                    "Forbidden",
                    origin_hdr,
                    json!({ "error": e.to_string() }),
                )
                .await
            }
        };
    }

    if req.method == "GET" && path == "/api/auth/challenge-info" {
        let cross_origin =
            origin_hdr.is_some_and(|o| !normalize_origin(o).eq_ignore_ascii_case(&ceremony_origin));
        let bad_fetch_site = req.headers.get("sec-fetch-site").is_some_and(|s| {
            !s.eq_ignore_ascii_case("same-origin") && !s.eq_ignore_ascii_case("none")
        });
        if !is_localhost_host || cross_origin || bad_fetch_site {
            return write_json(
                &mut stream,
                403,
                "Forbidden",
                None,
                json!({ "error": "challenge info requires same-origin localhost request" }),
            )
            .await;
        }
        let cid = query.get("cid").map(String::as_str).unwrap_or("");
        return match state.webauthn.describe_challenge(cid) {
            Ok(summary) => {
                let allow_credentials: Vec<Value> = summary
                    .allow_credential_ids
                    .iter()
                    .map(|(id, transports)| {
                        json!({
                            "type": "public-key",
                            "id": id,
                            "transports": transports,
                        })
                    })
                    .collect();
                write_json(
                    &mut stream,
                    200,
                    "OK",
                    origin_hdr,
                    json!({
                        "challengeId": summary.challenge_id,
                        "intent": summary.intent.as_str(),
                        "site": summary.site,
                        "canonicalId": summary.canonical_id,
                        "artifactDigest": summary.artifact_digest,
                        "challenge": summary.challenge_b64url,
                        "allowCredentials": allow_credentials,
                        "userVerification": summary.user_verification,
                    }),
                )
                .await
            }
            Err(e) => {
                write_json(
                    &mut stream,
                    404,
                    "Not Found",
                    origin_hdr,
                    json!({ "error": e.to_string() }),
                )
                .await
            }
        };
    }

    if req.method == "POST" && path == "/api/auth/verify" {
        if !is_localhost_host
            || !origin_hdr
                .is_some_and(|o| normalize_origin(o).eq_ignore_ascii_case(&ceremony_origin))
        {
            return write_json(
                &mut stream,
                403,
                "Forbidden",
                origin_hdr,
                json!({ "error": "WebAuthn verify requires http://localhost origin" }),
            )
            .await;
        }
        let parsed: AuthVerifyReq = match serde_json::from_slice(&req.body) {
            Ok(v) => v,
            Err(e) => {
                return write_json(
                    &mut stream,
                    400,
                    "Bad Request",
                    origin_hdr,
                    json!({ "error": e.to_string() }),
                )
                .await;
            }
        };
        return match state.webauthn.complete_challenge(
            &parsed.challenge_id,
            &ceremony_origin,
            &parsed.credential_id,
            &parsed.client_data_json,
            &parsed.authenticator_data,
            &parsed.signature,
        ) {
            Ok(out) => {
                write_json(
                    &mut stream,
                    200,
                    "OK",
                    origin_hdr,
                    json!({ "ok": true, "keyLabel": out.key_label }),
                )
                .await
            }
            Err(e) => {
                write_json(
                    &mut stream,
                    403,
                    "Forbidden",
                    origin_hdr,
                    json!({ "error": e.to_string() }),
                )
                .await
            }
        };
    }

    if req.method == "POST" && path == "/api/auth/challenge" {
        let Some(req_origin) = origin_hdr else {
            return write_json(
                &mut stream,
                403,
                "Forbidden",
                None,
                json!({ "error": "Origin header required" }),
            )
            .await;
        };
        let parsed: AuthChallengeReq = match serde_json::from_slice(&req.body) {
            Ok(v) => v,
            Err(e) => {
                return write_json(
                    &mut stream,
                    400,
                    "Bad Request",
                    origin_hdr,
                    json!({ "error": e.to_string() }),
                )
                .await;
            }
        };
        let intent = match ActionIntent::parse(&parsed.intent) {
            Ok(i) => i,
            Err(e) => {
                return write_json(
                    &mut stream,
                    400,
                    "Bad Request",
                    origin_hdr,
                    json!({ "error": e.to_string() }),
                )
                .await;
            }
        };
        if intent != ActionIntent::SessionUnlock && !is_authorized(&req, &state) {
            return write_json(
                &mut stream,
                401,
                "Unauthorized",
                origin_hdr,
                json!({ "error": "session unlock required before issuing gate challenge" }),
            )
            .await;
        }
        let (target_rt, bound_site) = match state.site_runtime(
            origin_hdr,
            parsed.page_origin.as_deref(),
            parsed.site.as_deref(),
        ) {
            Ok(pair) => pair,
            Err(msg) => {
                return write_json(
                    &mut stream,
                    403,
                    "Forbidden",
                    origin_hdr,
                    json!({ "error": msg }),
                )
                .await;
            }
        };
        let site_name = bound_site.unwrap_or("default");
        let canonical_id = parsed.canonical_id.as_deref().unwrap_or("");
        let artifact_digest = match intent {
            ActionIntent::SessionUnlock => String::new(),
            ActionIntent::Gate1Approve => {
                let Some(rep) = target_rt.repair_progress(canonical_id) else {
                    return write_json(
                        &mut stream,
                        404,
                        "Not Found",
                        origin_hdr,
                        json!({ "error": "repair session not found" }),
                    )
                    .await;
                };
                if rep.phase != RepairPhase::AwaitingDiffApproval {
                    return write_json(
                        &mut stream,
                        409,
                        "Conflict",
                        origin_hdr,
                        json!({ "error": "repair is not awaiting diff approval" }),
                    )
                    .await;
                }
                rep.patch_sha256.unwrap_or_default()
            }
            ActionIntent::Gate2Deploy => {
                let Some(rep) = target_rt.repair_progress(canonical_id) else {
                    return write_json(
                        &mut stream,
                        409,
                        "Conflict",
                        origin_hdr,
                        json!({ "error": "cannot deploy without completed repair" }),
                    )
                    .await;
                };
                if rep.phase != RepairPhase::Completed || rep.reverted || rep.error.is_some() {
                    return write_json(
                        &mut stream,
                        409,
                        "Conflict",
                        origin_hdr,
                        json!({ "error": "repair is not completed and verified" }),
                    )
                    .await;
                }
                rep.patch_sha256
                    .unwrap_or_else(|| sha256_hex(canonical_id.as_bytes()))
            }
            ActionIntent::Gate1Revert => sha256_hex(canonical_id.as_bytes()),
        };

        return match state.webauthn.issue_challenge(
            intent,
            site_name,
            canonical_id,
            &artifact_digest,
            &normalize_origin(req_origin),
        ) {
            Ok(summary) => {
                let auth_url = format!("{ceremony_origin}/auth?cid={}", summary.challenge_id);
                write_json(
                    &mut stream,
                    200,
                    "OK",
                    origin_hdr,
                    json!({
                        "challengeId": summary.challenge_id,
                        "authUrl": auth_url,
                        "artifactDigest": summary.artifact_digest,
                    }),
                )
                .await
            }
            Err(e) => {
                write_json(
                    &mut stream,
                    403,
                    "Forbidden",
                    origin_hdr,
                    json!({ "error": e.to_string() }),
                )
                .await
            }
        };
    }

    if req.method == "GET" && path == "/api/auth/result" {
        let Some(req_origin) = origin_hdr else {
            return write_json(
                &mut stream,
                403,
                "Forbidden",
                None,
                json!({ "error": "Origin header required" }),
            )
            .await;
        };
        let cid = query.get("cid").map(String::as_str).unwrap_or("");
        return if let Some(out) =
            state
                .webauthn
                .take_result(cid, &normalize_origin(req_origin), &ceremony_origin)
        {
            write_json(
                &mut stream,
                200,
                "OK",
                origin_hdr,
                json!({
                    "done": true,
                    "intent": out.intent.as_str(),
                    "token": out.token,
                    "canonicalId": out.canonical_id,
                    "artifactDigest": out.artifact_digest,
                    "keyLabel": out.key_label,
                }),
            )
            .await
        } else {
            write_json(
                &mut stream,
                202,
                "Accepted",
                origin_hdr,
                json!({ "done": false, "pending": true }),
            )
            .await
        };
    }

    if req.method == "GET" && path == "/wingwalk.js" {
        let Some(org) = origin_hdr else {
            return write_json(
                &mut stream,
                403,
                "Forbidden",
                None,
                json!({ "error": "Origin header required to load /wingwalk.js" }),
            )
            .await;
        };
        if req
            .headers
            .get("sec-fetch-mode")
            .is_some_and(|m| m.eq_ignore_ascii_case("no-cors"))
        {
            return write_json(
                &mut stream,
                403,
                "Forbidden",
                None,
                json!({ "error": "crossorigin=\"anonymous\" CORS script tag required" }),
            )
            .await;
        }
        return write_http_response(
            &mut stream,
            200,
            "OK",
            "application/javascript; charset=utf-8",
            Some(org),
            &[("Cross-Origin-Resource-Policy", "cross-origin")],
            WIDGET_JS.as_bytes(),
        )
        .await;
    }

    if req.method == "GET" && path == "/api/handshake" {
        let Some(org) = origin_hdr else {
            return write_json(
                &mut stream,
                403,
                "Forbidden",
                None,
                json!({ "error": "Origin header required for bridge handshake" }),
            )
            .await;
        };
        let Some(nonce) = query.get("nonce").map(String::as_str) else {
            return write_json(
                &mut stream,
                400,
                "Bad Request",
                Some(org),
                json!({ "error": "missing nonce query parameter" }),
            )
            .await;
        };
        if !is_valid_nonce(nonce) {
            return write_json(
                &mut stream,
                400,
                "Bad Request",
                Some(org),
                json!({ "error": "invalid handshake nonce" }),
            )
            .await;
        }
        let origin_norm = normalize_origin(org);
        let msg = format!("wingwalk-server-proof:{nonce}:{origin_norm}");
        let proof = hmac_sha256_hex(state.token.as_bytes(), msg.as_bytes());
        return write_json(
            &mut stream,
            200,
            "OK",
            Some(org),
            json!({
                "protocol": "wingwalk-bridge-v2",
                "bridgeId": state.bridge_id,
                "proof": proof,
            }),
        )
        .await;
    }

    if !is_authorized(&req, &state) {
        return write_json(
            &mut stream,
            401,
            "Unauthorized",
            origin_hdr,
            json!({
                "error": if state.webauthn.mode() == WebAuthnMode::Strict {
                    "YubiKey hardware unlock required"
                } else {
                    "missing or invalid bearer token"
                },
                "webauthnRequired": state.webauthn.mode() == WebAuthnMode::Strict,
            }),
        )
        .await;
    }

    let origin_norm = origin_hdr.map(normalize_origin).unwrap_or_default();

    match (req.method.as_str(), path) {
        ("POST", "/api/auth/logout") => {
            if let Some(tok) = bearer_token(&req) {
                state.webauthn.revoke_session(tok);
            }
            write_json(
                &mut stream,
                200,
                "OK",
                origin_hdr,
                json!({ "loggedOut": true }),
            )
            .await
        }
        ("GET", "/api/health") => {
            let page_origin = query.get("pageOrigin").map(String::as_str);
            let (rt, bound_site) = match state.site_runtime(origin_hdr, page_origin, None) {
                Ok(pair) => pair,
                Err(msg) => {
                    return write_json(
                        &mut stream,
                        403,
                        "Forbidden",
                        origin_hdr,
                        json!({ "error": msg }),
                    )
                    .await;
                }
            };
            let seats = rt.available_seats();
            write_json(
                &mut stream,
                200,
                "OK",
                origin_hdr,
                json!({
                    "ok": true,
                    "seats": seats,
                    "mutationsEnabled": state.allow_mutations,
                    "site": bound_site,
                    "webauthnMode": state.webauthn.mode(),
                    "enrolledKeys": state.webauthn.enrolled_keys().len(),
                }),
            )
            .await
        }
        ("POST", "/api/explain") => {
            let parsed: ExplainApiReq = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(e) => {
                    return write_json(
                        &mut stream,
                        400,
                        "Bad Request",
                        origin_hdr,
                        json!({ "error": e.to_string() }),
                    )
                    .await;
                }
            };
            let (target_rt, _) = match state.site_runtime(
                origin_hdr,
                parsed.page_origin.as_deref(),
                parsed.site.as_deref(),
            ) {
                Ok(pair) => pair,
                Err(msg) => {
                    return write_json(
                        &mut stream,
                        403,
                        "Forbidden",
                        origin_hdr,
                        json!({ "error": msg }),
                    )
                    .await;
                }
            };
            for ev in parsed.events {
                target_rt.log_event(ev.level, ev.source, ev.message);
            }
            let title = parsed.title.unwrap_or_else(|| "Web Bug".to_owned());
            let ui_hint = parsed.ui_hint.unwrap_or_default();
            let subj = if let Some(b64_png) = parsed.screenshot_png_base64.as_deref() {
                let raw_png = match decode_base64(b64_png) {
                    Ok(bytes) => bytes,
                    Err(msg) => {
                        return write_json(
                            &mut stream,
                            400,
                            "Bad Request",
                            origin_hdr,
                            json!({ "error": format!("invalid screenshot base64: {msg}") }),
                        )
                        .await;
                    }
                };
                if raw_png.len() > MAX_SCREENSHOT_BYTES {
                    return write_json(
                        &mut stream,
                        413,
                        "Payload Too Large",
                        origin_hdr,
                        json!({ "error": "screenshot exceeds 4 MiB limit" }),
                    )
                    .await;
                }
                let dyn_img =
                    match image::load_from_memory_with_format(&raw_png, image::ImageFormat::Png) {
                        Ok(img) => img,
                        Err(e) => {
                            return write_json(
                                &mut stream,
                                400,
                                "Bad Request",
                                origin_hdr,
                                json!({ "error": format!("invalid PNG screenshot: {e}") }),
                            )
                            .await;
                        }
                    };
                let (w, h) = (dyn_img.width(), dyn_img.height());
                if w == 0 || h == 0 || w > MAX_IMAGE_DIM || h > MAX_IMAGE_DIM {
                    return write_json(
                        &mut stream,
                        400,
                        "Bad Request",
                        origin_hdr,
                        json!({ "error": format!("screenshot dimensions {w}x{h} outside 1..={MAX_IMAGE_DIM}") }),
                    )
                    .await;
                }
                let rgba = dyn_img.to_rgba8().into_raw();
                let scale = parsed
                    .selection_rect
                    .map(|r| r.scale_factor)
                    .filter(|s| s.is_finite() && *s > 0.0)
                    .unwrap_or(1.0);
                let frame = match CapturedFrame::from_rgba(w, h, scale, rgba) {
                    Ok(f) => f,
                    Err(e) => {
                        return write_json(
                            &mut stream,
                            400,
                            "Bad Request",
                            origin_hdr,
                            json!({ "error": e.to_string() }),
                        )
                        .await;
                    }
                };
                let region = parsed.selection_rect.unwrap_or_else(|| {
                    SelectionRegion::new(0.0, 0.0, (w as f32) / scale, (h as f32) / scale, scale)
                });
                let cap_dir = private_capture_dir()?;
                let stem_path = unique_private_capture_path("ext-crop", "png")?;
                let stem = stem_path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("ext-crop")
                    .to_owned();
                let att = frame.crop_and_annotate(region, &cap_dir, &stem)?;
                CalloutSubject::visual_region(
                    format!("web:visual:{}", crate::repair::now_ms()),
                    title,
                    ui_hint,
                    att,
                )
            } else {
                CalloutSubject::alert(
                    format!("web:{}", crate::repair::now_ms()),
                    title,
                    parsed.category.unwrap_or_else(|| "Web".to_owned()),
                    parsed.current_value.unwrap_or_default(),
                    ui_hint,
                )
            };
            let id = target_rt.request_explain_with_options(
                subj,
                RoutingMode::AutoTiered,
                parsed.deliberation.unwrap_or(DeliberationMode::Parallel),
                parsed.selected_seats,
                parsed.seat_count,
                parsed.user_prompt,
                parsed.app_context,
                true,
            );
            write_json(
                &mut stream,
                200,
                "OK",
                origin_hdr,
                json!({ "canonicalId": id }),
            )
            .await
        }
        ("POST", "/api/watch") => {
            let parsed: WatchIngestReq = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(e) => {
                    return write_json(
                        &mut stream,
                        400,
                        "Bad Request",
                        origin_hdr,
                        json!({ "error": e.to_string() }),
                    )
                    .await;
                }
            };
            let (target_rt, _) = match state.site_runtime(
                origin_hdr,
                parsed.page_origin.as_deref(),
                parsed.site.as_deref(),
            ) {
                Ok(pair) => pair,
                Err(msg) => {
                    return write_json(
                        &mut stream,
                        403,
                        "Forbidden",
                        origin_hdr,
                        json!({ "error": msg }),
                    )
                    .await;
                }
            };

            let target_str = parsed.target.unwrap_or_else(|| "Web App".to_owned());
            let mut session = WatchSession::start(
                parsed.surface.unwrap_or_else(|| "web".to_owned()),
                target_str.clone(),
                parsed.viewport_w.unwrap_or(1280.0),
                parsed.viewport_h.unwrap_or(800.0),
                parsed.scale_factor.unwrap_or(1.0),
            );
            for ev in parsed.events {
                if let WatchEventKind::AppLog {
                    ref level,
                    ref source,
                    ref message,
                } = ev.kind
                {
                    target_rt.log_event(level.clone(), source.clone(), message.clone());
                }
                session.record_event(ev.t_ms, ev.kind);
            }
            for dt in parsed.frame_dts_ms {
                session.record_frame_dt(parsed.duration_ms.unwrap_or(0), dt);
            }

            let mut stt_res: Option<VoiceTranscriptResult> = None;
            if let Some(ref b64) = parsed.audio_wav_base64
                && parsed.voice_segments.is_empty()
                && parsed
                    .transcript
                    .as_deref()
                    .is_none_or(|s| s.trim().is_empty())
                && let Ok(wav_bytes) = decode_base64(b64)
                && let Ok(wav_path) =
                    crate::sandbox::unique_private_capture_path("watch-wav", "wav")
                && crate::sandbox::write_private_file(&wav_path, &wav_bytes).is_ok()
            {
                let vcfg = state.voice_config.clone();
                let wp = wav_path.clone();
                if let Ok(res) =
                    tokio::task::spawn_blocking(move || transcribe_wav(&wp, &vcfg)).await
                {
                    stt_res = Some(res);
                }
                let _ = std::fs::remove_file(&wav_path);
            }

            if let Some(ref res) = stt_res {
                session.attach_voice_segments(
                    &res.segments,
                    Some(&res.full_text),
                    Some(&res.engine),
                    res.warning.as_deref(),
                );
            } else if !parsed.voice_segments.is_empty() || parsed.transcript.is_some() {
                session.attach_voice_segments(
                    &parsed.voice_segments,
                    parsed.transcript.as_deref(),
                    Some("browser-speech"),
                    None,
                );
            }

            let user_note = parsed
                .user_prompt
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| {
                    stt_res
                        .as_ref()
                        .map(|r| r.full_text.clone())
                        .or_else(|| parsed.transcript.clone())
                        .unwrap_or_default()
                });
            if !user_note.trim().is_empty() {
                session.set_user_note(&user_note);
            }

            let bundle = session.finalize(parsed.duration_ms.unwrap_or(0));
            let watch_dir = crate::sandbox::private_capture_dir()
                .unwrap_or_else(|_| std::env::temp_dir().join("wingwalk-watch"))
                .join("watch");
            let json_path = bundle
                .save_to_dir(&watch_dir)
                .unwrap_or_else(|_| watch_dir.join(&bundle.session_id).join("session.json"));
            let att = bundle.to_attachment(json_path);
            let title = parsed
                .title
                .unwrap_or_else(|| format!("Watch Me · {target_str}"));
            let prompt_text = if user_note.trim().is_empty() {
                "Analyze this Watch Me causal recording, detected anomalies, network/DOM responses, and explain or fix the issue.".to_owned()
            } else {
                user_note.clone()
            };
            let subj = CalloutSubject::watch_session(
                format!("watch:{}", bundle.session_id),
                title,
                prompt_text.clone(),
                att.clone(),
                None,
            );
            let canonical_id = target_rt.request_explain_with_options(
                subj,
                RoutingMode::AutoTiered,
                parsed.deliberation.unwrap_or(DeliberationMode::Parallel),
                parsed.selected_seats,
                parsed.seat_count,
                Some(prompt_text),
                parsed.app_context,
                true,
            );

            write_json(
                &mut stream,
                200,
                "OK",
                origin_hdr,
                json!({
                    "canonicalId": canonical_id,
                    "sessionId": bundle.session_id,
                    "summary": format!(
                        "{:.1}s · {} events · {} anomalies",
                        bundle.duration_ms as f64 / 1000.0,
                        bundle.events.len(),
                        bundle.anomalies.len()
                    ),
                    "anomalies": bundle.anomalies,
                    "metrics": bundle.metrics,
                    "transcript": att.transcript,
                }),
            )
            .await
        }
        ("POST", "/api/voice/transcribe") => {
            let mut req_locale: Option<String> = None;
            let wav_bytes = if req
                .headers
                .get("content-type")
                .is_some_and(|c| c.to_ascii_lowercase().starts_with("audio/"))
            {
                req.body.clone()
            } else {
                let parsed: VoiceTranscribeReq = match serde_json::from_slice(&req.body) {
                    Ok(v) => v,
                    Err(e) => {
                        return write_json(
                            &mut stream,
                            400,
                            "Bad Request",
                            origin_hdr,
                            json!({ "error": e.to_string() }),
                        )
                        .await;
                    }
                };
                req_locale = parsed.locale;
                match decode_base64(&parsed.audio_wav_base64) {
                    Ok(b) => b,
                    Err(msg) => {
                        return write_json(
                            &mut stream,
                            400,
                            "Bad Request",
                            origin_hdr,
                            json!({ "error": msg }),
                        )
                        .await;
                    }
                }
            };

            let wav_path = match crate::sandbox::unique_private_capture_path("voice", "wav") {
                Ok(p) => p,
                Err(e) => {
                    return write_json(
                        &mut stream,
                        500,
                        "Internal Server Error",
                        origin_hdr,
                        json!({ "error": e.to_string() }),
                    )
                    .await;
                }
            };
            if let Err(e) = crate::sandbox::write_private_file(&wav_path, &wav_bytes) {
                return write_json(
                    &mut stream,
                    500,
                    "Internal Server Error",
                    origin_hdr,
                    json!({ "error": e.to_string() }),
                )
                .await;
            }
            let mut vcfg = state.voice_config.clone();
            if let Some(loc) = req_locale.filter(|s| !s.trim().is_empty()) {
                vcfg.locale = loc;
            }
            let wp = wav_path.clone();
            let res = tokio::task::spawn_blocking(move || transcribe_wav(&wp, &vcfg))
                .await
                .unwrap_or_else(|e| VoiceTranscriptResult {
                    full_text: String::new(),
                    segments: Vec::new(),
                    engine: "none".to_owned(),
                    warning: Some(format!("STT task error: {e}")),
                });
            let _ = std::fs::remove_file(&wav_path);

            write_json(
                &mut stream,
                200,
                "OK",
                origin_hdr,
                serde_json::to_value(res)?,
            )
            .await
        }
        ("GET", "/api/session") => {
            let id = query.get("id").map(String::as_str).unwrap_or("");
            let (target_rt, _) = match state.site_runtime(
                origin_hdr,
                query.get("pageOrigin").map(String::as_str),
                query.get("site").map(String::as_str),
            ) {
                Ok(pair) => pair,
                Err(msg) => {
                    return write_json(
                        &mut stream,
                        403,
                        "Forbidden",
                        origin_hdr,
                        json!({ "error": msg }),
                    )
                    .await;
                }
            };
            let snap = SessionSnapshot {
                session: target_rt
                    .explain_session(id)
                    .as_ref()
                    .map(ExplainSessionDto::from),
                repair: target_rt.repair_progress(id),
            };
            write_json(
                &mut stream,
                200,
                "OK",
                origin_hdr,
                serde_json::to_value(snap)?,
            )
            .await
        }
        ("GET", "/api/events") => {
            let id = query.get("id").cloned().unwrap_or_default();
            let (target_rt, _) = match state.site_runtime(
                origin_hdr,
                query.get("pageOrigin").map(String::as_str),
                query.get("site").map(String::as_str),
            ) {
                Ok(pair) => pair,
                Err(msg) => {
                    return write_json(
                        &mut stream,
                        403,
                        "Forbidden",
                        origin_hdr,
                        json!({ "error": msg }),
                    )
                    .await;
                }
            };
            let mut head = String::from(
                "HTTP/1.1 200 OK\r\n\
                 Content-Type: text/event-stream\r\n\
                 Cache-Control: no-store\r\n\
                 X-Content-Type-Options: nosniff\r\n\
                 X-Frame-Options: DENY\r\n\
                 Content-Security-Policy: default-src 'none'; frame-ancestors 'none'\r\n\
                 Connection: close\r\n",
            );
            if let Some(org) = origin_hdr {
                head.push_str(&format!(
                    "Access-Control-Allow-Origin: {org}\r\nAccess-Control-Allow-Private-Network: true\r\nVary: Origin\r\n"
                ));
            }
            head.push_str("\r\n");
            stream.write_all(head.as_bytes()).await?;

            let mut last_payload = String::new();
            for tick in 0..4800_u32 {
                let sess = target_rt.explain_session(&id);
                let rep = target_rt.repair_progress(&id);
                let done = sess.as_ref().is_some_and(|s| !s.loading)
                    && rep.as_ref().is_none_or(|r| !r.phase.is_active());
                let payload = serde_json::to_string(&SessionSnapshot {
                    session: sess.as_ref().map(ExplainSessionDto::from),
                    repair: rep,
                })?;
                if payload != last_payload {
                    if stream
                        .write_all(format!("data: {payload}\n\n").as_bytes())
                        .await
                        .is_err()
                    {
                        break;
                    }
                    let _ = stream.flush().await;
                    last_payload = payload;
                } else if tick % 20 == 19 {
                    if stream.write_all(b": keepalive\n\n").await.is_err() {
                        break;
                    }
                    let _ = stream.flush().await;
                }
                if done {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            Ok(())
        }
        ("POST", "/api/checkin") => {
            let parsed: CheckinApiReq = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(e) => {
                    return write_json(
                        &mut stream,
                        400,
                        "Bad Request",
                        origin_hdr,
                        json!({ "error": e.to_string() }),
                    )
                    .await;
                }
            };
            let (target_rt, _) = match state.site_runtime(
                origin_hdr,
                parsed.page_origin.as_deref(),
                parsed.site.as_deref(),
            ) {
                Ok(pair) => pair,
                Err(msg) => {
                    return write_json(
                        &mut stream,
                        403,
                        "Forbidden",
                        origin_hdr,
                        json!({ "error": msg }),
                    )
                    .await;
                }
            };
            let ok = match parsed.action.as_str() {
                "cancel" => target_rt.cancel_job(&parsed.canonical_id),
                "extend" => target_rt
                    .extend_job_wait(&parsed.canonical_id, parsed.extra_secs.unwrap_or(180)),
                "proceed" => target_rt.proceed_without_stalled(&parsed.canonical_id),
                _ => false,
            };
            write_json(&mut stream, 200, "OK", origin_hdr, json!({ "ok": ok })).await
        }
        ("POST", "/api/repair") => {
            if !state.allow_mutations {
                return write_json(
                    &mut stream,
                    403,
                    "Forbidden",
                    origin_hdr,
                    json!({ "error": "bridge mutations disabled (start with --allow-mutations or bridge.allow_mutations = true)" }),
                )
                .await;
            }
            let parsed: CanonicalIdReq = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(e) => {
                    return write_json(
                        &mut stream,
                        400,
                        "Bad Request",
                        origin_hdr,
                        json!({ "error": e.to_string() }),
                    )
                    .await;
                }
            };
            let (target_rt, _) = match state.site_runtime(
                origin_hdr,
                parsed.page_origin.as_deref(),
                parsed.site.as_deref(),
            ) {
                Ok(pair) => pair,
                Err(msg) => {
                    return write_json(
                        &mut stream,
                        403,
                        "Forbidden",
                        origin_hdr,
                        json!({ "error": msg }),
                    )
                    .await;
                }
            };
            let Some(sess) = target_rt.explain_session(&parsed.canonical_id) else {
                return write_json(
                    &mut stream,
                    404,
                    "Not Found",
                    origin_hdr,
                    json!({ "error": "session not found" }),
                )
                .await;
            };
            let Some(diag) = sess.diagnosis else {
                return write_json(
                    &mut stream,
                    400,
                    "Bad Request",
                    origin_hdr,
                    json!({ "error": "diagnosis not ready" }),
                )
                .await;
            };
            if !diag.can_fix {
                return write_json(
                    &mut stream,
                    403,
                    "Forbidden",
                    origin_hdr,
                    json!({ "error": "diagnosis does not authorize a code fix (canFix == false)" }),
                )
                .await;
            }
            if diag.murderboard_blocked && !parsed.override_murderboard {
                return write_json(
                    &mut stream,
                    403,
                    "Forbidden",
                    origin_hdr,
                    json!({ "error": "murderboard blocked this repair; explicit overrideMurderboard required" }),
                )
                .await;
            }

            if state.webauthn.mode() == WebAuthnMode::Off
                && let Some(resp) = enforce_oob_approval(
                    &mut stream,
                    &state,
                    origin_hdr,
                    &origin_norm,
                    "repair",
                    &parsed.canonical_id,
                    None,
                    parsed.challenge_id.as_deref(),
                    parsed.approval_code.as_deref(),
                )
                .await?
            {
                return Ok(resp);
            }

            let id = target_rt.request_repair_with_override(
                sess.subject,
                diag,
                RoutingMode::AutoTiered,
                parsed.user_notes,
                parsed.override_murderboard,
            );
            write_json(
                &mut stream,
                200,
                "OK",
                origin_hdr,
                json!({ "canonicalId": id }),
            )
            .await
        }
        ("POST", "/api/repair/approve") => {
            if !state.allow_mutations {
                return write_json(
                    &mut stream,
                    403,
                    "Forbidden",
                    origin_hdr,
                    json!({ "error": "bridge mutations disabled (start with --allow-mutations or bridge.allow_mutations = true)" }),
                )
                .await;
            }
            let parsed: CanonicalIdReq = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(e) => {
                    return write_json(
                        &mut stream,
                        400,
                        "Bad Request",
                        origin_hdr,
                        json!({ "error": e.to_string() }),
                    )
                    .await;
                }
            };
            let (target_rt, bound_site) = match state.site_runtime(
                origin_hdr,
                parsed.page_origin.as_deref(),
                parsed.site.as_deref(),
            ) {
                Ok(pair) => pair,
                Err(msg) => {
                    return write_json(
                        &mut stream,
                        403,
                        "Forbidden",
                        origin_hdr,
                        json!({ "error": msg }),
                    )
                    .await;
                }
            };
            let Some(rep) = target_rt.repair_progress(&parsed.canonical_id) else {
                return write_json(
                    &mut stream,
                    404,
                    "Not Found",
                    origin_hdr,
                    json!({ "error": "repair session not found" }),
                )
                .await;
            };
            if rep.phase != RepairPhase::AwaitingDiffApproval {
                return write_json(
                    &mut stream,
                    409,
                    "Conflict",
                    origin_hdr,
                    json!({ "error": "repair is not awaiting diff approval" }),
                )
                .await;
            }
            let Some(expected_sha) = rep.patch_sha256.as_deref() else {
                return write_json(
                    &mut stream,
                    409,
                    "Conflict",
                    origin_hdr,
                    json!({ "error": "missing staged patch digest" }),
                )
                .await;
            };
            let Some(provided_sha) = parsed.patch_sha256.as_deref() else {
                return write_json(
                    &mut stream,
                    400,
                    "Bad Request",
                    origin_hdr,
                    json!({ "error": "patchSha256 is required to approve staged diff" }),
                )
                .await;
            };
            if !ct_eq(provided_sha.trim().as_bytes(), expected_sha.as_bytes()) {
                return write_json(
                    &mut stream,
                    409,
                    "Conflict",
                    origin_hdr,
                    json!({ "error": "patchSha256 mismatch" }),
                )
                .await;
            }

            if state.webauthn.mode() != WebAuthnMode::Off {
                if let Some(resp) = enforce_webauthn_gate(
                    &mut stream,
                    &state,
                    origin_hdr,
                    &origin_norm,
                    ActionIntent::Gate1Approve,
                    bound_site.unwrap_or("default"),
                    &parsed.canonical_id,
                    expected_sha,
                    parsed.webauthn_approval_token.as_deref(),
                )
                .await?
                {
                    return Ok(resp);
                }
            } else if let Some(resp) = enforce_oob_approval(
                &mut stream,
                &state,
                origin_hdr,
                &origin_norm,
                "approve_diff",
                &parsed.canonical_id,
                Some(expected_sha.to_owned()),
                parsed.challenge_id.as_deref(),
                parsed.approval_code.as_deref(),
            )
            .await?
            {
                return Ok(resp);
            }

            match target_rt.approve_staged_patch(&parsed.canonical_id, expected_sha) {
                Ok(()) => {
                    write_json(
                        &mut stream,
                        200,
                        "OK",
                        origin_hdr,
                        json!({ "approved": true, "canonicalId": parsed.canonical_id }),
                    )
                    .await
                }
                Err(e) => {
                    write_json(
                        &mut stream,
                        400,
                        "Bad Request",
                        origin_hdr,
                        json!({ "error": e.to_string() }),
                    )
                    .await
                }
            }
        }
        ("POST", "/api/repair/reject") => {
            let parsed: CanonicalIdReq = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(e) => {
                    return write_json(
                        &mut stream,
                        400,
                        "Bad Request",
                        origin_hdr,
                        json!({ "error": e.to_string() }),
                    )
                    .await;
                }
            };
            let (target_rt, _) = match state.site_runtime(
                origin_hdr,
                parsed.page_origin.as_deref(),
                parsed.site.as_deref(),
            ) {
                Ok(pair) => pair,
                Err(msg) => {
                    return write_json(
                        &mut stream,
                        403,
                        "Forbidden",
                        origin_hdr,
                        json!({ "error": msg }),
                    )
                    .await;
                }
            };
            match target_rt.reject_staged_patch(&parsed.canonical_id) {
                Ok(()) => {
                    write_json(
                        &mut stream,
                        200,
                        "OK",
                        origin_hdr,
                        json!({ "rejected": true }),
                    )
                    .await
                }
                Err(e) => {
                    write_json(
                        &mut stream,
                        400,
                        "Bad Request",
                        origin_hdr,
                        json!({ "error": e.to_string() }),
                    )
                    .await
                }
            }
        }
        ("POST", "/api/revert") => {
            if !state.allow_mutations {
                return write_json(
                    &mut stream,
                    403,
                    "Forbidden",
                    origin_hdr,
                    json!({ "error": "bridge mutations disabled (start with --allow-mutations or bridge.allow_mutations = true)" }),
                )
                .await;
            }
            let parsed: CanonicalIdReq = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(e) => {
                    return write_json(
                        &mut stream,
                        400,
                        "Bad Request",
                        origin_hdr,
                        json!({ "error": e.to_string() }),
                    )
                    .await;
                }
            };
            let (target_rt, bound_site) = match state.site_runtime(
                origin_hdr,
                parsed.page_origin.as_deref(),
                parsed.site.as_deref(),
            ) {
                Ok(pair) => pair,
                Err(msg) => {
                    return write_json(
                        &mut stream,
                        403,
                        "Forbidden",
                        origin_hdr,
                        json!({ "error": msg }),
                    )
                    .await;
                }
            };
            let Some(rep) = target_rt.repair_progress(&parsed.canonical_id) else {
                return write_json(
                    &mut stream,
                    409,
                    "Conflict",
                    origin_hdr,
                    json!({ "error": "no revertible repair backup for this session" }),
                )
                .await;
            };
            if !rep.can_revert || rep.reverted {
                return write_json(
                    &mut stream,
                    409,
                    "Conflict",
                    origin_hdr,
                    json!({ "error": "no revertible repair backup for this session" }),
                )
                .await;
            }
            let revert_digest = sha256_hex(parsed.canonical_id.as_bytes());
            if state.webauthn.mode() != WebAuthnMode::Off {
                if let Some(resp) = enforce_webauthn_gate(
                    &mut stream,
                    &state,
                    origin_hdr,
                    &origin_norm,
                    ActionIntent::Gate1Revert,
                    bound_site.unwrap_or("default"),
                    &parsed.canonical_id,
                    &revert_digest,
                    parsed.webauthn_approval_token.as_deref(),
                )
                .await?
                {
                    return Ok(resp);
                }
            } else if let Some(resp) = enforce_oob_approval(
                &mut stream,
                &state,
                origin_hdr,
                &origin_norm,
                "revert",
                &parsed.canonical_id,
                None,
                parsed.challenge_id.as_deref(),
                parsed.approval_code.as_deref(),
            )
            .await?
            {
                return Ok(resp);
            }
            match target_rt.revert_repair(&parsed.canonical_id) {
                Ok(files) => {
                    write_json(
                        &mut stream,
                        200,
                        "OK",
                        origin_hdr,
                        json!({ "reverted": files }),
                    )
                    .await
                }
                Err(e) => {
                    write_json(
                        &mut stream,
                        400,
                        "Bad Request",
                        origin_hdr,
                        json!({ "error": e.to_string() }),
                    )
                    .await
                }
            }
        }
        ("POST", "/api/deploy") => {
            if !state.allow_mutations {
                return write_json(
                    &mut stream,
                    403,
                    "Forbidden",
                    origin_hdr,
                    json!({ "error": "bridge mutations disabled (start with --allow-mutations or bridge.allow_mutations = true)" }),
                )
                .await;
            }
            let parsed: CanonicalIdReq = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(e) => {
                    return write_json(
                        &mut stream,
                        400,
                        "Bad Request",
                        origin_hdr,
                        json!({ "error": e.to_string() }),
                    )
                    .await;
                }
            };
            let (target_rt, bound_site) = match state.site_runtime(
                origin_hdr,
                parsed.page_origin.as_deref(),
                parsed.site.as_deref(),
            ) {
                Ok(pair) => pair,
                Err(msg) => {
                    return write_json(
                        &mut stream,
                        403,
                        "Forbidden",
                        origin_hdr,
                        json!({ "error": msg }),
                    )
                    .await;
                }
            };
            let Some(rep) = target_rt.repair_progress(&parsed.canonical_id) else {
                return write_json(
                    &mut stream,
                    409,
                    "Conflict",
                    origin_hdr,
                    json!({ "error": "cannot deploy: no completed, verified repair for this session" }),
                )
                .await;
            };
            if rep.phase != RepairPhase::Completed
                || rep.error.is_some()
                || rep.reverted
                || (target_rt.policy().verify_tests && !rep.verified)
            {
                return write_json(
                    &mut stream,
                    409,
                    "Conflict",
                    origin_hdr,
                    json!({ "error": "cannot deploy: repair must be completed and verified first" }),
                )
                .await;
            }
            if target_rt.policy().deploy_cmd.is_none() {
                return write_json(
                    &mut stream,
                    400,
                    "Bad Request",
                    origin_hdr,
                    json!({ "error": "no `repair.deploy_cmd` configured for Gate-2 deploy" }),
                )
                .await;
            }

            let deploy_digest = rep
                .patch_sha256
                .clone()
                .unwrap_or_else(|| sha256_hex(parsed.canonical_id.as_bytes()));
            if state.webauthn.mode() != WebAuthnMode::Off {
                if let Some(resp) = enforce_webauthn_gate(
                    &mut stream,
                    &state,
                    origin_hdr,
                    &origin_norm,
                    ActionIntent::Gate2Deploy,
                    bound_site.unwrap_or("default"),
                    &parsed.canonical_id,
                    &deploy_digest,
                    parsed.webauthn_approval_token.as_deref(),
                )
                .await?
                {
                    return Ok(resp);
                }
            } else if let Some(resp) = enforce_oob_approval(
                &mut stream,
                &state,
                origin_hdr,
                &origin_norm,
                "deploy",
                &parsed.canonical_id,
                None,
                parsed.challenge_id.as_deref(),
                parsed.approval_code.as_deref(),
            )
            .await?
            {
                return Ok(resp);
            }

            match target_rt.deploy_repair_async(&parsed.canonical_id).await {
                Ok(out) => {
                    write_json(
                        &mut stream,
                        200,
                        "OK",
                        origin_hdr,
                        json!({ "deployed": true, "output": out }),
                    )
                    .await
                }
                Err(e) => {
                    write_json(
                        &mut stream,
                        400,
                        "Bad Request",
                        origin_hdr,
                        json!({ "error": e.to_string() }),
                    )
                    .await
                }
            }
        }
        _ => {
            write_json(
                &mut stream,
                404,
                "Not Found",
                origin_hdr,
                json!({ "error": "route not found" }),
            )
            .await
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn enforce_webauthn_gate(
    stream: &mut TcpStream,
    state: &BridgeState,
    origin_hdr: Option<&str>,
    origin_norm: &str,
    intent: ActionIntent,
    site_name: &str,
    canonical_id: &str,
    artifact_digest: &str,
    approval_token: Option<&str>,
) -> Result<Option<()>> {
    match approval_token.map(str::trim).filter(|s| !s.is_empty()) {
        None => {
            match state.webauthn.issue_challenge(
                intent,
                site_name,
                canonical_id,
                artifact_digest,
                origin_norm,
            ) {
                Ok(summary) => {
                    let auth_url = format!(
                        "http://localhost:{}/auth?cid={}",
                        state.port, summary.challenge_id
                    );
                    write_json(
                        stream,
                        202,
                        "Accepted",
                        origin_hdr,
                        json!({
                            "webauthnRequired": true,
                            "challengeId": summary.challenge_id,
                            "authUrl": auth_url,
                            "intent": intent.as_str(),
                            "artifactDigest": artifact_digest,
                        }),
                    )
                    .await?;
                }
                Err(e) => {
                    write_json(
                        stream,
                        403,
                        "Forbidden",
                        origin_hdr,
                        json!({ "error": e.to_string() }),
                    )
                    .await?;
                }
            }
            Ok(Some(()))
        }
        Some(tok) => {
            if let Err(e) = state.webauthn.consume_gate_approval(
                tok,
                intent,
                site_name,
                canonical_id,
                artifact_digest,
            ) {
                let msg = e.to_string();
                let (status, reason) = if msg.contains("TOCTOU") {
                    (409, "Conflict")
                } else {
                    (403, "Forbidden")
                };
                write_json(stream, status, reason, origin_hdr, json!({ "error": msg })).await?;
                return Ok(Some(()));
            }
            Ok(None)
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn enforce_oob_approval(
    stream: &mut TcpStream,
    state: &BridgeState,
    origin_hdr: Option<&str>,
    origin_norm: &str,
    action: &str,
    canonical_id: &str,
    patch_sha256: Option<String>,
    challenge_id: Option<&str>,
    approval_code: Option<&str>,
) -> Result<Option<()>> {
    match (challenge_id, approval_code) {
        (None, None) => {
            let cid = state.issue_approval(action, canonical_id, origin_norm, patch_sha256);
            write_json(
                stream,
                202,
                "Accepted",
                origin_hdr,
                json!({
                    "approvalRequired": true,
                    "challengeId": cid,
                    "action": action,
                    "message": "Enter the one-time approval code printed in your wingwalk terminal.",
                }),
            )
            .await?;
            Ok(Some(()))
        }
        (Some(cid), Some(code)) => {
            if let Err(msg) = state.verify_and_consume_approval(
                cid,
                code,
                action,
                canonical_id,
                origin_norm,
                patch_sha256.as_deref(),
            ) {
                write_json(
                    stream,
                    403,
                    "Forbidden",
                    origin_hdr,
                    json!({ "error": msg }),
                )
                .await?;
                return Ok(Some(()));
            }
            Ok(None)
        }
        _ => {
            write_json(
                stream,
                400,
                "Bad Request",
                origin_hdr,
                json!({ "error": "both challengeId and approvalCode must be provided together" }),
            )
            .await?;
            Ok(Some(()))
        }
    }
}
