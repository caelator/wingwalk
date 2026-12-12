#![forbid(unsafe_code)]

use crate::error::{Result, SandboxError};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};
use wingwalk_core::crypto::{SecretBytes, ct_eq, random_hex};
use zeroize::Zeroizing;

const MAX_PROXY_HEADER_BYTES: usize = 32 * 1024;
const MAX_PROXY_BODY_BYTES: usize = 16 * 1024 * 1024;
const MAX_CONCURRENT_PROXY_CONNS: usize = 32;
const PROXY_IO_TIMEOUT: Duration = Duration::from_secs(10);

/// Upstream route configuration for one allowlisted LLM API host.
#[derive(Clone, Debug)]
pub struct EgressRoute {
    /// Upstream hostname (lowercase, e.g. `api.anthropic.com`).
    pub host: String,
    /// Upstream TCP port (typically `443`, or a local mock port in tests when `upstream_override` is set).
    pub port: u16,
    /// Header name injected server-side into upstream requests (e.g. `x-api-key` or `Authorization`).
    pub inject_header_name: String,
    /// Zeroize-on-drop header value injected server-side (never exposed to the sandboxed child!).
    pub inject_header_value: SecretBytes,
    /// Optional explicit upstream socket address override (for deterministic local tests without public DNS).
    pub upstream_override: Option<SocketAddr>,
}

/// Configuration for [`EgressCredentialProxy`].
#[derive(Clone, Debug, Default)]
pub struct EgressProxyConfig {
    /// Allowlisted upstream routes keyed by lowercase hostname.
    pub routes: BTreeMap<String, EgressRoute>,
    /// Local Wingwalk bridge ports that must ALWAYS be denied.
    pub blocked_bridge_ports: BTreeSet<u16>,
}

impl EgressProxyConfig {
    /// Registers an allowlisted upstream host + server-side injected credential header.
    pub fn allow_route(mut self, mut route: EgressRoute) -> Self {
        route.host = route.host.trim().trim_end_matches('.').to_ascii_lowercase();
        self.routes.insert(route.host.clone(), route);
        self
    }

    /// Adds a local Wingwalk bridge TCP port to the SSRF denylist.
    pub fn block_bridge_port(mut self, port: u16) -> Self {
        if port > 0 {
            self.blocked_bridge_ports.insert(port);
        }
        self
    }
}

/// Returns `true` if `ip` is loopback, RFC1918 private, link-local/cloud-metadata, ULA, multicast,
/// or unspecified (and therefore forbidden as an un-overridden egress target).
#[must_use]
pub fn is_forbidden_egress_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_v4(v4),
        IpAddr::V6(v6) => is_forbidden_v6(v6),
    }
}

fn is_forbidden_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_documentation()
        // "This network" 0.0.0.0/8
        || o[0] == 0
        // Carrier-grade NAT 100.64.0.0/10
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64)
        // IETF protocol assignments 192.0.0.0/24
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        // Benchmarking 198.18.0.0/15
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        // Reserved / Class E 240.0.0.0/4
        || o[0] >= 240
}

fn is_forbidden_v6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_forbidden_v4(v4);
    }
    let segs = ip.segments();
    let seg0 = segs[0];
    let seg1 = segs[1];
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        // IPv4-compatible ::a.b.c.d (deprecated RFC 4291)
        || segs[0..6] == [0; 6]
        // Unique local address fc00::/7 (includes AWS IPv6 IMDS fd00:ec2::254)
        || (seg0 & 0xfe00) == 0xfc00
        // Link-local fe80::/10
        || (seg0 & 0xffc0) == 0xfe80
        // Site-local deprecated fec0::/10
        || (seg0 & 0xffc0) == 0xfec0
        // NAT64 well-known prefix 64:ff9b::/96 and local-use 64:ff9b:1::/48
        || (seg0 == 0x0064 && seg1 == 0xff9b && segs[2..6] == [0; 4])
        || (seg0 == 0x0064 && seg1 == 0xff9b && segs[2] == 0x0001)
        // 6to4 2002::/16
        || seg0 == 0x2002
        // Teredo 2001:0000::/32
        || (seg0 == 0x2001 && seg1 == 0x0000)
        // Documentation 2001:db8::/32
        || (seg0 == 0x2001 && seg1 == 0x0db8)
}

/// Validates an egress target `(host, port)` against SSRF rules (loopback, private RFC1918,
/// cloud metadata `169.254.169.254`, blocked bridge ports) and the configured host allowlist.
pub fn validate_egress_target<'a>(
    cfg: &'a EgressProxyConfig,
    raw_host: &str,
    port: u16,
) -> Result<&'a EgressRoute> {
    let host = raw_host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if host.is_empty()
        || host
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(SandboxError::PolicyViolation(
            "egress target host is empty or contains invalid characters".into(),
        ));
    }
    if cfg.blocked_bridge_ports.contains(&port) {
        return Err(SandboxError::PolicyViolation(format!(
            "egress target port {port} is a blocked local bridge port"
        )));
    }
    if host == "localhost" || host.ends_with(".localhost") || host == "metadata.google.internal" {
        return Err(SandboxError::PolicyViolation(format!(
            "egress SSRF blocked for host `{host}`"
        )));
    }
    if let Ok(ip) = host.parse::<IpAddr>()
        && is_forbidden_egress_ip(ip)
    {
        return Err(SandboxError::PolicyViolation(format!(
            "egress SSRF blocked for private/loopback/metadata IP `{ip}`"
        )));
    }
    let route = cfg.routes.get(&host).ok_or_else(|| {
        SandboxError::PolicyViolation(format!("egress host `{host}` is not in allowlist"))
    })?;
    if route.port != port {
        return Err(SandboxError::PolicyViolation(format!(
            "egress port {port} does not match allowlisted port {} for `{host}`",
            route.port
        )));
    }
    Ok(route)
}

/// Per-job loopback **Egress & Credential Injection Proxy** (`127.0.0.1:0`).
///
/// The sandboxed child authenticates to this proxy with a disposable per-job bearer token
/// (`job_token`) and NEVER sees the real upstream API key. The proxy verifies the job token in
/// constant time, enforces the host allowlist + SSRF guard, strips the job token, and injects the
/// real credential header server-side before forwarding to the upstream route.
pub struct EgressCredentialProxy {
    addr: SocketAddr,
    job_token: SecretBytes,
    shutdown_tx: watch::Sender<bool>,
}

impl EgressCredentialProxy {
    /// Starts a per-job proxy bound to `127.0.0.1:0`.
    pub async fn start(config: EgressProxyConfig) -> Result<Self> {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
        let addr = listener.local_addr()?;
        let job_token = SecretBytes::new(random_hex(32).into_bytes());
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let cfg = Arc::new(config);
        let tok = job_token.clone();
        let conn_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_PROXY_CONNS));
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    accept = listener.accept() => {
                        match accept {
                            Ok((mut stream, _)) => {
                                let Ok(permit) = Arc::clone(&conn_sem).try_acquire_owned() else {
                                    let _ = write_simple_resp(
                                        &mut stream,
                                        503,
                                        "Service Unavailable",
                                        "proxy concurrency limit reached",
                                    )
                                    .await;
                                    continue;
                                };
                                let cfg_c = Arc::clone(&cfg);
                                let tok_c = tok.clone();
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    let _ = handle_proxy_conn(stream, cfg_c, tok_c).await;
                                });
                            }
                            Err(_) => {
                                tokio::time::sleep(Duration::from_millis(25)).await;
                            }
                        }
                    }
                    res = shutdown_rx.changed() => {
                        if res.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                }
            }
        });

        Ok(Self {
            addr,
            job_token,
            shutdown_tx,
        })
    }

    #[must_use]
    pub const fn addr(&self) -> SocketAddr {
        self.addr
    }

    #[must_use]
    pub fn port(&self) -> u16 {
        self.addr.port()
    }

    /// Returns the disposable per-job bearer token handed to the sandboxed child (NOT the real API key).
    #[must_use]
    pub fn job_token_str(&self) -> &str {
        std::str::from_utf8(self.job_token.expose_secret()).unwrap_or("")
    }

    /// Shuts down the proxy listener cleanly.
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

impl Drop for EgressCredentialProxy {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn parse_target_host_port(target: &str, host_hdr: Option<&str>) -> Result<(String, u16, String)> {
    if let Some(rest) = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("https://"))
    {
        let default_port = if target.starts_with("https://") {
            443
        } else {
            80
        };
        let (authority, path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/"),
        };
        let (h, p) = split_host_port(authority, default_port)?;
        return Ok((h, p, path.to_owned()));
    }
    let Some(hdr) = host_hdr else {
        return Err(SandboxError::Proxy("missing Host header".into()));
    };
    let (h, p) = split_host_port(hdr, 80)?;
    Ok((h, p, target.to_owned()))
}

fn split_host_port(authority: &str, default_port: u16) -> Result<(String, u16)> {
    let trimmed = authority.trim();
    if trimmed.is_empty()
        || trimmed.contains('@')
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(SandboxError::Proxy("invalid authority".into()));
    }
    if let Some(after_open) = trimmed.strip_prefix('[') {
        let Some((ipv6_part, rest)) = after_open.split_once(']') else {
            return Err(SandboxError::Proxy(
                "unterminated IPv6 bracket in authority".into(),
            ));
        };
        if ipv6_part.parse::<Ipv6Addr>().is_err() {
            return Err(SandboxError::Proxy(
                "invalid IPv6 literal in authority".into(),
            ));
        }
        if rest.is_empty() {
            return Ok((ipv6_part.to_ascii_lowercase(), default_port));
        }
        let Some(port_s) = rest.strip_prefix(':') else {
            return Err(SandboxError::Proxy("invalid IPv6 authority suffix".into()));
        };
        let port = port_s
            .parse::<u16>()
            .ok()
            .filter(|&p| p > 0)
            .ok_or_else(|| SandboxError::Proxy("invalid port".into()))?;
        return Ok((ipv6_part.to_ascii_lowercase(), port));
    }
    if let Some((host, port_s)) = trimmed.rsplit_once(':') {
        if host.contains(':') {
            return Err(SandboxError::Proxy(
                "unbracketed IPv6 literal in authority".into(),
            ));
        }
        let port = port_s
            .parse::<u16>()
            .ok()
            .filter(|&p| p > 0)
            .ok_or_else(|| SandboxError::Proxy("invalid port".into()))?;
        return Ok((host.trim_end_matches('.').to_ascii_lowercase(), port));
    }
    Ok((
        trimmed.trim_end_matches('.').to_ascii_lowercase(),
        default_port,
    ))
}

fn is_valid_http_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

fn is_valid_header_value(v: &str) -> bool {
    !v.bytes()
        .any(|b| b == b'\r' || b == b'\n' || b == 0 || (b < 0x20 && b != b'\t') || b == 0x7F)
}

async fn write_simple_resp(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    msg: &str,
) -> Result<()> {
    let body = msg.as_bytes();
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = tokio::time::timeout(PROXY_IO_TIMEOUT, async {
        stream.write_all(resp.as_bytes()).await?;
        stream.write_all(body).await?;
        stream.flush().await
    })
    .await;
    Ok(())
}

async fn handle_proxy_conn(
    mut client: TcpStream,
    cfg: Arc<EgressProxyConfig>,
    job_token: SecretBytes,
) -> Result<()> {
    let mut reader = BufReader::new(&mut client);
    let mut req_line = String::new();
    let n = match tokio::time::timeout(
        PROXY_IO_TIMEOUT,
        (&mut reader).take(4096).read_line(&mut req_line),
    )
    .await
    {
        Ok(Ok(n)) => n,
        Ok(Err(e)) => return Err(SandboxError::Io(e)),
        Err(_) => {
            return write_simple_resp(
                reader.get_mut(),
                408,
                "Request Timeout",
                "request timed out",
            )
            .await;
        }
    };
    if n == 0 {
        return Ok(());
    }
    if !req_line.ends_with('\n') {
        return write_simple_resp(
            reader.get_mut(),
            414,
            "URI Too Long",
            "request line exceeds limit",
        )
        .await;
    }
    let trimmed_req = req_line.trim_end_matches('\n');
    let trimmed_req = trimmed_req.strip_suffix('\r').unwrap_or(trimmed_req);
    if trimmed_req.bytes().any(|b| b == b'\r' || b == 0) {
        return write_simple_resp(
            reader.get_mut(),
            400,
            "Bad Request",
            "invalid control byte in request line",
        )
        .await;
    }
    let parts: Vec<&str> = trimmed_req.split(' ').collect();
    if parts.len() != 3 {
        return write_simple_resp(
            reader.get_mut(),
            400,
            "Bad Request",
            "malformed request line",
        )
        .await;
    }
    let method = parts[0].to_owned();
    let target = parts[1].to_owned();
    let version = parts[2].to_owned();

    let mut headers: Vec<(String, String)> = Vec::new();
    let mut total_hdr_bytes = req_line.len();
    loop {
        let mut line = String::new();
        let read_n = match tokio::time::timeout(
            PROXY_IO_TIMEOUT,
            (&mut reader).take(8192).read_line(&mut line),
        )
        .await
        {
            Ok(Ok(n)) => n,
            Ok(Err(e)) => return Err(SandboxError::Io(e)),
            Err(_) => {
                return write_simple_resp(
                    reader.get_mut(),
                    408,
                    "Request Timeout",
                    "header read timed out",
                )
                .await;
            }
        };
        if read_n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if !line.ends_with('\n') {
            return write_simple_resp(
                reader.get_mut(),
                431,
                "Headers Too Large",
                "header line too large",
            )
            .await;
        }
        total_hdr_bytes += read_n;
        if total_hdr_bytes > MAX_PROXY_HEADER_BYTES {
            return write_simple_resp(
                reader.get_mut(),
                431,
                "Headers Too Large",
                "headers too large",
            )
            .await;
        }
        let raw_hdr = line.trim_end_matches('\n');
        let raw_hdr = raw_hdr.strip_suffix('\r').unwrap_or(raw_hdr);
        let Some((k, v)) = raw_hdr.split_once(':') else {
            return write_simple_resp(reader.get_mut(), 400, "Bad Request", "malformed header")
                .await;
        };
        // Reject obs-ws before colon and non-token header names.
        if !is_valid_http_token(k) || !is_valid_header_value(v) {
            return write_simple_resp(
                reader.get_mut(),
                400,
                "Bad Request",
                "invalid header name or value",
            )
            .await;
        }
        headers.push((k.to_owned(), v.trim().to_owned()));
    }

    // Method/version policy is evaluated AFTER consuming the header block so the client never
    // observes a TCP reset caused by closing with unread request bytes.
    if method.eq_ignore_ascii_case("CONNECT") {
        return write_simple_resp(
            reader.get_mut(),
            405,
            "Method Not Allowed",
            "CONNECT tunneling is disabled; use loopback reverse-proxy mode",
        )
        .await;
    }
    if !matches!(
        method.as_str(),
        "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS"
    ) || !matches!(version.as_str(), "HTTP/1.1" | "HTTP/1.0")
    {
        return write_simple_resp(
            reader.get_mut(),
            400,
            "Bad Request",
            "unsupported HTTP method or version",
        )
        .await;
    }

    // 1. Authenticate per-job token in constant time (accepts Proxy-Authorization or Authorization).
    let presented_tok = headers
        .iter()
        .find(|(k, _)| {
            k.eq_ignore_ascii_case("proxy-authorization")
                || k.eq_ignore_ascii_case("authorization")
                || k.eq_ignore_ascii_case("x-api-key")
        })
        .map(|(_, v)| v.strip_prefix("Bearer ").unwrap_or(v).trim());

    let authed = presented_tok.is_some_and(|t| ct_eq(t.as_bytes(), job_token.expose_secret()));
    if !authed {
        return write_simple_resp(
            reader.get_mut(),
            407,
            "Proxy Authentication Required",
            "invalid or missing per-job proxy token",
        )
        .await;
    }

    // 2. Reject HTTP smuggling vectors (Transfer-Encoding or duplicate/malformed Content-Length).
    if headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("transfer-encoding"))
    {
        return write_simple_resp(
            reader.get_mut(),
            400,
            "Bad Request",
            "Transfer-Encoding is not supported",
        )
        .await;
    }
    let cl_headers: Vec<&str> = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .map(|(_, v)| v.as_str())
        .collect();
    if cl_headers.len() > 1 {
        return write_simple_resp(
            reader.get_mut(),
            400,
            "Bad Request",
            "duplicate Content-Length header",
        )
        .await;
    }
    let content_len = if let Some(&raw_cl) = cl_headers.first() {
        if raw_cl.is_empty() || !raw_cl.bytes().all(|b| b.is_ascii_digit()) {
            return write_simple_resp(
                reader.get_mut(),
                400,
                "Bad Request",
                "invalid Content-Length header",
            )
            .await;
        }
        match raw_cl.parse::<usize>() {
            Ok(v) => v,
            Err(_) => {
                return write_simple_resp(
                    reader.get_mut(),
                    400,
                    "Bad Request",
                    "Content-Length overflow",
                )
                .await;
            }
        }
    } else {
        0
    };
    if content_len > MAX_PROXY_BODY_BYTES {
        return write_simple_resp(
            reader.get_mut(),
            413,
            "Payload Too Large",
            "body exceeds limit",
        )
        .await;
    }

    // 3. Validate allowlisted host + SSRF guard.
    let explicit_target_hdr = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("x-wingwalk-upstream-host"))
        .map(|(_, v)| v.as_str());
    let host_hdr = explicit_target_hdr.or_else(|| {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("host"))
            .map(|(_, v)| v.as_str())
    });
    let (target_host, target_port, forward_path) = match parse_target_host_port(&target, host_hdr) {
        Ok(v) => v,
        Err(_) => {
            return write_simple_resp(reader.get_mut(), 400, "Bad Request", "invalid target").await;
        }
    };
    if !forward_path.starts_with('/')
        || forward_path
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return write_simple_resp(reader.get_mut(), 400, "Bad Request", "invalid forward path")
            .await;
    }

    let route = match validate_egress_target(&cfg, &target_host, target_port) {
        Ok(r) => r,
        Err(_) => {
            return write_simple_resp(
                reader.get_mut(),
                403,
                "Forbidden",
                "egress target forbidden by proxy policy",
            )
            .await;
        }
    };

    // 4. Fail-closed upstream enforcement: refuse plaintext TCP to non-loopback / un-overridden
    //    internet hosts so injected upstream credentials can NEVER traverse plaintext TCP.
    let Some(upstream_addr) = route.upstream_override else {
        return write_simple_resp(
            reader.get_mut(),
            502,
            "Bad Gateway",
            "egress proxy refuses plaintext upstream connection without loopback override",
        )
        .await;
    };
    if !upstream_addr.ip().is_loopback() {
        return write_simple_resp(
            reader.get_mut(),
            403,
            "Forbidden",
            "egress proxy upstream override must be loopback",
        )
        .await;
    }

    // 5. Read bounded request body incrementally (never eagerly pre-allocate full 16 MiB).
    let mut body = Vec::with_capacity(content_len.min(64 * 1024));
    if content_len > 0 {
        let read_res = tokio::time::timeout(
            PROXY_IO_TIMEOUT,
            (&mut reader)
                .take(content_len as u64)
                .read_to_end(&mut body),
        )
        .await;
        match read_res {
            Ok(Ok(_)) if body.len() == content_len => {}
            Ok(Ok(_)) => {
                return write_simple_resp(
                    reader.get_mut(),
                    400,
                    "Bad Request",
                    "truncated request body",
                )
                .await;
            }
            Ok(Err(e)) => return Err(SandboxError::Io(e)),
            Err(_) => {
                return write_simple_resp(
                    reader.get_mut(),
                    408,
                    "Request Timeout",
                    "body read timed out",
                )
                .await;
            }
        }
    }

    let mut upstream =
        match tokio::time::timeout(PROXY_IO_TIMEOUT, TcpStream::connect(upstream_addr)).await {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => return Err(SandboxError::Io(e)),
            Err(_) => {
                return write_simple_resp(
                    &mut client,
                    504,
                    "Gateway Timeout",
                    "upstream connect timed out",
                )
                .await;
            }
        };

    let mut out_req = Zeroizing::new(format!(
        "{method} {forward_path} {version}\r\nHost: {}\r\n",
        route.host
    ));
    for (k, v) in &headers {
        if k.eq_ignore_ascii_case("host")
            || k.eq_ignore_ascii_case("proxy-authorization")
            || k.eq_ignore_ascii_case("authorization")
            || k.eq_ignore_ascii_case("x-api-key")
            || k.eq_ignore_ascii_case("x-wingwalk-upstream-host")
            || k.eq_ignore_ascii_case("connection")
            || k.eq_ignore_ascii_case(&route.inject_header_name)
        {
            continue;
        }
        out_req.push_str(&format!("{k}: {v}\r\n"));
    }
    // Server-side credential injection from parent-owned SecretBytes into Zeroizing buffer.
    let injected_val = std::str::from_utf8(route.inject_header_value.expose_secret())
        .map_err(|_| SandboxError::Proxy("non-UTF8 upstream credential".into()))?;
    if !is_valid_http_token(&route.inject_header_name) || !is_valid_header_value(injected_val) {
        return Err(SandboxError::Proxy(
            "invalid injected credential header".into(),
        ));
    }
    out_req.push_str(&format!(
        "{}: {injected_val}\r\nConnection: close\r\n\r\n",
        route.inject_header_name
    ));
    tokio::time::timeout(PROXY_IO_TIMEOUT, async {
        upstream.write_all(out_req.as_bytes()).await?;
        if !body.is_empty() {
            upstream.write_all(&body).await?;
        }
        upstream.flush().await
    })
    .await
    .map_err(|_| SandboxError::Proxy("upstream write timed out".into()))??;
    drop(out_req);

    // Stream upstream response back to child with bounded I/O timeouts.
    let mut resp_buf = [0_u8; 8192];
    loop {
        let rn = tokio::time::timeout(PROXY_IO_TIMEOUT, upstream.read(&mut resp_buf))
            .await
            .map_err(|_| SandboxError::Proxy("upstream read timed out".into()))??;
        if rn == 0 {
            break;
        }
        tokio::time::timeout(PROXY_IO_TIMEOUT, client.write_all(&resp_buf[..rn]))
            .await
            .map_err(|_| SandboxError::Proxy("client write timed out".into()))??;
    }
    let _ = tokio::time::timeout(PROXY_IO_TIMEOUT, client.flush()).await;
    Ok(())
}
