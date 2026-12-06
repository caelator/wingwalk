#![forbid(unsafe_code)]

use crate::error::{Result, SandboxError};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use wingwalk_core::crypto::{SecretBytes, ct_eq, random_hex};

const MAX_PROXY_HEADER_BYTES: usize = 32 * 1024;
const MAX_PROXY_BODY_BYTES: usize = 16 * 1024 * 1024;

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
    pub fn allow_route(mut self, route: EgressRoute) -> Self {
        self.routes.insert(route.host.to_ascii_lowercase(), route);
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
        // Carrier-grade NAT 100.64.0.0/10
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64)
}

fn is_forbidden_v6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_forbidden_v4(v4);
    }
    let seg0 = ip.segments()[0];
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        // Unique local address fc00::/7
        || (seg0 & 0xfe00) == 0xfc00
        // Link-local fe80::/10
        || (seg0 & 0xffc0) == 0xfe80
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
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    accept = listener.accept() => {
                        match accept {
                            Ok((stream, _)) => {
                                let cfg_c = Arc::clone(&cfg);
                                let tok_c = tok.clone();
                                tokio::spawn(async move {
                                    let _ = handle_proxy_conn(stream, cfg_c, tok_c).await;
                                });
                            }
                            Err(_) => break,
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
    if trimmed.is_empty() || trimmed.contains('@') {
        return Err(SandboxError::Proxy("invalid authority".into()));
    }
    if let Some((host, port_s)) = trimmed.rsplit_once(':')
        && !host.contains(':')
    {
        let port = port_s
            .parse::<u16>()
            .map_err(|_| SandboxError::Proxy("invalid port".into()))?;
        return Ok((host.to_ascii_lowercase(), port));
    }
    Ok((trimmed.to_ascii_lowercase(), default_port))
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
    stream.write_all(resp.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await?;
    Ok(())
}

async fn handle_proxy_conn(
    mut client: TcpStream,
    cfg: Arc<EgressProxyConfig>,
    job_token: SecretBytes,
) -> Result<()> {
    let mut reader = BufReader::new(&mut client);
    let mut req_line = String::new();
    let n = (&mut reader).take(4096).read_line(&mut req_line).await?;
    if n == 0 {
        return Ok(());
    }
    let mut parts = req_line.trim_end_matches(['\r', '\n']).split_whitespace();
    let (Some(method), Some(target), Some(version)) = (parts.next(), parts.next(), parts.next())
    else {
        return write_simple_resp(
            reader.get_mut(),
            400,
            "Bad Request",
            "malformed request line",
        )
        .await;
    };
    let method = method.to_owned();
    let target = target.to_owned();
    let version = version.to_owned();

    let mut headers: Vec<(String, String)> = Vec::new();
    let mut total_hdr_bytes = req_line.len();
    loop {
        let mut line = String::new();
        let read_n = (&mut reader).take(8192).read_line(&mut line).await?;
        if read_n == 0 || line == "\r\n" || line == "\n" {
            break;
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
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_owned(), v.trim().to_owned()));
        }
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

    // 2. Validate allowlisted host + SSRF guard.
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
        Err(e) => {
            return write_simple_resp(reader.get_mut(), 400, "Bad Request", &e.to_string()).await;
        }
    };

    let route = match validate_egress_target(&cfg, &target_host, target_port) {
        Ok(r) => r,
        Err(e) => {
            return write_simple_resp(reader.get_mut(), 403, "Forbidden", &e.to_string()).await;
        }
    };

    // 3. Read bounded request body.
    let content_len = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.parse::<usize>().ok())
        .unwrap_or(0);
    if content_len > MAX_PROXY_BODY_BYTES {
        return write_simple_resp(
            reader.get_mut(),
            413,
            "Payload Too Large",
            "body exceeds limit",
        )
        .await;
    }
    let mut body = vec![0_u8; content_len];
    if content_len > 0 {
        reader.read_exact(&mut body).await?;
    }

    // 4. Resolve upstream address (re-verifying resolved IPs against SSRF unless explicit test override).
    let upstream_addr = if let Some(ov) = route.upstream_override {
        ov
    } else {
        let mut resolved = tokio::net::lookup_host((route.host.as_str(), route.port))
            .await
            .map_err(|e| SandboxError::Proxy(format!("DNS lookup failed: {e}")))?;
        let Some(first_safe) = resolved.find(|a| !is_forbidden_egress_ip(a.ip())) else {
            return write_simple_resp(
                &mut client,
                403,
                "Forbidden",
                "resolved upstream IP is forbidden by SSRF guard",
            )
            .await;
        };
        first_safe
    };

    let mut upstream = TcpStream::connect(upstream_addr).await?;
    let mut out_req = format!(
        "{method} {forward_path} {version}\r\nHost: {}\r\n",
        route.host
    );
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
    // Server-side credential injection from parent-owned SecretBytes.
    let injected_val = std::str::from_utf8(route.inject_header_value.expose_secret())
        .map_err(|_| SandboxError::Proxy("non-UTF8 upstream credential".into()))?;
    out_req.push_str(&format!(
        "{}: {injected_val}\r\nConnection: close\r\n\r\n",
        route.inject_header_name
    ));
    upstream.write_all(out_req.as_bytes()).await?;
    if !body.is_empty() {
        upstream.write_all(&body).await?;
    }
    upstream.flush().await?;

    // Stream upstream response back to child.
    let mut resp_buf = [0_u8; 8192];
    loop {
        let rn = upstream.read(&mut resp_buf).await?;
        if rn == 0 {
            break;
        }
        client.write_all(&resp_buf[..rn]).await?;
    }
    client.flush().await?;
    Ok(())
}
