#![forbid(unsafe_code)]

//! Bounded RPC forwarder from Chrome Native Messaging stdio frames to the local `wingwalk`
//! daemon over a `0o600` Unix Domain Socket or loopback TCP bridge.

use crate::error::{NmhError, Result};
use crate::framing::{
    NMH_MAX_MESSAGE_BYTES, NativeMessagingRequest, NativeMessagingResponse, read_nmh_request,
    write_nmh_response,
};
use serde_json::{Value, json};
use std::fs;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use wingwalk_protocol::{PROTOCOL_HEADER, PROTOCOL_VERSION};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

// Keep native and HTTP deadlines aligned with requestDeadline in bridge-client.
// Only long-running council, verification and deployment jobs get extra time.
fn response_timeout(method: &str) -> Duration {
    match method.split('?').next().unwrap_or_default() {
        "/api/explain" | "/api/repair" | "/api/repair/approve" | "/api/deploy" => {
            Duration::from_secs(300)
        }
        _ => Duration::from_secs(30),
    }
}

/// Local daemon endpoint targeted by the Native Messaging Host forwarder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NmhBridgeTarget {
    /// Private `0o600` Unix Domain Socket speaking HTTP/1.1.
    #[cfg(unix)]
    UnixSocket(PathBuf),
    /// Loopback TCP HTTP/1.1 bridge (`127.0.0.1:<port>` or `[::1]:<port>`).
    LoopbackTcp(SocketAddr),
    /// Re-read the private launch document for each connection, including
    /// long-running native ports that survive a bridge restart.
    #[cfg(unix)]
    Discovery(PathBuf),
}

impl NmhBridgeTarget {
    /// Validates target security invariants before connecting (loopback-only TCP, `0o600` non-symlink UDS).
    pub fn validate(&self) -> Result<()> {
        match self {
            #[cfg(unix)]
            Self::UnixSocket(path) => validate_private_uds_path(path),
            #[cfg(unix)]
            Self::Discovery(path) => load_launch(path).map(|_| ()),
            Self::LoopbackTcp(addr) => {
                if !addr.ip().is_loopback() {
                    return Err(NmhError::Transport(format!(
                        "refusing non-loopback NMH bridge target: {addr}"
                    )));
                }
                Ok(())
            }
        }
    }
}

#[cfg(unix)]
fn current_effective_uid() -> Result<u32> {
    use std::sync::OnceLock;
    static UID: OnceLock<std::result::Result<u32, String>> = OnceLock::new();
    UID.get_or_init(|| {
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::MetadataExt;
            fs::metadata("/proc/self")
                .map(|m| m.uid())
                .map_err(|e| format!("cannot read /proc/self uid: {e}"))
        }
        #[cfg(not(target_os = "linux"))]
        {
            let out = std::process::Command::new("/usr/bin/id")
                .arg("-u")
                .env_clear()
                .output()
                .map_err(|e| format!("cannot invoke /usr/bin/id -u: {e}"))?;
            if !out.status.success() {
                return Err(format!("/usr/bin/id -u failed with status {}", out.status));
            }
            String::from_utf8_lossy(&out.stdout)
                .trim()
                .parse::<u32>()
                .map_err(|e| format!("invalid uid from /usr/bin/id -u: {e}"))
        }
    })
    .clone()
    .map_err(NmhError::Transport)
}

#[cfg(unix)]
fn validate_private_uds_path(path: &Path) -> Result<()> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        let pmeta = fs::symlink_metadata(parent).map_err(|e| {
            NmhError::Transport(format!(
                "cannot stat UDS parent directory `{}`: {e}",
                parent.display()
            ))
        })?;
        if pmeta.file_type().is_symlink() || !pmeta.is_dir() {
            return Err(NmhError::Transport(format!(
                "refusing symlinked or non-directory UDS parent: {}",
                parent.display()
            )));
        }
        if (pmeta.permissions().mode() & 0o022) != 0 {
            return Err(NmhError::Transport(format!(
                "refusing group/world-writable UDS parent directory: {}",
                parent.display()
            )));
        }
    }

    let meta = fs::symlink_metadata(path).map_err(|e| {
        NmhError::Transport(format!("cannot stat UDS socket `{}`: {e}", path.display()))
    })?;
    if meta.file_type().is_symlink() {
        return Err(NmhError::Transport(format!(
            "refusing symlinked UDS path: {}",
            path.display()
        )));
    }
    if !meta.file_type().is_socket() {
        return Err(NmhError::Transport(format!(
            "target path is not a Unix domain socket: {}",
            path.display()
        )));
    }
    if (meta.permissions().mode() & 0o077) != 0 {
        return Err(NmhError::Transport(format!(
            "refusing overly permissive UDS socket (expected 0600): {}",
            path.display()
        )));
    }
    let expected_uid = current_effective_uid()?;
    if meta.uid() != expected_uid {
        return Err(NmhError::Transport(format!(
            "refusing UDS socket owned by uid {} (expected {}): {}",
            meta.uid(),
            expected_uid,
            path.display()
        )));
    }
    Ok(())
}

#[cfg(unix)]
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct Launch {
    addr: SocketAddr,
    key: String,
    bridge_id: String,
}

#[cfg(unix)]
fn load_launch(path: &Path) -> Result<Launch> {
    use std::os::unix::fs::MetadataExt;
    let deny = || NmhError::Transport("invalid private native bridge descriptor".into());
    let uid = current_effective_uid()?;
    let dir = fs::symlink_metadata(path.parent().ok_or_else(deny)?)?;
    let meta = fs::symlink_metadata(path)?;
    if !dir.is_dir()
        || dir.uid() != uid
        || dir.mode() & 0o077 != 0
        || !meta.is_file()
        || meta.uid() != uid
        || meta.mode() & 0o077 != 0
        || meta.len() > 4096
    {
        return Err(deny());
    }
    let file = fs::File::open(path)?;
    let actual = file.metadata()?;
    if !actual.is_file()
        || actual.uid() != uid
        || actual.mode() & 0o077 != 0
        || actual.dev() != meta.dev()
        || actual.ino() != meta.ino()
        || actual.len() > 4096
    {
        return Err(deny());
    }
    let info: Launch = serde_json::from_reader(file.take(4097))?;
    if !info.addr.ip().is_loopback()
        || info.addr.port() == 0
        || info.key.len() != 64
        || !info.key.bytes().all(|b| b.is_ascii_hexdigit())
        || !info.bridge_id.starts_with("bridge-")
    {
        return Err(deny());
    }
    Ok(info)
}

#[cfg(unix)]
async fn connect_discovered(launch: &Launch, req: &NativeMessagingRequest) -> Result<TcpStream> {
    use wingwalk_core::crypto::{ct_eq, hmac_sha256_hex, random_bytes, to_hex};
    if let Some(id) = req.params.get("authBridgeId").and_then(Value::as_str)
        && !id.is_empty()
        && id != launch.bridge_id
    {
        return Err(NmhError::Transport("bridge restarted, unlock again".into()));
    }
    let mut stream = TcpStream::connect(launch.addr).await?;
    let nonce = random_bytes(32);
    let msg = format!(
        "ww-nmh-v2:{}:{}:{}:{}",
        launch.bridge_id,
        launch.addr,
        stream.local_addr()?,
        to_hex(nonce.expose_secret())
    );
    let expected = hmac_sha256_hex(launch.key.as_bytes(), msg.as_bytes());
    let mut challenge = [0; 33];
    challenge[1..].copy_from_slice(nonce.expose_secret());
    stream.write_all(&challenge).await?;
    let mut proof = [0; 64];
    stream.read_exact(&mut proof).await?;
    if !ct_eq(expected.as_bytes(), &proof) {
        return Err(NmhError::Transport(
            "native bridge identity mismatch".into(),
        ));
    }
    Ok(stream)
}

fn validate_rpc_path(method: &str) -> Result<&str> {
    let m = method.trim();
    if !m.starts_with("/api/")
        || m.len() > 256
        || m.contains("..")
        || m.bytes().any(|b| b <= 0x20 || b == 0x7F || b == b'\\')
    {
        return Err(NmhError::Transport(format!(
            "invalid NMH RPC method path `{method}`"
        )));
    }
    Ok(m)
}

async fn exchange_http<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    host_header: &str,
    req: &NativeMessagingRequest,
    extension_origin: Option<&str>,
) -> Result<NativeMessagingResponse> {
    let rpc_path = validate_rpc_path(&req.method)?;

    let mut params_obj = match &req.params {
        Value::Object(m) => m.clone(),
        Value::Null => serde_json::Map::new(),
        other => {
            let mut m = serde_json::Map::new();
            m.insert("value".to_owned(), other.clone());
            m
        }
    };
    params_obj.remove("authBridgeId");
    let auth_site = params_obj
        .remove("authSite")
        .and_then(|v| v.as_str().map(str::to_owned));
    let auth_token = params_obj
        .remove("authToken")
        .and_then(|v| v.as_str().map(str::to_owned));
    let http_method = params_obj
        .remove("httpMethod")
        .and_then(|v| v.as_str().map(|s| s.to_ascii_uppercase()))
        .unwrap_or_else(|| "POST".to_owned());
    if !matches!(http_method.as_str(), "GET" | "POST") {
        return Err(NmhError::Transport(format!(
            "unsupported NMH httpMethod `{http_method}`"
        )));
    }

    let body_bytes = if http_method == "POST" {
        serde_json::to_vec(&Value::Object(params_obj))?
    } else {
        Vec::new()
    };

    let mut wire = format!(
        "{http_method} {rpc_path} HTTP/1.1\r\n\
         Host: {host_header}\r\n\
         {PROTOCOL_HEADER}: {PROTOCOL_VERSION}\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n",
        body_bytes.len()
    );
    if http_method == "POST" {
        wire.push_str("Content-Type: application/json\r\n");
    }
    if let Some(site) = auth_site.as_deref() {
        if site.is_empty() || site.len() > 512 || site.bytes().any(|b| b.is_ascii_control()) {
            return Err(NmhError::Transport("invalid native session site".into()));
        }
        wire.push_str(&format!("X-Wingwalk-Site: {site}\r\n"));
    }
    if let Some(tok) = auth_token.as_deref()
        && !tok.contains('\r')
        && !tok.contains('\n')
    {
        wire.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    if let Some(origin) = extension_origin
        && !origin.contains('\r')
        && !origin.contains('\n')
    {
        wire.push_str(&format!("Origin: {origin}\r\n"));
    }
    wire.push_str("\r\n");

    let mut out = wire.into_bytes();
    out.extend_from_slice(&body_bytes);
    stream.write_all(&out).await?;
    stream.flush().await?;

    // Read bounded HTTP response (capped strictly under Chrome's 1 MiB NMH budget + header slack).
    let max_resp = NMH_MAX_MESSAGE_BYTES + 16 * 1024;
    let mut raw = Vec::new();
    let mut limited = stream.take((max_resp + 1) as u64);
    limited.read_to_end(&mut raw).await?;
    if raw.len() > max_resp {
        return Err(NmhError::Framing(
            "bridge HTTP response exceeded Chrome 1 MiB Native Messaging limit".into(),
        ));
    }

    let text = String::from_utf8_lossy(&raw);
    let Some((hdr_block, body_str)) = text.split_once("\r\n\r\n") else {
        return Err(NmhError::Transport(
            "malformed HTTP response from local Wingwalk bridge".into(),
        ));
    };
    let status = hdr_block
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(502);

    let parsed: Value =
        serde_json::from_str(body_str).unwrap_or_else(|_| json!({ "raw": body_str.trim() }));

    if (200..300).contains(&status) {
        Ok(NativeMessagingResponse::success(
            req.id.clone(),
            status,
            parsed,
        ))
    } else {
        let err_msg = parsed
            .get("error")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .unwrap_or_else(|| format!("Bridge returned HTTP {status}"));
        Ok(NativeMessagingResponse::failure(
            req.id.clone(),
            status,
            err_msg,
            Some(parsed),
        ))
    }
}

/// Forwards a single [`NativeMessagingRequest`] to `target` with bounded timeouts and sizes.
pub async fn forward_nmh_request(
    target: &NmhBridgeTarget,
    req: &NativeMessagingRequest,
    extension_origin: Option<&str>,
) -> Result<NativeMessagingResponse> {
    let exchange = async {
        match target {
            #[cfg(unix)]
            NmhBridgeTarget::Discovery(path) => {
                let launch = load_launch(path)?;
                let stream =
                    tokio::time::timeout(CONNECT_TIMEOUT, connect_discovered(&launch, req))
                        .await
                        .map_err(|_| {
                            NmhError::Transport("timed out authenticating native bridge".into())
                        })??;
                exchange_http(stream, &launch.addr.to_string(), req, extension_origin).await
            }
            #[cfg(unix)]
            NmhBridgeTarget::UnixSocket(path) => {
                target.validate()?;
                let stream =
                    tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::UnixStream::connect(path))
                        .await
                        .map_err(|_| {
                            NmhError::Transport("timed out connecting to bridge UDS".into())
                        })??;
                exchange_http(stream, "localhost", req, extension_origin).await
            }
            NmhBridgeTarget::LoopbackTcp(addr) => {
                target.validate()?;
                let stream = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr))
                    .await
                    .map_err(|_| {
                        NmhError::Transport("timed out connecting to loopback bridge".into())
                    })??;
                exchange_http(stream, &addr.to_string(), req, extension_origin).await
            }
        }
    };
    tokio::time::timeout(response_timeout(&req.method), exchange)
        .await
        .map_err(|_| {
            NmhError::Transport(
                "bridge response timed out. Outcome unknown. Refresh before retrying.".into(),
            )
        })?
}

/// Runs the synchronous Chrome Native Messaging stdio framing loop over arbitrary `Read`/`Write`
/// streams, forwarding every request asynchronously to `target` until clean EOF.
pub async fn run_nmh_loop<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    target: &NmhBridgeTarget,
    extension_origin: Option<&str>,
) -> Result<usize> {
    let mut handled = 0_usize;
    while let Some(req) = read_nmh_request(reader)? {
        let resp = match forward_nmh_request(target, &req, extension_origin).await {
            Ok(r) => r,
            Err(e) => NativeMessagingResponse::failure(req.id.clone(), 502, e.to_string(), None),
        };
        match write_nmh_response(writer, &resp) {
            Ok(()) => {}
            Err(NmhError::Framing(msg)) => {
                let fallback = NativeMessagingResponse::failure(
                    req.id.clone(),
                    502,
                    format!("response exceeds Chrome 1 MiB Native Messaging limit ({msg})"),
                    None,
                );
                write_nmh_response(writer, &fallback)?;
            }
            Err(e) => return Err(e),
        }
        handled += 1;
    }
    Ok(handled)
}
