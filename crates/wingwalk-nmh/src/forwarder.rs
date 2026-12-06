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

const FORWARD_TIMEOUT: Duration = Duration::from_secs(30);

/// Local daemon endpoint targeted by the Native Messaging Host forwarder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NmhBridgeTarget {
    /// Private `0o600` Unix Domain Socket speaking HTTP/1.1.
    #[cfg(unix)]
    UnixSocket(PathBuf),
    /// Loopback TCP HTTP/1.1 bridge (`127.0.0.1:<port>` or `[::1]:<port>`).
    LoopbackTcp(SocketAddr),
}

impl NmhBridgeTarget {
    /// Validates target security invariants before connecting (loopback-only TCP, `0o600` non-symlink UDS).
    pub fn validate(&self) -> Result<()> {
        match self {
            #[cfg(unix)]
            Self::UnixSocket(path) => validate_private_uds_path(path),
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
fn validate_private_uds_path(path: &Path) -> Result<()> {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};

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
    Ok(())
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
    target.validate()?;
    match target {
        #[cfg(unix)]
        NmhBridgeTarget::UnixSocket(path) => {
            let stream =
                tokio::time::timeout(FORWARD_TIMEOUT, tokio::net::UnixStream::connect(path))
                    .await
                    .map_err(|_| {
                        NmhError::Transport("timed out connecting to bridge UDS".into())
                    })??;
            tokio::time::timeout(
                FORWARD_TIMEOUT,
                exchange_http(stream, "localhost", req, extension_origin),
            )
            .await
            .map_err(|_| NmhError::Transport("timed out awaiting bridge UDS response".into()))?
        }
        NmhBridgeTarget::LoopbackTcp(addr) => {
            let stream = tokio::time::timeout(FORWARD_TIMEOUT, TcpStream::connect(addr))
                .await
                .map_err(|_| {
                    NmhError::Transport("timed out connecting to loopback bridge".into())
                })??;
            let host_hdr = format!("{}:{}", addr.ip(), addr.port());
            tokio::time::timeout(
                FORWARD_TIMEOUT,
                exchange_http(stream, &host_hdr, req, extension_origin),
            )
            .await
            .map_err(|_| {
                NmhError::Transport("timed out awaiting loopback bridge response".into())
            })?
        }
    }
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
        write_nmh_response(writer, &resp)?;
        handled += 1;
    }
    Ok(handled)
}
