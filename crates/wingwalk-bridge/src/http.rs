#![forbid(unsafe_code)]

//! Hardened, strictly bounded HTTP/1.1 parser & response writer over `tokio::io`.
//!
//! Security properties:
//! - **ZERO unbounded `BufReader::read_line`:** every line read is capped in-flight at
//!   [`MAX_REQUEST_LINE_BYTES`] / [`MAX_HEADER_LINE_BYTES`] and total header bytes at
//!   [`MAX_TOTAL_HEADER_BYTES`], preventing single-connection memory exhaustion before auth.
//! - **Two-stage body reading:** headers are parsed and authenticated BEFORE reading the body so
//!   unauthenticated callers are hard-capped at [`PRE_AUTH_MAX_BODY_BYTES`] (16 KiB) while
//!   authenticated `/api/media/upload` requests may stream up to [`AUTH_MEDIA_MAX_BODY_BYTES`] (16 MiB).
//! - **DNS-rebinding guard:** validates that `Host` is strictly `127.0.0.1`, `localhost`, or `[::1]`
//!   (with optional port) and rejects duplicate or non-loopback `Host` headers.

use crate::error::{BridgeError, Result};
use std::collections::BTreeMap;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use wingwalk_protocol::{PROTOCOL_HEADER, PROTOCOL_VERSION};

/// Default timeout for receiving a complete HTTP request head (mitigates header slowloris).
pub const DEFAULT_REQUEST_HEAD_TIMEOUT: Duration = Duration::from_secs(5);
/// Default timeout for receiving a complete HTTP request body (mitigates body slowloris).
pub const DEFAULT_REQUEST_BODY_TIMEOUT: Duration = Duration::from_secs(10);
/// Default timeout for writing HTTP responses / SSE frames (mitigates slow-reader stalls).
pub const DEFAULT_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum unread request bytes drained during RFC 9112 §9.6 lingering close.
pub const MAX_LINGER_DRAIN_BYTES: usize = 64 * 1024;
/// Maximum duration spent draining unread request bytes during lingering close.
pub const LINGER_DRAIN_TIMEOUT: Duration = Duration::from_millis(200);

/// Maximum length of the HTTP request line (`METHOD /path HTTP/1.1`).
pub const MAX_REQUEST_LINE_BYTES: usize = 4_096;
/// Maximum length of a single HTTP header line.
pub const MAX_HEADER_LINE_BYTES: usize = 8_192;
/// Maximum number of HTTP headers accepted per request.
pub const MAX_HEADER_COUNT: usize = 64;
/// Maximum total header block size across all lines (16 KiB).
pub const MAX_TOTAL_HEADER_BYTES: usize = 16 * 1024;
/// Hard pre-authentication body cap (16 KiB).
pub const PRE_AUTH_MAX_BODY_BYTES: usize = 16 * 1024;
/// Authenticated JSON RPC body cap (2 MiB).
pub const AUTH_JSON_MAX_BODY_BYTES: usize = 2 * 1024 * 1024;
/// Authenticated binary `/api/media/upload` body cap (16 MiB).
pub const AUTH_MEDIA_MAX_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Parsed HTTP/1.1 request head (headers read, body NOT yet consumed).
#[derive(Clone, Debug)]
pub struct HttpRequestHead {
    pub method: String,
    pub raw_target: String,
    pub path: String,
    pub query: BTreeMap<String, String>,
    pub version: String,
    /// Lowercased header names -> values (rejects duplicate `Host` and `Content-Length`).
    pub headers: BTreeMap<String, String>,
    pub content_length: usize,
}

impl HttpRequestHead {
    #[must_use]
    pub fn header(&self, lower_name: &str) -> Option<&str> {
        self.headers.get(lower_name).map(String::as_str)
    }

    #[must_use]
    pub fn bearer_token(&self) -> Option<&str> {
        let raw = self.header("authorization")?;
        let trimmed = raw.trim();
        trimmed
            .strip_prefix("Bearer ")
            .or_else(|| trimmed.strip_prefix("bearer "))
            .map(str::trim)
            .filter(|t| !t.is_empty())
    }
}

/// Reads a single `\n`-terminated line from `reader` without EVER allocating more than `max_bytes`.
///
/// Unlike `AsyncBufReadExt::read_line`, this stops immediately if `max_bytes` is reached without a
/// newline, closing the OOM vector from a single slow/huge line.
pub async fn read_bounded_line<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    max_bytes: usize,
) -> Result<Option<String>> {
    let mut buf: Vec<u8> = Vec::with_capacity(256.min(max_bytes));
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            break;
        }
        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            let take = nl_pos + 1;
            if buf.len().saturating_add(take) > max_bytes {
                return Err(BridgeError::HeadersTooLarge(format!(
                    "HTTP header/request line exceeded {max_bytes} bytes"
                )));
            }
            buf.extend_from_slice(&available[..take]);
            reader.consume(take);
            break;
        }
        let avail_len = available.len();
        if buf.len().saturating_add(avail_len) > max_bytes {
            return Err(BridgeError::HeadersTooLarge(format!(
                "HTTP header/request line exceeded {max_bytes} bytes"
            )));
        }
        buf.extend_from_slice(available);
        reader.consume(avail_len);
    }

    if buf.ends_with(b"\n") {
        buf.pop();
        if buf.ends_with(b"\r") {
            buf.pop();
        }
    }
    // RFC 9112 §2.2 / RFC 9110 §5.5: reject embedded bare CR, NUL, and disallowed CTL bytes.
    if buf
        .iter()
        .any(|&b| b == b'\r' || b == 0 || (b < 0x20 && b != b'\t') || b == 0x7F)
    {
        return Err(BridgeError::BadRequest(
            "invalid control byte in HTTP head line".into(),
        ));
    }
    let s = String::from_utf8(buf)
        .map_err(|_| BridgeError::BadRequest("non-UTF-8 bytes in HTTP head".into()))?;
    Ok(Some(s))
}

fn is_valid_header_value(v: &str) -> bool {
    !v.bytes()
        .any(|b| b == b'\r' || b == b'\n' || b == 0 || (b < 0x20 && b != b'\t') || b == 0x7F)
}

/// Parses an HTTP/1.1 request head with strict bounds before any body bytes are read.
pub async fn read_request_head<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
) -> Result<Option<HttpRequestHead>> {
    let Some(req_line) = read_bounded_line(reader, MAX_REQUEST_LINE_BYTES).await? else {
        return Ok(None);
    };
    if req_line.is_empty() {
        return Ok(None);
    }
    if req_line.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(BridgeError::BadRequest(
            "invalid control byte in HTTP request line".into(),
        ));
    }

    let mut parts = req_line.split(' ');
    let (Some(method), Some(raw_target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(BridgeError::BadRequest(
            "malformed HTTP request line".into(),
        ));
    };
    if !matches!(version, "HTTP/1.1" | "HTTP/1.0") {
        return Err(BridgeError::BadRequest(format!(
            "unsupported HTTP version: {version}"
        )));
    }
    if !raw_target.starts_with('/') || raw_target.bytes().any(|b| b <= 0x20 || b == 0x7F) {
        return Err(BridgeError::BadRequest(
            "request target must be origin-form starting with '/' and contain no control characters"
                .into(),
        ));
    }

    let (path, query) = split_path_and_query(raw_target);

    let mut headers = BTreeMap::new();
    let mut total_bytes = req_line.len();
    let mut header_count = 0_usize;
    let mut content_length: Option<usize> = None;

    loop {
        let Some(line) = read_bounded_line(reader, MAX_HEADER_LINE_BYTES).await? else {
            return Err(BridgeError::BadRequest(
                "unexpected EOF inside HTTP headers".into(),
            ));
        };
        if line.is_empty() {
            break;
        }
        header_count += 1;
        if header_count > MAX_HEADER_COUNT {
            return Err(BridgeError::HeadersTooLarge(format!(
                "too many HTTP headers (max {MAX_HEADER_COUNT})"
            )));
        }
        total_bytes = total_bytes.saturating_add(line.len() + 2);
        if total_bytes > MAX_TOTAL_HEADER_BYTES {
            return Err(BridgeError::HeadersTooLarge(format!(
                "total HTTP headers exceeded {MAX_TOTAL_HEADER_BYTES} bytes"
            )));
        }
        let Some((name, val)) = line.split_once(':') else {
            return Err(BridgeError::BadRequest("malformed HTTP header line".into()));
        };
        // RFC 9112 §5.1: no whitespace is permitted between header field-name and colon.
        if name.is_empty()
            || name
                .bytes()
                .any(|b| !b.is_ascii_graphic() || b.is_ascii_whitespace())
        {
            return Err(BridgeError::BadRequest("invalid HTTP header name".into()));
        }
        if !is_valid_header_value(val) {
            return Err(BridgeError::BadRequest(
                "invalid control byte in HTTP header value".into(),
            ));
        }
        let key = name.to_ascii_lowercase();
        let val = val.trim().to_owned();

        if matches!(key.as_str(), "host" | "origin" | "authorization") && headers.contains_key(&key)
        {
            return Err(BridgeError::BadRequest(format!("duplicate {key} header")));
        }
        if key == "transfer-encoding" {
            return Err(BridgeError::BadRequest(
                "Transfer-Encoding is not supported on localhost bridge (send Content-Length)"
                    .into(),
            ));
        }
        if key == "content-length" {
            if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                return Err(BridgeError::BadRequest(
                    "invalid Content-Length header".into(),
                ));
            }
            let parsed = val
                .parse::<usize>()
                .map_err(|_| BridgeError::BadRequest("invalid Content-Length header".into()))?;
            if let Some(prev) = content_length
                && prev != parsed
            {
                return Err(BridgeError::BadRequest(
                    "conflicting Content-Length headers".into(),
                ));
            }
            content_length = Some(parsed);
        }

        headers.insert(key, val);
    }

    Ok(Some(HttpRequestHead {
        method: method.to_owned(),
        raw_target: raw_target.to_owned(),
        path,
        query,
        version: version.to_owned(),
        headers,
        content_length: content_length.unwrap_or(0),
    }))
}

/// Parses an HTTP/1.1 request head with a strict overall read deadline (returning
/// [`BridgeError::RequestTimeout`] so callers emit `408 Request Timeout`).
pub async fn read_request_head_with_timeout<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    timeout: Duration,
) -> Result<Option<HttpRequestHead>> {
    tokio::time::timeout(timeout, read_request_head(reader))
        .await
        .map_err(|_| {
            BridgeError::RequestTimeout(format!(
                "HTTP request header read exceeded {}ms timeout",
                timeout.as_millis()
            ))
        })?
}

/// Reads the request body up to `max_bytes`, failing closed with `413 Payload Too Large` before
/// allocating if `head.content_length > max_bytes`.
pub async fn read_bounded_body<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    head: &HttpRequestHead,
    max_bytes: usize,
) -> Result<Vec<u8>> {
    if head.content_length > max_bytes {
        return Err(BridgeError::PayloadTooLarge(format!(
            "request body {} bytes exceeds limit of {max_bytes} bytes",
            head.content_length
        )));
    }
    if head.content_length == 0 {
        return Ok(Vec::new());
    }
    let mut body = vec![0_u8; head.content_length];
    reader
        .read_exact(&mut body)
        .await
        .map_err(|e| BridgeError::BadRequest(format!("failed reading full request body: {e}")))?;
    Ok(body)
}

/// Reads the request body up to `max_bytes` within `timeout`, returning `413` if oversized or
/// [`BridgeError::RequestTimeout`] (`408 Request Timeout`) if the client stalls mid-body.
pub async fn read_bounded_body_with_timeout<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    head: &HttpRequestHead,
    max_bytes: usize,
    timeout: Duration,
) -> Result<Vec<u8>> {
    if head.content_length > max_bytes {
        return Err(BridgeError::PayloadTooLarge(format!(
            "request body {} bytes exceeds limit of {max_bytes} bytes",
            head.content_length
        )));
    }
    tokio::time::timeout(timeout, read_bounded_body(reader, head, max_bytes))
        .await
        .map_err(|_| {
            BridgeError::RequestTimeout(format!(
                "HTTP request body read exceeded {}ms timeout",
                timeout.as_millis()
            ))
        })?
}

/// Performs an RFC 9112 §9.6 bounded lingering close: half-closes the write side and drains a
/// bounded amount of unread client request bytes so clients receive `413`/`431`/`401` responses
/// cleanly instead of `ERR_CONNECTION_RESET`.
pub async fn linger_close_stream<S: AsyncRead + AsyncWrite + Unpin>(reader: &mut BufReader<S>) {
    let _ = reader.get_mut().shutdown().await;
    let _ = tokio::time::timeout(LINGER_DRAIN_TIMEOUT, async {
        let mut drained = 0usize;
        let mut sink = [0u8; 4096];
        while drained < MAX_LINGER_DRAIN_BYTES {
            match reader.read(&mut sink).await {
                Ok(0) | Err(_) => break,
                Ok(n) => drained = drained.saturating_add(n),
            }
        }
    })
    .await;
}

/// Validates the HTTP `Host` header against DNS rebinding (`127.0.0.1`, `localhost`, `[::1]` only).
pub fn validate_loopback_host_header(head: &HttpRequestHead) -> Result<()> {
    let Some(raw_host) = head.header("host") else {
        return Err(BridgeError::Forbidden("missing Host header".into()));
    };
    let host = raw_host.trim().to_ascii_lowercase();
    if host.is_empty()
        || host.contains('/')
        || host.contains('@')
        || host.contains('\\')
        || host.chars().any(char::is_whitespace)
    {
        return Err(BridgeError::Forbidden(format!(
            "invalid Host header: {raw_host}"
        )));
    }

    let hostname = if let Some(rest) = host.strip_prefix('[') {
        let Some((v6, after)) = rest.split_once(']') else {
            return Err(BridgeError::Forbidden("malformed IPv6 Host header".into()));
        };
        if !after.is_empty() {
            let Some(port_str) = after.strip_prefix(':') else {
                return Err(BridgeError::Forbidden("malformed IPv6 Host port".into()));
            };
            if port_str.parse::<u16>().is_err() {
                return Err(BridgeError::Forbidden("invalid Host port".into()));
            }
        }
        v6
    } else if let Some((h, port_str)) = host.rsplit_once(':') {
        if port_str.parse::<u16>().is_err() {
            return Err(BridgeError::Forbidden("invalid Host port".into()));
        }
        h
    } else {
        host.as_str()
    };

    if matches!(hostname, "127.0.0.1" | "localhost" | "::1") {
        Ok(())
    } else {
        Err(BridgeError::Forbidden(format!(
            "DNS-rebinding guard rejected non-loopback Host header `{raw_host}`"
        )))
    }
}

/// Validates raw binary media bytes against their declared `Content-Type` magic bytes.
pub fn validate_media_magic(mime_type: &str, bytes: &[u8]) -> Result<&'static str> {
    let base = mime_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    match base.as_str() {
        "image/png" => {
            if bytes.len() >= 8 && bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
                Ok("image/png")
            } else {
                Err(BridgeError::BadRequest(
                    "image/png upload failed PNG magic-byte verification".into(),
                ))
            }
        }
        "image/jpeg" | "image/jpg" => {
            if bytes.len() >= 3 && bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
                Ok("image/jpeg")
            } else {
                Err(BridgeError::BadRequest(
                    "image/jpeg upload failed JPEG magic-byte verification".into(),
                ))
            }
        }
        "audio/wav" | "audio/wave" | "audio/x-wav" => {
            if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WAVE" {
                Ok("audio/wav")
            } else {
                Err(BridgeError::BadRequest(
                    "audio/wav upload failed RIFF/WAVE magic-byte verification".into(),
                ))
            }
        }
        other => Err(BridgeError::BadRequest(format!(
            "unsupported media upload Content-Type `{other}` (allowed: image/png, image/jpeg, audio/wav)"
        ))),
    }
}

/// Writes a complete HTTP/1.1 JSON response with Protocol v2 security headers and optional CORS origin.
pub async fn write_json_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    status: u16,
    reason: &str,
    cors_origin: Option<&str>,
    body: &serde_json::Value,
) -> Result<()> {
    let bytes = serde_json::to_vec(body)
        .map_err(|e| BridgeError::Internal(format!("JSON encode failed: {e}")))?;
    write_raw_response(
        writer,
        status,
        reason,
        "application/json; charset=utf-8",
        cors_origin,
        &bytes,
    )
    .await
}

/// Writes an HTTP/1.1 response with standard hardened headers and a bounded write timeout.
pub async fn write_raw_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    status: u16,
    reason: &str,
    content_type: &str,
    cors_origin: Option<&str>,
    body: &[u8],
) -> Result<()> {
    let is_bodiless = status == 204 || (100..200).contains(&status);
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: {content_type}\r\n"
    );
    // RFC 9110 §8.6: MUST NOT send Content-Length on 1xx or 204 No Content responses.
    if !is_bodiless {
        head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    head.push_str(&format!(
        "{PROTOCOL_HEADER}: {PROTOCOL_VERSION}\r\n\
         Cache-Control: private, no-store\r\n\
         X-Frame-Options: DENY\r\n\
         Cross-Origin-Resource-Policy: same-origin\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Referrer-Policy: no-referrer\r\n\
         Vary: Origin\r\n\
         Connection: close\r\n"
    ));
    if let Some(origin) = cors_origin {
        head.push_str(&format!(
            "Access-Control-Allow-Origin: {origin}\r\n\
             Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n\
             Access-Control-Allow-Headers: Authorization, Content-Type, {PROTOCOL_HEADER}, X-Wingwalk-Filename, X-Wingwalk-Site, X-Wingwalk-Bootstrap-Token\r\n\
             Access-Control-Expose-Headers: {PROTOCOL_HEADER}\r\n"
        ));
    }
    head.push_str("\r\n");
    tokio::time::timeout(DEFAULT_WRITE_TIMEOUT, async {
        writer.write_all(head.as_bytes()).await?;
        if !is_bodiless && !body.is_empty() {
            writer.write_all(body).await?;
        }
        writer.flush().await
    })
    .await
    .map_err(|_| {
        BridgeError::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "HTTP response write timed out",
        ))
    })??;
    Ok(())
}

/// Writes HTTP/1.1 SSE response headers (keeping the connection open for streaming).
pub async fn write_sse_headers<W: AsyncWrite + Unpin>(
    writer: &mut W,
    cors_origin: Option<&str>,
) -> Result<()> {
    let mut head = format!(
        "HTTP/1.1 200 OK\r\n\
         Content-Type: text/event-stream; charset=utf-8\r\n\
         {PROTOCOL_HEADER}: {PROTOCOL_VERSION}\r\n\
         Cache-Control: private, no-store, no-transform\r\n\
         X-Frame-Options: DENY\r\n\
         Cross-Origin-Resource-Policy: same-origin\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Referrer-Policy: no-referrer\r\n\
         Vary: Origin\r\n\
         Connection: keep-alive\r\n"
    );
    if let Some(origin) = cors_origin {
        head.push_str(&format!(
            "Access-Control-Allow-Origin: {origin}\r\n\
             Access-Control-Expose-Headers: {PROTOCOL_HEADER}\r\n"
        ));
    }
    head.push_str("\r\n");
    tokio::time::timeout(DEFAULT_WRITE_TIMEOUT, async {
        writer.write_all(head.as_bytes()).await?;
        writer.flush().await
    })
    .await
    .map_err(|_| {
        BridgeError::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "SSE header write timed out",
        ))
    })??;
    Ok(())
}

fn split_path_and_query(raw: &str) -> (String, BTreeMap<String, String>) {
    let Some((path, qs)) = raw.split_once('?') else {
        return (raw.to_owned(), BTreeMap::new());
    };
    let mut map = BTreeMap::new();
    for pair in qs.split('&') {
        if pair.is_empty() {
            continue;
        }
        if let Some((k, v)) = pair.split_once('=') {
            map.insert(percent_decode(k), percent_decode(v));
        } else {
            map.insert(percent_decode(pair), String::new());
        }
    }
    (path.to_owned(), map)
}

/// Decodes percent-encoded bytes in a URL path segment (preserving literal `+`).
pub(crate) fn percent_decode_path_segment(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((h << 4) | l);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((h << 4) | l);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
