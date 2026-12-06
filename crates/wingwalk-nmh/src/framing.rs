#![forbid(unsafe_code)]

//! Chrome Native Messaging 4-byte native-endian length-prefixed JSON framing.
//!
//! Enforces Chrome's hard `1 MiB` (`1_048_576` bytes) message cap on both read and write,
//! distinguishes clean EOF at a message boundary (`Ok(None)`) from truncated headers/payloads,
//! and mirrors `NativeMessagingRequest` / `NativeMessagingResponse` in
//! `web/packages/bridge-client/src/transport.ts` 1:1.

use crate::error::{NmhError, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io::{ErrorKind, Read, Write};
use wingwalk_protocol::PROTOCOL_VERSION;

/// Maximum Chrome Native Messaging payload size (1 MiB).
pub const NMH_MAX_MESSAGE_BYTES: usize = 1024 * 1024;

/// Request frame sent by the Chrome MV3 extension over `chrome.runtime.connectNative`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NativeMessagingRequest {
    pub id: String,
    #[serde(default = "default_protocol_version")]
    pub protocol_version: u32,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

const fn default_protocol_version() -> u32 {
    PROTOCOL_VERSION
}

/// Response frame returned to the Chrome MV3 extension matching `NativeMessagingTransport`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NativeMessagingResponse {
    pub id: String,
    pub ok: bool,
    pub status: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

impl NativeMessagingResponse {
    #[must_use]
    pub fn success(id: String, status: u16, result: Value) -> Self {
        Self {
            id,
            ok: true,
            status,
            result: Some(result),
            error: None,
            data: None,
        }
    }

    #[must_use]
    pub fn failure(id: String, status: u16, error: impl Into<String>, data: Option<Value>) -> Self {
        Self {
            id,
            ok: false,
            status,
            result: None,
            error: Some(error.into()),
            data,
        }
    }
}

/// Reads one Chrome Native Messaging frame (4-byte native-endian `u32` length + UTF-8 JSON bytes).
///
/// Returns:
/// - `Ok(None)` on clean EOF at a frame boundary (0 bytes read for the length prefix).
/// - `Ok(Some(bytes))` for a valid frame (`1..=NMH_MAX_MESSAGE_BYTES`).
/// - `Err(NmhError::Framing(_))` on truncated length prefix, zero length, `len > 1 MiB`, or truncated body.
pub fn read_nmh_frame<R: Read>(reader: &mut R) -> Result<Option<Vec<u8>>> {
    let mut len_buf = [0_u8; 4];
    let mut read_hdr = 0_usize;
    while read_hdr < 4 {
        match reader.read(&mut len_buf[read_hdr..]) {
            Ok(0) => {
                if read_hdr == 0 {
                    return Ok(None);
                }
                return Err(NmhError::Framing(format!(
                    "truncated 4-byte NMH length header (got {read_hdr}/4 bytes)"
                )));
            }
            Ok(n) => read_hdr += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(NmhError::Io(e)),
        }
    }

    let len = u32::from_ne_bytes(len_buf) as usize;
    if len == 0 {
        return Err(NmhError::Framing("zero-length NMH frame rejected".into()));
    }
    if len > NMH_MAX_MESSAGE_BYTES {
        return Err(NmhError::Framing(format!(
            "NMH frame size {len} bytes exceeds Chrome 1 MiB limit ({NMH_MAX_MESSAGE_BYTES})"
        )));
    }

    let mut payload = vec![0_u8; len];
    reader.read_exact(&mut payload).map_err(|e| {
        if e.kind() == ErrorKind::UnexpectedEof {
            NmhError::Framing(format!(
                "truncated NMH payload (expected {len} bytes before EOF)"
            ))
        } else {
            NmhError::Io(e)
        }
    })?;
    Ok(Some(payload))
}

/// Writes one Chrome Native Messaging frame (4-byte native-endian `u32` length + payload) and flushes.
pub fn write_nmh_frame<W: Write>(writer: &mut W, payload: &[u8]) -> Result<()> {
    if payload.is_empty() {
        return Err(NmhError::Framing("cannot write empty NMH frame".into()));
    }
    if payload.len() > NMH_MAX_MESSAGE_BYTES {
        return Err(NmhError::Framing(format!(
            "outgoing NMH payload {} bytes exceeds Chrome 1 MiB limit ({NMH_MAX_MESSAGE_BYTES})",
            payload.len()
        )));
    }
    let len_bytes = (payload.len() as u32).to_ne_bytes();
    writer.write_all(&len_bytes)?;
    writer.write_all(payload)?;
    writer.flush()?;
    Ok(())
}

/// Reads and deserializes one [`NativeMessagingRequest`] frame.
pub fn read_nmh_request<R: Read>(reader: &mut R) -> Result<Option<NativeMessagingRequest>> {
    let Some(bytes) = read_nmh_frame(reader)? else {
        return Ok(None);
    };
    let req: NativeMessagingRequest = serde_json::from_slice(&bytes)?;
    Ok(Some(req))
}

/// Serializes and writes one [`NativeMessagingResponse`] frame.
pub fn write_nmh_response<W: Write>(writer: &mut W, resp: &NativeMessagingResponse) -> Result<()> {
    let bytes = serde_json::to_vec(resp)?;
    write_nmh_frame(writer, &bytes)
}
