#![forbid(unsafe_code)]

//! Binary `WWP2` framed IPC codec and `0o600` Unix Domain Socket transport.
//!
//! Wire-compatible byte-for-byte with `swift/WingwalkHelper/Sources/WingwalkHelperCore/Wwp2Framing.swift`:
//! - `[0..4]`   `magic: u32` = `0x3250_5757` (`"WWP2"` little-endian)
//! - `[4..6]`   `version: u16` = `2`
//! - `[6..8]`   `opcode: u16`
//! - `[8..16]`  `seq: u64`
//! - `[16..20]` `payload_len: u32` (`<= 8 MiB`)
//! - `[20..24]` `payload_crc32: u32` (IEEE 802.3 CRC32)
//! - `[24..28]` `header_crc32: u32` (IEEE 802.3 CRC32 over `[0..24]`)
//! - `[28..]`   `payload` (`payload_len` bytes)

use crate::error::{PlatformError, Result};
use std::io::{Read, Write};
use std::path::Path;

/// Four-byte ASCII magic `"WWP2"` encoded as little-endian `u32`.
pub const WWP2_MAGIC: u32 = 0x3250_5757;
/// Binary protocol version.
pub const WWP2_VERSION: u16 = 2;
/// Fixed binary header size in bytes.
pub const WWP2_HEADER_SIZE: usize = 28;
/// Hard upper bound on a single WWP2 payload (8 MiB).
pub const WWP2_MAX_FRAME_BYTES: usize = 8 * 1024 * 1024;

/// Typed WWP2 IPC message opcodes matching Swift `Wwp2Opcode`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum Wwp2Opcode {
    Hello = 0x0001,
    HelloAck = 0x0002,
    AuthToken = 0x0003,
    Ping = 0x0004,
    Pong = 0x0005,
    Control = 0x0010,
    TrayTrigger = 0x0011,
    TccReport = 0x0012,
    VideoFrame = 0x0100,
    AudioPcm = 0x0200,
    SttResult = 0x0201,
    BrowserEvent = 0x0300,
    Error = 0xFFFF,
}

impl Wwp2Opcode {
    /// Parses a wire `u16` into [`Wwp2Opcode`].
    #[must_use]
    pub const fn from_u16(raw: u16) -> Option<Self> {
        match raw {
            0x0001 => Some(Self::Hello),
            0x0002 => Some(Self::HelloAck),
            0x0003 => Some(Self::AuthToken),
            0x0004 => Some(Self::Ping),
            0x0005 => Some(Self::Pong),
            0x0010 => Some(Self::Control),
            0x0011 => Some(Self::TrayTrigger),
            0x0012 => Some(Self::TccReport),
            0x0100 => Some(Self::VideoFrame),
            0x0200 => Some(Self::AudioPcm),
            0x0201 => Some(Self::SttResult),
            0x0300 => Some(Self::BrowserEvent),
            0xFFFF => Some(Self::Error),
            _ => None,
        }
    }
}

/// Decoded `WWP2` frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Wwp2Frame {
    pub version: u16,
    pub opcode: Wwp2Opcode,
    pub seq: u64,
    pub payload: Vec<u8>,
}

impl Wwp2Frame {
    #[must_use]
    pub fn new(opcode: Wwp2Opcode, seq: u64, payload: Vec<u8>) -> Self {
        Self {
            version: WWP2_VERSION,
            opcode,
            seq,
            payload,
        }
    }
}

const fn build_crc32_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

static CRC32_TABLE: [u32; 256] = build_crc32_table();

/// IEEE 802.3 CRC32 (polynomial `0xEDB8_8320`) using a 256-entry lookup table, matching Swift `Crc32.compute`.
#[must_use]
pub fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFF_u32;
    for &b in bytes {
        let idx = ((crc ^ u32::from(b)) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32_TABLE[idx];
    }
    !crc
}

/// Encodes a [`Wwp2Frame`] into its 28-byte-header binary representation.
pub fn encode_frame(frame: &Wwp2Frame, max_payload_bytes: usize) -> Result<Vec<u8>> {
    let effective_limit = max_payload_bytes.min(u32::MAX as usize);
    if frame.payload.len() > effective_limit {
        return Err(PlatformError::PayloadTooLarge {
            actual: frame.payload.len(),
            limit: effective_limit,
        });
    }
    let payload_len_u32 =
        u32::try_from(frame.payload.len()).map_err(|_| PlatformError::PayloadTooLarge {
            actual: frame.payload.len(),
            limit: effective_limit,
        })?;
    let mut out = Vec::with_capacity(WWP2_HEADER_SIZE + frame.payload.len());
    out.extend_from_slice(&WWP2_MAGIC.to_le_bytes());
    out.extend_from_slice(&frame.version.to_le_bytes());
    out.extend_from_slice(&(frame.opcode as u16).to_le_bytes());
    out.extend_from_slice(&frame.seq.to_le_bytes());
    out.extend_from_slice(&payload_len_u32.to_le_bytes());
    let payload_crc = crc32_ieee(&frame.payload);
    out.extend_from_slice(&payload_crc.to_le_bytes());
    let header_crc = crc32_ieee(&out[..24]);
    out.extend_from_slice(&header_crc.to_le_bytes());
    out.extend_from_slice(&frame.payload);
    Ok(out)
}

/// Decodes a single complete frame from `bytes`.
pub fn decode_single(bytes: &[u8], max_payload_bytes: usize) -> Result<Wwp2Frame> {
    let mut dec = Wwp2StreamDecoder::new(max_payload_bytes);
    dec.push_bytes(bytes);
    match dec.next_frame()? {
        Some(f) => Ok(f),
        None => {
            if bytes.len() < WWP2_HEADER_SIZE {
                Err(PlatformError::TruncatedHeader {
                    actual: bytes.len(),
                })
            } else {
                let expected =
                    u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]) as usize;
                Err(PlatformError::TruncatedPayload {
                    expected,
                    actual: bytes.len() - WWP2_HEADER_SIZE,
                })
            }
        }
    }
}

/// Incremental streaming `WWP2` decoder safe against arbitrary 1-byte TCP/UDS/pipe splits and
/// capped to `max_payload_bytes + WWP2_HEADER_SIZE` buffered bytes.
pub struct Wwp2StreamDecoder {
    max_payload_bytes: usize,
    buf: Vec<u8>,
    offset: usize,
    overflow_payload_len: Option<usize>,
}

impl Wwp2StreamDecoder {
    #[must_use]
    pub fn new(max_payload_bytes: usize) -> Self {
        Self {
            max_payload_bytes,
            buf: Vec::with_capacity(4096),
            offset: 0,
            overflow_payload_len: None,
        }
    }

    /// Hard upper bound on internal unread buffer bytes (`max_payload_bytes + WWP2_HEADER_SIZE`).
    #[must_use]
    pub const fn max_buffer_bytes(&self) -> usize {
        self.max_payload_bytes.saturating_add(WWP2_HEADER_SIZE)
    }

    #[must_use]
    pub fn buffered_bytes(&self) -> usize {
        self.buf.len().saturating_sub(self.offset)
    }

    #[must_use]
    pub fn remaining_capacity(&self) -> usize {
        self.max_buffer_bytes()
            .saturating_sub(self.buffered_bytes())
    }

    fn compact_if_needed(&mut self) {
        if self.offset > 0 && self.offset == self.buf.len() {
            self.buf.clear();
            self.offset = 0;
        } else if self.offset >= 64 * 1024 && self.offset * 2 >= self.buf.len() {
            self.buf.drain(..self.offset);
            self.offset = 0;
        }
    }

    /// Pushes bytes into the decoder buffer, strictly capping allocation to
    /// `max_payload_bytes + WWP2_HEADER_SIZE`. If `chunk` would exceed the cap, excess bytes are
    /// not buffered and the next [`Self::next_frame`] call fails closed with `PayloadTooLarge`
    /// unless an earlier header validation error applies first.
    pub fn push_bytes(&mut self, chunk: &[u8]) {
        self.compact_if_needed();
        if self.offset > 0
            && self.buffered_bytes().saturating_add(chunk.len()) > self.max_buffer_bytes()
        {
            self.buf.drain(..self.offset);
            self.offset = 0;
        }
        let max_buf = self.max_buffer_bytes();
        let avail = self.buffered_bytes();
        let attempted = avail.saturating_add(chunk.len());
        if attempted > max_buf {
            let room = max_buf.saturating_sub(avail);
            if room > 0 {
                self.buf.extend_from_slice(&chunk[..room]);
            }
            let actual_payload = attempted.saturating_sub(WWP2_HEADER_SIZE);
            self.overflow_payload_len = Some(
                self.overflow_payload_len
                    .map_or(actual_payload, |prev| prev.max(actual_payload)),
            );
            return;
        }
        self.buf.extend_from_slice(chunk);
    }

    /// Fallible version of [`Self::push_bytes`] returning `PayloadTooLarge` immediately without
    /// buffering if `buffered_bytes() + chunk.len() > max_payload_bytes + WWP2_HEADER_SIZE`.
    pub fn try_push_bytes(&mut self, chunk: &[u8]) -> Result<()> {
        self.compact_if_needed();
        if self.offset > 0
            && self.buffered_bytes().saturating_add(chunk.len()) > self.max_buffer_bytes()
        {
            self.buf.drain(..self.offset);
            self.offset = 0;
        }
        let attempted = self.buffered_bytes().saturating_add(chunk.len());
        if attempted > self.max_buffer_bytes() {
            return Err(PlatformError::PayloadTooLarge {
                actual: attempted.saturating_sub(WWP2_HEADER_SIZE),
                limit: self.max_payload_bytes,
            });
        }
        self.buf.extend_from_slice(chunk);
        Ok(())
    }

    /// Returns `Ok(Some(frame))` when complete, `Ok(None)` when more bytes are needed, or `Err` on
    /// any framing/magic/version/CRC/size violation.
    pub fn next_frame(&mut self) -> Result<Option<Wwp2Frame>> {
        let avail = self.buf.len().saturating_sub(self.offset);
        if avail < WWP2_HEADER_SIZE {
            if let Some(actual) = self.overflow_payload_len.take() {
                return Err(PlatformError::PayloadTooLarge {
                    actual,
                    limit: self.max_payload_bytes,
                });
            }
            return Ok(None);
        }
        let slice = &self.buf[self.offset..];
        let magic = u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]);
        if magic != WWP2_MAGIC {
            return Err(PlatformError::InvalidMagic(magic));
        }
        let version = u16::from_le_bytes([slice[4], slice[5]]);
        if version != WWP2_VERSION {
            return Err(PlatformError::UnsupportedVersion(version));
        }
        let raw_op = u16::from_le_bytes([slice[6], slice[7]]);
        let opcode = Wwp2Opcode::from_u16(raw_op).ok_or(PlatformError::UnknownOpcode(raw_op))?;
        let seq = u64::from_le_bytes([
            slice[8], slice[9], slice[10], slice[11], slice[12], slice[13], slice[14], slice[15],
        ]);
        let payload_len = u32::from_le_bytes([slice[16], slice[17], slice[18], slice[19]]) as usize;
        let expected_payload_crc = u32::from_le_bytes([slice[20], slice[21], slice[22], slice[23]]);
        let expected_header_crc = u32::from_le_bytes([slice[24], slice[25], slice[26], slice[27]]);

        let actual_header_crc = crc32_ieee(&slice[..24]);
        if actual_header_crc != expected_header_crc {
            return Err(PlatformError::HeaderCrcMismatch {
                expected: expected_header_crc,
                actual: actual_header_crc,
            });
        }
        if payload_len > self.max_payload_bytes {
            return Err(PlatformError::PayloadTooLarge {
                actual: payload_len,
                limit: self.max_payload_bytes,
            });
        }

        let Some(total) = WWP2_HEADER_SIZE.checked_add(payload_len) else {
            return Err(PlatformError::PayloadTooLarge {
                actual: payload_len,
                limit: self.max_payload_bytes,
            });
        };
        if avail < total {
            if let Some(actual) = self.overflow_payload_len {
                return Err(PlatformError::PayloadTooLarge {
                    actual,
                    limit: self.max_payload_bytes,
                });
            }
            return Ok(None);
        }

        let payload_slice = &slice[WWP2_HEADER_SIZE..total];
        let actual_payload_crc = crc32_ieee(payload_slice);
        if actual_payload_crc != expected_payload_crc {
            return Err(PlatformError::PayloadCrcMismatch {
                expected: expected_payload_crc,
                actual: actual_payload_crc,
            });
        }

        let payload = payload_slice.to_vec();
        self.offset += total;
        if self.offset == self.buf.len() {
            self.buf.clear();
            self.offset = 0;
        }
        Ok(Some(Wwp2Frame {
            version,
            opcode,
            seq,
            payload,
        }))
    }
}

/// Writes a framed [`Wwp2Frame`] to any `Write` stream (e.g., `UnixStream`).
pub fn write_frame<W: Write>(
    writer: &mut W,
    frame: &Wwp2Frame,
    max_payload_bytes: usize,
) -> Result<()> {
    let wire = encode_frame(frame, max_payload_bytes)?;
    writer.write_all(&wire)?;
    writer.flush()?;
    Ok(())
}

/// Reads the next [`Wwp2Frame`] from any `Read` stream, returning `Ok(None)` on clean EOF.
pub fn read_frame<R: Read>(
    reader: &mut R,
    decoder: &mut Wwp2StreamDecoder,
) -> Result<Option<Wwp2Frame>> {
    let mut scratch = [0u8; 16 * 1024];
    loop {
        if let Some(frame) = decoder.next_frame()? {
            return Ok(Some(frame));
        }
        let cap = decoder.remaining_capacity();
        if cap == 0 {
            return Err(PlatformError::PayloadTooLarge {
                actual: decoder.buffered_bytes().saturating_sub(WWP2_HEADER_SIZE) + 1,
                limit: decoder.max_payload_bytes,
            });
        }
        let max_read = scratch.len().min(cap);
        let n = reader.read(&mut scratch[..max_read])?;
        if n == 0 {
            let buffered = decoder.buffered_bytes();
            if buffered > 0 {
                if buffered >= WWP2_HEADER_SIZE {
                    let slice = &decoder.buf[decoder.offset..];
                    let expected =
                        u32::from_le_bytes([slice[16], slice[17], slice[18], slice[19]]) as usize;
                    return Err(PlatformError::TruncatedPayload {
                        expected,
                        actual: buffered - WWP2_HEADER_SIZE,
                    });
                }
                return Err(PlatformError::TruncatedHeader { actual: buffered });
            }
            return Ok(None);
        }
        decoder.try_push_bytes(&scratch[..n])?;
    }
}

/// Binds a private `0o600` AF_UNIX socket listener inside a verified `0o700` private parent
/// directory (zero `unsafe`!). Rejects symlinked parents or non-socket pre-existing paths.
#[cfg(unix)]
pub fn bind_private_uds_listener(path: &Path) -> Result<std::os::unix::net::UnixListener> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        if let Ok(pm) = std::fs::symlink_metadata(parent)
            && pm.file_type().is_symlink()
        {
            return Err(PlatformError::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "refusing symlinked UDS parent directory: {}",
                    parent.display()
                ),
            )));
        }
        std::fs::create_dir_all(parent)?;
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
        let pm = std::fs::symlink_metadata(parent)?;
        if pm.file_type().is_symlink() || !pm.is_dir() || (pm.permissions().mode() & 0o077) != 0 {
            return Err(PlatformError::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "UDS parent directory is not a private 0o700 directory: {}",
                    parent.display()
                ),
            )));
        }
        if let Some(euid) = crate::helper::current_euid()
            && pm.uid() != euid
        {
            return Err(PlatformError::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "UDS parent directory owned by uid {} (expected {euid}): {}",
                    pm.uid(),
                    parent.display()
                ),
            )));
        }
    }

    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
                return Err(PlatformError::Io(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    format!(
                        "refusing to unlink non-socket path before UDS bind: {}",
                        path.display()
                    ),
                )));
            }
            std::fs::remove_file(path)?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }

    let listener = std::os::unix::net::UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}
