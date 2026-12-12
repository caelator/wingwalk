#![forbid(unsafe_code)]

//! Strict pure-Rust ASN.1 DER X.509 v3 certificate parser and P-256 ECDSA-SHA256 chain verifier.
//!
//! Designed for FIDO2 / WebAuthn attestation (`packed` and `fido-u2f` `x5c` chains) under
//! `#![forbid(unsafe_code)]` with zero external OpenSSL/ring/C dependencies.

use crate::error::{AuthError, Result};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use p256::EncodedPoint;
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{DerSignature, VerifyingKey};
use std::collections::BTreeSet;
use wingwalk_core::crypto::sha256_hex;

/// Maximum certificate chain depth accepted in `x5c`.
pub const MAX_CERT_CHAIN_LEN: usize = 8;

/// Maximum single X.509 DER certificate size (64 KiB).
pub const MAX_CERT_DER_BYTES: usize = 64 * 1024;

/// Maximum number of PEM certificate blocks accepted by [`parse_pem_certs`].
pub const MAX_PEM_CERTS: usize = 64;

/// OID `1.2.840.10045.4.3.2` (`ecdsa-with-SHA256`).
pub const OID_ECDSA_WITH_SHA256: &str = "1.2.840.10045.4.3.2";

/// OID `1.2.840.10045.2.1` (`id-ecPublicKey`).
pub const OID_ID_EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";

/// OID `1.2.840.10045.3.1.7` (`prime256v1` / NIST P-256).
pub const OID_PRIME256V1: &str = "1.2.840.10045.3.1.7";

/// OID `2.5.29.15` (`id-ce-keyUsage`).
pub const OID_KEY_USAGE: &str = "2.5.29.15";

/// OID `2.5.29.19` (`id-ce-basicConstraints`).
pub const OID_BASIC_CONSTRAINTS: &str = "2.5.29.19";

/// OID `1.3.6.1.4.1.45724.1.1.4` (`id-fido-gen-ce-aaguid`).
pub const OID_FIDO_GEN_CE_AAGUID: &str = "1.3.6.1.4.1.45724.1.1.4";

/// X.509 KeyUsage bit 0 (`digitalSignature`) in first content byte (`0x80`).
pub const KEY_USAGE_DIGITAL_SIGNATURE: u16 = 0x0080;
/// X.509 KeyUsage bit 5 (`keyCertSign`) in first content byte (`0x04`).
pub const KEY_USAGE_KEY_CERT_SIGN: u16 = 0x0004;

const TAG_BOOLEAN: u8 = 0x01;
const TAG_INTEGER: u8 = 0x02;
const TAG_BIT_STRING: u8 = 0x03;
const TAG_OCTET_STRING: u8 = 0x04;
const TAG_OID: u8 = 0x06;
const TAG_UTC_TIME: u8 = 0x17;
const TAG_GENERALIZED_TIME: u8 = 0x18;
const TAG_SEQUENCE: u8 = 0x30;
const TAG_CTX_CONSTRUCTED_0: u8 = 0xA0;
const TAG_CTX_IMPLICIT_1: u8 = 0x81;
const TAG_CTX_CONSTRUCTED_1: u8 = 0xA1;
const TAG_CTX_IMPLICIT_2: u8 = 0x82;
const TAG_CTX_CONSTRUCTED_2: u8 = 0xA2;
const TAG_CTX_CONSTRUCTED_3: u8 = 0xA3;

/// Parsed X.509 v3 certificate with raw TBS bytes, signature metadata, P-256 SPKI, CA flag,
/// `pathLenConstraint`, `keyUsage`, and FIDO AAGUID.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedCert {
    pub raw_der: Vec<u8>,
    pub fingerprint_sha256_hex: String,
    pub tbs_der: Vec<u8>,
    pub sig_alg_oid: String,
    pub sig_alg_der: Vec<u8>,
    pub signature_der: Vec<u8>,
    pub issuer_der: Vec<u8>,
    pub subject_der: Vec<u8>,
    pub not_before_unix: i64,
    pub not_after_unix: i64,
    /// Uncompressed 65-byte SEC1 P-256 public key if SubjectPublicKeyInfo is ECDSA P-256.
    pub spki_ec_p256_sec1: Option<Vec<u8>>,
    /// `true` iff X.509 `basicConstraints` extension asserts `cA = TRUE`.
    pub is_ca: bool,
    /// Optional `basicConstraints.pathLenConstraint` value (only valid when `is_ca == true`).
    pub path_len_constraint: Option<usize>,
    /// Optional `keyUsage` bitmask (first byte in bits `0..8`, second byte bit 0 in bit `8`).
    pub key_usage: Option<u16>,
    /// 16-byte FIDO2 AAGUID extracted from `id-fido-gen-ce-aaguid` extension, if present.
    pub fido_aaguid: Option<[u8; 16]>,
}

impl ParsedCert {
    /// Returns the `p256::ecdsa::VerifyingKey` if this certificate holds a valid P-256 SPKI.
    pub fn p256_verifying_key(&self) -> Result<VerifyingKey> {
        let Some(ref sec1) = self.spki_ec_p256_sec1 else {
            return Err(AuthError::AttestationFailed(
                "certificate does not contain an ECDSA P-256 SubjectPublicKeyInfo".into(),
            ));
        };
        let point = EncodedPoint::from_bytes(sec1)
            .map_err(|e| AuthError::AttestationFailed(format!("invalid P-256 SPKI point: {e}")))?;
        VerifyingKey::from_encoded_point(&point)
            .map_err(|e| AuthError::AttestationFailed(format!("invalid P-256 verifying key: {e}")))
    }

    /// Returns `true` if `now_unix_secs` falls within `[not_before_unix, not_after_unix]`.
    #[must_use]
    pub const fn is_valid_at(&self, now_unix_secs: i64) -> bool {
        now_unix_secs >= self.not_before_unix && now_unix_secs <= self.not_after_unix
    }
}

struct DerReader<'a> {
    data: &'a [u8],
    pos: usize,
}

#[derive(Clone, Copy)]
struct DerTlv<'a> {
    tag: u8,
    raw: &'a [u8],
    value: &'a [u8],
}

impl<'a> DerReader<'a> {
    const fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    const fn is_empty(&self) -> bool {
        self.pos >= self.data.len()
    }

    fn peek_tag(&self) -> Option<u8> {
        self.data.get(self.pos).copied()
    }

    fn read_tlv(&mut self) -> Result<DerTlv<'a>> {
        let start = self.pos;
        if self.pos >= self.data.len() {
            return Err(AuthError::AttestationFailed("unexpected EOF in DER".into()));
        }
        let tag = self.data[self.pos];
        // High-tag-number form (bits 0..5 all 1) is not used in X.509 core fields.
        if (tag & 0x1F) == 0x1F {
            return Err(AuthError::AttestationFailed(
                "unsupported high-tag-number DER tag".into(),
            ));
        }
        self.pos += 1;

        if self.pos >= self.data.len() {
            return Err(AuthError::AttestationFailed(
                "truncated DER length byte".into(),
            ));
        }
        let first_len = self.data[self.pos];
        self.pos += 1;

        let len: usize = if first_len < 0x80 {
            usize::from(first_len)
        } else {
            let num_octets = usize::from(first_len & 0x7F);
            if num_octets == 0 || num_octets > 4 {
                return Err(AuthError::AttestationFailed(
                    "invalid or indefinite DER length".into(),
                ));
            }
            if self.pos + num_octets > self.data.len() {
                return Err(AuthError::AttestationFailed(
                    "truncated DER multi-byte length".into(),
                ));
            }
            // Reject non-canonical leading zero byte in length encoding.
            if self.data[self.pos] == 0 {
                return Err(AuthError::AttestationFailed(
                    "non-canonical DER length (leading zero)".into(),
                ));
            }
            let mut acc: usize = 0;
            for &b in &self.data[self.pos..self.pos + num_octets] {
                acc = (acc << 8) | usize::from(b);
            }
            self.pos += num_octets;
            if acc < 0x80 {
                return Err(AuthError::AttestationFailed(
                    "non-canonical DER long-form length".into(),
                ));
            }
            acc
        };

        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| AuthError::AttestationFailed("DER length integer overflow".into()))?;
        if end > self.data.len() {
            return Err(AuthError::AttestationFailed(
                "DER TLV extends beyond input buffer".into(),
            ));
        }
        let value = &self.data[self.pos..end];
        let raw = &self.data[start..end];
        self.pos = end;
        Ok(DerTlv { tag, raw, value })
    }

    fn expect_tag(&mut self, expected: u8) -> Result<DerTlv<'a>> {
        let tlv = self.read_tlv()?;
        if tlv.tag != expected {
            return Err(AuthError::AttestationFailed(format!(
                "DER tag mismatch: expected 0x{expected:02x}, got 0x{:02x}",
                tlv.tag
            )));
        }
        Ok(tlv)
    }

    fn finish(self) -> Result<()> {
        if !self.is_empty() {
            return Err(AuthError::AttestationFailed(
                "trailing bytes after DER structure".into(),
            ));
        }
        Ok(())
    }
}

fn decode_oid(bytes: &[u8]) -> Result<String> {
    if bytes.is_empty() {
        return Err(AuthError::AttestationFailed("empty DER OID".into()));
    }
    let first = bytes[0];
    let (arc0, arc1) = if first < 40 {
        (0_u64, u64::from(first))
    } else if first < 80 {
        (1_u64, u64::from(first - 40))
    } else {
        (2_u64, u64::from(first - 80))
    };

    let mut out = format!("{arc0}.{arc1}");
    let mut i = 1;
    while i < bytes.len() {
        // Reject non-minimal 0x80 leading octet in base-128 VLQ.
        if bytes[i] == 0x80 {
            return Err(AuthError::AttestationFailed(
                "non-canonical OID subidentifier".into(),
            ));
        }
        let mut val: u64 = 0;
        let mut count = 0;
        loop {
            if i >= bytes.len() {
                return Err(AuthError::AttestationFailed("truncated DER OID".into()));
            }
            let b = bytes[i];
            i += 1;
            count += 1;
            if count > 9 {
                return Err(AuthError::AttestationFailed("OID arc overflow".into()));
            }
            val = (val << 7) | u64::from(b & 0x7F);
            if (b & 0x80) == 0 {
                break;
            }
        }
        out.push('.');
        out.push_str(&val.to_string());
    }
    Ok(out)
}

fn decode_der_boolean(tlv: DerTlv<'_>) -> Result<bool> {
    if tlv.value.len() != 1 {
        return Err(AuthError::AttestationFailed(
            "invalid DER boolean length".into(),
        ));
    }
    match tlv.value[0] {
        0x00 => Ok(false),
        0xFF => Ok(true),
        other => Err(AuthError::AttestationFailed(format!(
            "non-canonical DER boolean value 0x{other:02x} (expected 0x00 or 0xFF)"
        ))),
    }
}

fn decode_non_negative_der_usize(tlv: DerTlv<'_>) -> Result<usize> {
    let v = tlv.value;
    if v.is_empty() {
        return Err(AuthError::AttestationFailed("empty DER INTEGER".into()));
    }
    if (v[0] & 0x80) != 0 {
        return Err(AuthError::AttestationFailed(
            "negative DER INTEGER not allowed".into(),
        ));
    }
    if v.len() > 1 && v[0] == 0x00 && (v[1] & 0x80) == 0 {
        return Err(AuthError::AttestationFailed(
            "non-canonical leading zero in DER INTEGER".into(),
        ));
    }
    if v.len() > 4 {
        return Err(AuthError::AttestationFailed(
            "DER INTEGER too large for pathLenConstraint".into(),
        ));
    }
    let mut acc: usize = 0;
    for &b in v {
        acc = (acc << 8) | usize::from(b);
    }
    Ok(acc)
}

fn decode_bit_string_bytes(value: &[u8]) -> Result<&[u8]> {
    if value.is_empty() {
        return Err(AuthError::AttestationFailed("empty DER BIT STRING".into()));
    }
    if value[0] != 0 {
        return Err(AuthError::AttestationFailed(
            "DER BIT STRING has non-zero unused bits".into(),
        ));
    }
    Ok(&value[1..])
}

fn parse_algorithm_identifier(seq_value: &[u8]) -> Result<(String, Option<String>)> {
    let mut r = DerReader::new(seq_value);
    let alg_oid = decode_oid(r.expect_tag(TAG_OID)?.value)?;
    let param_oid = if !r.is_empty() {
        let param = r.read_tlv()?;
        if param.tag == TAG_OID {
            Some(decode_oid(param.value)?)
        } else {
            None
        }
    } else {
        None
    };
    r.finish()?;
    Ok((alg_oid, param_oid))
}

fn parse_decimal_digits(slice: &[u8]) -> Result<i64> {
    let mut acc: i64 = 0;
    for &b in slice {
        if !b.is_ascii_digit() {
            return Err(AuthError::AttestationFailed(
                "non-digit byte in X.509 time".into(),
            ));
        }
        acc = acc * 10 + i64::from(b - b'0');
    }
    Ok(acc)
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Converts a UTC calendar date/time into UNIX epoch seconds (Howard Hinnant civil-from-days formula).
fn utc_to_unix_secs(
    year: i64,
    month: i64,
    day: i64,
    hour: i64,
    minute: i64,
    second: i64,
) -> Result<i64> {
    if !(1..=12).contains(&month)
        || !(1..=days_in_month(year, month)).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=59).contains(&second)
    {
        return Err(AuthError::AttestationFailed(
            "out-of-range calendar field in X.509 validity".into(),
        ));
    }
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = month;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days_since_epoch = era * 146_097 + doe - 719_468;
    Ok(days_since_epoch * 86_400 + hour * 3_600 + minute * 60 + second)
}

fn parse_x509_time(tlv: DerTlv<'_>) -> Result<i64> {
    let v = tlv.value;
    match tlv.tag {
        TAG_UTC_TIME => {
            // YYMMDDHHMMSSZ (13 bytes per RFC 5280 §4.1.2.5.1)
            if v.len() != 13 || v[12] != b'Z' {
                return Err(AuthError::AttestationFailed(
                    "invalid X.509 UTCTime format".into(),
                ));
            }
            let yy = parse_decimal_digits(&v[0..2])?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            let month = parse_decimal_digits(&v[2..4])?;
            let day = parse_decimal_digits(&v[4..6])?;
            let hour = parse_decimal_digits(&v[6..8])?;
            let min = parse_decimal_digits(&v[8..10])?;
            let sec = parse_decimal_digits(&v[10..12])?;
            utc_to_unix_secs(year, month, day, hour, min, sec)
        }
        TAG_GENERALIZED_TIME => {
            // YYYYMMDDHHMMSSZ (15 bytes per RFC 5280 §4.1.2.5.2)
            if v.len() != 15 || v[14] != b'Z' {
                return Err(AuthError::AttestationFailed(
                    "invalid X.509 GeneralizedTime format".into(),
                ));
            }
            let year = parse_decimal_digits(&v[0..4])?;
            let month = parse_decimal_digits(&v[4..6])?;
            let day = parse_decimal_digits(&v[6..8])?;
            let hour = parse_decimal_digits(&v[8..10])?;
            let min = parse_decimal_digits(&v[10..12])?;
            let sec = parse_decimal_digits(&v[12..14])?;
            utc_to_unix_secs(year, month, day, hour, min, sec)
        }
        other => Err(AuthError::AttestationFailed(format!(
            "unexpected X.509 time tag 0x{other:02x}"
        ))),
    }
}

fn parse_spki_p256(spki_value: &[u8]) -> Result<Option<Vec<u8>>> {
    let mut r = DerReader::new(spki_value);
    let alg_seq = r.expect_tag(TAG_SEQUENCE)?;
    let (alg_oid, param_oid) = parse_algorithm_identifier(alg_seq.value)?;
    let pk_bits = decode_bit_string_bytes(r.expect_tag(TAG_BIT_STRING)?.value)?;
    r.finish()?;

    if alg_oid == OID_ID_EC_PUBLIC_KEY && param_oid.as_deref() == Some(OID_PRIME256V1) {
        if pk_bits.len() != 65 || pk_bits[0] != 0x04 {
            return Err(AuthError::AttestationFailed(
                "P-256 SPKI must be a 65-byte uncompressed SEC1 point".into(),
            ));
        }
        // Validate point lies on NIST P-256 curve immediately during parsing.
        let point = EncodedPoint::from_bytes(pk_bits)
            .map_err(|e| AuthError::AttestationFailed(format!("invalid P-256 SPKI point: {e}")))?;
        let _ = VerifyingKey::from_encoded_point(&point)
            .map_err(|e| AuthError::AttestationFailed(format!("P-256 SPKI not on curve: {e}")))?;
        return Ok(Some(pk_bits.to_vec()));
    }
    Ok(None)
}

struct ParsedExtensions {
    is_ca: bool,
    path_len_constraint: Option<usize>,
    key_usage: Option<u16>,
    fido_aaguid: Option<[u8; 16]>,
}

fn parse_key_usage_ext(extn_value: &[u8]) -> Result<u16> {
    let mut r = DerReader::new(extn_value);
    let bs = r.expect_tag(TAG_BIT_STRING)?;
    r.finish()?;
    let v = bs.value;
    if v.is_empty() || v[0] > 7 {
        return Err(AuthError::AttestationFailed(
            "invalid DER BIT STRING in keyUsage".into(),
        ));
    }
    let unused = v[0];
    let content = &v[1..];
    if content.is_empty() {
        if unused != 0 {
            return Err(AuthError::AttestationFailed(
                "non-zero unused bits in empty keyUsage BIT STRING".into(),
            ));
        }
        return Ok(0);
    }
    if content.len() > 2 {
        return Err(AuthError::AttestationFailed(
            "oversized keyUsage BIT STRING".into(),
        ));
    }
    let last = *content.last().expect("non-empty");
    if unused > 0 && (last & ((1_u8 << unused) - 1)) != 0 {
        return Err(AuthError::AttestationFailed(
            "non-canonical unused bits in keyUsage BIT STRING".into(),
        ));
    }
    let mut mask = u16::from(content[0]);
    if content.len() == 2 && (content[1] & 0x80) != 0 {
        mask |= 0x0100;
    }
    Ok(mask)
}

fn parse_extensions(ext_wrapper_value: &[u8]) -> Result<ParsedExtensions> {
    let mut outer = DerReader::new(ext_wrapper_value);
    let ext_seq = outer.expect_tag(TAG_SEQUENCE)?;
    outer.finish()?;

    let mut seen_oids: BTreeSet<String> = BTreeSet::new();
    let mut is_ca = false;
    let mut path_len_constraint: Option<usize> = None;
    let mut key_usage: Option<u16> = None;
    let mut fido_aaguid: Option<[u8; 16]> = None;

    let mut list = DerReader::new(ext_seq.value);
    while !list.is_empty() {
        let ext = list.expect_tag(TAG_SEQUENCE)?;
        let mut er = DerReader::new(ext.value);
        let oid = decode_oid(er.expect_tag(TAG_OID)?.value)?;
        if !seen_oids.insert(oid.clone()) {
            return Err(AuthError::AttestationFailed(format!(
                "duplicate X.509 extension OID `{oid}`"
            )));
        }
        // Optional `critical BOOLEAN DEFAULT FALSE` (strict canonical DER boolean).
        let critical = if er.peek_tag() == Some(TAG_BOOLEAN) {
            decode_der_boolean(er.expect_tag(TAG_BOOLEAN)?)?
        } else {
            false
        };
        let extn_value = er.expect_tag(TAG_OCTET_STRING)?.value;
        er.finish()?;

        if oid == OID_BASIC_CONSTRAINTS {
            let mut bcr = DerReader::new(extn_value);
            let bc_seq = bcr.expect_tag(TAG_SEQUENCE)?;
            bcr.finish()?;
            let mut bc_inner = DerReader::new(bc_seq.value);
            if bc_inner.peek_tag() == Some(TAG_BOOLEAN) {
                is_ca = decode_der_boolean(bc_inner.expect_tag(TAG_BOOLEAN)?)?;
            }
            if bc_inner.peek_tag() == Some(TAG_INTEGER) {
                let plen = decode_non_negative_der_usize(bc_inner.expect_tag(TAG_INTEGER)?)?;
                if !is_ca {
                    return Err(AuthError::AttestationFailed(
                        "basicConstraints pathLenConstraint set on non-CA certificate".into(),
                    ));
                }
                path_len_constraint = Some(plen);
            }
            bc_inner.finish()?;
        } else if oid == OID_KEY_USAGE {
            key_usage = Some(parse_key_usage_ext(extn_value)?);
        } else if oid == OID_FIDO_GEN_CE_AAGUID {
            // FIDO2 §8.2.1: extension value wraps an OCTET STRING containing the 16-byte AAGUID.
            let mut ar = DerReader::new(extn_value);
            let inner_oct = ar.expect_tag(TAG_OCTET_STRING)?;
            ar.finish()?;
            if inner_oct.value.len() != 16 {
                return Err(AuthError::AttestationFailed(format!(
                    "id-fido-gen-ce-aaguid must be 16 bytes, got {}",
                    inner_oct.value.len()
                )));
            }
            let mut buf = [0_u8; 16];
            buf.copy_from_slice(inner_oct.value);
            fido_aaguid = Some(buf);
        } else if critical {
            // RFC 5280 §4.2: unrecognized critical extensions MUST cause rejection.
            return Err(AuthError::AttestationFailed(format!(
                "unsupported critical X.509 extension OID `{oid}`"
            )));
        }
    }
    Ok(ParsedExtensions {
        is_ca,
        path_len_constraint,
        key_usage,
        fido_aaguid,
    })
}

/// Parses a DER-encoded X.509 certificate with strict canonical bounds checking.
pub fn parse_x509_der(der: &[u8]) -> Result<ParsedCert> {
    if der.is_empty() || der.len() > MAX_CERT_DER_BYTES {
        return Err(AuthError::AttestationFailed(format!(
            "X.509 DER size out of bounds ({} bytes)",
            der.len()
        )));
    }
    let mut top = DerReader::new(der);
    let cert_seq = top.expect_tag(TAG_SEQUENCE)?;
    top.finish()?;

    let mut cr = DerReader::new(cert_seq.value);
    let tbs = cr.expect_tag(TAG_SEQUENCE)?;
    let sig_alg_outer = cr.expect_tag(TAG_SEQUENCE)?;
    let (outer_sig_oid, _) = parse_algorithm_identifier(sig_alg_outer.value)?;
    let sig_bits = decode_bit_string_bytes(cr.expect_tag(TAG_BIT_STRING)?.value)?;
    cr.finish()?;

    // Parse TBSCertificate fields
    let mut tr = DerReader::new(tbs.value);
    // Require explicit X.509 v3: [0] EXPLICIT INTEGER 2 (RFC 5280 §4.1.2.1 / WebAuthn §8.2.1).
    let ver_wrap = tr.expect_tag(TAG_CTX_CONSTRUCTED_0).map_err(|_| {
        AuthError::AttestationFailed(
            "X.509 certificate must declare explicit version v3 (2)".into(),
        )
    })?;
    let mut ver_r = DerReader::new(ver_wrap.value);
    let ver_int = ver_r.expect_tag(TAG_INTEGER)?;
    ver_r.finish()?;
    if ver_int.value != [0x02] {
        return Err(AuthError::AttestationFailed(
            "X.509 certificate version must be v3 (INTEGER 2)".into(),
        ));
    }
    // serialNumber INTEGER
    let _serial = tr.expect_tag(TAG_INTEGER)?;
    // signature AlgorithmIdentifier (must match outer signatureAlgorithm byte-for-byte in DER)
    let sig_alg_tbs = tr.expect_tag(TAG_SEQUENCE)?;
    let (tbs_sig_oid, _) = parse_algorithm_identifier(sig_alg_tbs.value)?;
    if tbs_sig_oid != outer_sig_oid || sig_alg_tbs.raw != sig_alg_outer.raw {
        return Err(AuthError::AttestationFailed(
            "X.509 TBSCertificate.signature AlgorithmIdentifier disagrees with outer signatureAlgorithm"
                .into(),
        ));
    }
    // issuer Name
    let issuer = tr.expect_tag(TAG_SEQUENCE)?;
    // validity Validity
    let validity = tr.expect_tag(TAG_SEQUENCE)?;
    let mut vr = DerReader::new(validity.value);
    let not_before_unix = parse_x509_time(vr.read_tlv()?)?;
    let not_after_unix = parse_x509_time(vr.read_tlv()?)?;
    vr.finish()?;
    if not_before_unix > not_after_unix {
        return Err(AuthError::AttestationFailed(
            "X.509 validity notBefore > notAfter".into(),
        ));
    }
    // subject Name
    let subject = tr.expect_tag(TAG_SEQUENCE)?;
    // subjectPublicKeyInfo SubjectPublicKeyInfo
    let spki = tr.expect_tag(TAG_SEQUENCE)?;
    let spki_ec_p256_sec1 = parse_spki_p256(spki.value)?;

    // Optional issuerUniqueID [1], subjectUniqueID [2], extensions [3] in strict ascending order,
    // rejecting duplicate `[3]` blocks and unexpected tags.
    let mut exts = ParsedExtensions {
        is_ca: false,
        path_len_constraint: None,
        key_usage: None,
        fido_aaguid: None,
    };
    let mut last_opt_rank: u8 = 0;
    while !tr.is_empty() {
        let field = tr.read_tlv()?;
        let rank = match field.tag {
            TAG_CTX_IMPLICIT_1 | TAG_CTX_CONSTRUCTED_1 => 1,
            TAG_CTX_IMPLICIT_2 | TAG_CTX_CONSTRUCTED_2 => 2,
            TAG_CTX_CONSTRUCTED_3 => 3,
            other => {
                return Err(AuthError::AttestationFailed(format!(
                    "unexpected trailing tag 0x{other:02x} in X.509 TBSCertificate"
                )));
            }
        };
        if rank <= last_opt_rank {
            return Err(AuthError::AttestationFailed(
                "duplicate or out-of-order optional field in X.509 TBSCertificate".into(),
            ));
        }
        last_opt_rank = rank;
        if rank == 3 {
            exts = parse_extensions(field.value)?;
        }
    }

    Ok(ParsedCert {
        raw_der: der.to_vec(),
        fingerprint_sha256_hex: sha256_hex(der),
        tbs_der: tbs.raw.to_vec(),
        sig_alg_oid: outer_sig_oid,
        sig_alg_der: sig_alg_outer.raw.to_vec(),
        signature_der: sig_bits.to_vec(),
        issuer_der: issuer.raw.to_vec(),
        subject_der: subject.raw.to_vec(),
        not_before_unix,
        not_after_unix,
        spki_ec_p256_sec1,
        is_ca: exts.is_ca,
        path_len_constraint: exts.path_len_constraint,
        key_usage: exts.key_usage,
        fido_aaguid: exts.fido_aaguid,
    })
}

/// Parses one or more `-----BEGIN CERTIFICATE-----` PEM blocks into [`ParsedCert`] entries
/// (capped at [`MAX_PEM_CERTS`]).
pub fn parse_pem_certs(pem: &str) -> Result<Vec<ParsedCert>> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut certs = Vec::new();
    let mut rest = pem;
    while let Some(start_idx) = rest.find(BEGIN) {
        if certs.len() >= MAX_PEM_CERTS {
            return Err(AuthError::AttestationFailed(format!(
                "PEM bundle exceeds maximum of {MAX_PEM_CERTS} certificates"
            )));
        }
        let after_begin = &rest[start_idx + BEGIN.len()..];
        let Some(end_idx) = after_begin.find(END) else {
            return Err(AuthError::AttestationFailed(
                "unterminated PEM CERTIFICATE block".into(),
            ));
        };
        let b64: String = after_begin[..end_idx]
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        let der = STANDARD.decode(b64).map_err(|e| {
            AuthError::AttestationFailed(format!("invalid PEM base64 certificate: {e}"))
        })?;
        certs.push(parse_x509_der(&der)?);
        rest = &after_begin[end_idx + END.len()..];
    }
    Ok(certs)
}

/// Verifies that `child` was cryptographically signed by `issuer` using ECDSA-SHA256 (P-256).
pub fn verify_cert_signature(child: &ParsedCert, issuer: &ParsedCert) -> Result<()> {
    if child.sig_alg_oid != OID_ECDSA_WITH_SHA256 {
        return Err(AuthError::AttestationFailed(format!(
            "unsupported X.509 signature algorithm OID `{}` (expected ECDSA-SHA256 `{OID_ECDSA_WITH_SHA256}`)",
            child.sig_alg_oid
        )));
    }
    if child.issuer_der != issuer.subject_der {
        return Err(AuthError::AttestationFailed(
            "X.509 certificate issuer DN does not match parent subject DN".into(),
        ));
    }
    let vk = issuer.p256_verifying_key()?;
    let sig = DerSignature::from_bytes(&child.signature_der).map_err(|e| {
        AuthError::AttestationFailed(format!("malformed X.509 DER ECDSA signature: {e}"))
    })?;
    vk.verify(&child.tbs_der, &sig).map_err(|_| {
        AuthError::AttestationFailed("X.509 certificate chain signature verification failed".into())
    })
}

/// Verifies a WebAuthn `x5c` certificate chain `[leaf, intermediate..., optional_root]` against
/// pinned `trust_anchors` at `now_unix_secs`.
///
/// Fails closed if:
/// - `x5c_der` or `trust_anchors` is empty,
/// - `x5c_der.len() > MAX_CERT_CHAIN_LEN`,
/// - leaf cert sets `basicConstraints cA = true`,
/// - any certificate in the chain or matched anchor is expired or not-yet-valid,
/// - any intermediate/root issuer lacks `basicConstraints cA = true`,
/// - any signature link fails P-256 ECDSA-SHA256 verification, or
/// - the chain does not terminate at one of `trust_anchors`.
pub fn verify_cert_chain(
    x5c_der: &[Vec<u8>],
    trust_anchors: &[ParsedCert],
    now_unix_secs: i64,
) -> Result<ParsedCert> {
    if x5c_der.is_empty() {
        return Err(AuthError::AttestationFailed(
            "empty x5c certificate chain".into(),
        ));
    }
    if x5c_der.len() > MAX_CERT_CHAIN_LEN {
        return Err(AuthError::AttestationFailed(format!(
            "x5c chain length {} exceeds maximum {MAX_CERT_CHAIN_LEN}",
            x5c_der.len()
        )));
    }
    if trust_anchors.is_empty() {
        return Err(AuthError::AttestationFailed(
            "no trusted FIDO attestation root anchors configured".into(),
        ));
    }

    let mut chain = Vec::with_capacity(x5c_der.len());
    for raw in x5c_der {
        let cert = parse_x509_der(raw)?;
        if !cert.is_valid_at(now_unix_secs) {
            return Err(AuthError::AttestationFailed(
                "certificate in x5c chain is expired or not yet valid".into(),
            ));
        }
        chain.push(cert);
    }

    // FIDO2 §8.2.1: attestation leaf certificate MUST NOT be a CA certificate, and if `keyUsage`
    // is present it MUST permit `digitalSignature`.
    if chain[0].is_ca {
        return Err(AuthError::AttestationFailed(
            "attestation leaf certificate must not have basicConstraints cA=true".into(),
        ));
    }
    if let Some(ku) = chain[0].key_usage
        && (ku & KEY_USAGE_DIGITAL_SIGNATURE) == 0
    {
        return Err(AuthError::AttestationFailed(
            "attestation leaf certificate keyUsage lacks digitalSignature".into(),
        ));
    }

    // Verify every internal link in `x5c`, checking cA=true, keyCertSign, and pathLenConstraint.
    for (idx, pair) in chain.windows(2).enumerate() {
        let child = &pair[0];
        let parent = &pair[1];
        if !parent.is_ca {
            return Err(AuthError::AttestationFailed(
                "intermediate/root certificate in x5c lacks basicConstraints cA=true".into(),
            ));
        }
        if let Some(ku) = parent.key_usage
            && (ku & KEY_USAGE_KEY_CERT_SIGN) == 0
        {
            return Err(AuthError::AttestationFailed(
                "intermediate/root certificate in x5c keyUsage lacks keyCertSign".into(),
            ));
        }
        // RFC 5280 §4.2.1.9: `pathLenConstraint` counts non-self-issued intermediate CAs below parent.
        // Parent is at index `idx + 1`; intermediate CAs below it are indices `1..=idx` (count = `idx`).
        if let Some(max_len) = parent.path_len_constraint
            && idx > max_len
        {
            return Err(AuthError::AttestationFailed(format!(
                "x5c intermediate depth {idx} exceeds basicConstraints pathLenConstraint {max_len}"
            )));
        }
        verify_cert_signature(child, parent)?;
    }

    // Chain top MUST match or be signed by one of the configured trust anchors.
    let top = chain.last().expect("chain is non-empty");
    let anchored = trust_anchors.iter().any(|anchor| {
        if !anchor.is_ca || !anchor.is_valid_at(now_unix_secs) {
            return false;
        }
        if let Some(ku) = anchor.key_usage
            && (ku & KEY_USAGE_KEY_CERT_SIGN) == 0
        {
            return false;
        }
        // Case 1: chain included the root CA itself and bytes match the pinned trust anchor.
        if top.raw_der == anchor.raw_der && chain.len() >= 2 {
            let intermediates_below = chain.len() - 2;
            if let Some(max_len) = anchor.path_len_constraint
                && intermediates_below > max_len
            {
                return false;
            }
            return true;
        }
        // Case 2: chain ended at leaf or intermediate issued directly by the trust anchor.
        let intermediates_below = chain.len() - 1;
        if let Some(max_len) = anchor.path_len_constraint
            && intermediates_below > max_len
        {
            return false;
        }
        verify_cert_signature(top, anchor).is_ok()
    });

    if !anchored {
        return Err(AuthError::AttestationFailed(
            "x5c certificate chain does not chain to any trusted FIDO attestation root".into(),
        ));
    }

    Ok(chain.remove(0))
}

/// Minimal DER X.509 v3 certificate builder for cryptographic unit/integration tests.
#[cfg(test)]
pub(crate) mod test_pki {
    use super::*;
    use p256::ecdsa::SigningKey;
    use p256::ecdsa::signature::Signer;

    fn der_len(len: usize) -> Vec<u8> {
        if len < 0x80 {
            vec![len as u8]
        } else if len <= 0xFF {
            vec![0x81, len as u8]
        } else {
            vec![0x82, (len >> 8) as u8, (len & 0xFF) as u8]
        }
    }

    fn der_tlv(tag: u8, val: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + 3 + val.len());
        out.push(tag);
        out.extend_from_slice(&der_len(val.len()));
        out.extend_from_slice(val);
        out
    }

    fn der_seq(parts: &[Vec<u8>]) -> Vec<u8> {
        let mut body = Vec::new();
        for p in parts {
            body.extend_from_slice(p);
        }
        der_tlv(TAG_SEQUENCE, &body)
    }

    fn der_oid(raw_bytes: &[u8]) -> Vec<u8> {
        der_tlv(TAG_OID, raw_bytes)
    }

    fn der_cn_name(cn: &str) -> Vec<u8> {
        // OID 2.5.4.3 (commonName): 0x55, 0x04, 0x03
        let atv = der_seq(&[der_oid(&[0x55, 0x04, 0x03]), der_tlv(0x0C, cn.as_bytes())]);
        let rdn = der_tlv(0x31, &atv);
        der_seq(&[rdn])
    }

    /// Builds and P-256 ECDSA-SHA256 signs a real X.509 v3 certificate in DER format.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn build_p256_x509_cert(
        subject_cn: &str,
        issuer_cn: &str,
        subject_pubkey_sec1: &[u8],
        issuer_signing_key: &SigningKey,
        not_before_utc: &str,
        not_after_utc: &str,
        is_ca: bool,
        fido_aaguid: Option<[u8; 16]>,
    ) -> Vec<u8> {
        // OID ecdsa-with-SHA256 (1.2.840.10045.4.3.2)
        let oid_ecdsa_sha256 = der_oid(&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02]);
        let sig_alg = der_seq(&[oid_ecdsa_sha256]);

        // Version [0] EXPLICIT INTEGER 2 (v3)
        let version = der_tlv(TAG_CTX_CONSTRUCTED_0, &der_tlv(TAG_INTEGER, &[0x02]));
        let serial = der_tlv(TAG_INTEGER, &[0x01, 0x02, 0x03, 0x04]);
        let issuer = der_cn_name(issuer_cn);
        let validity = der_seq(&[
            der_tlv(TAG_UTC_TIME, not_before_utc.as_bytes()),
            der_tlv(TAG_UTC_TIME, not_after_utc.as_bytes()),
        ]);
        let subject = der_cn_name(subject_cn);

        // SPKI: ecPublicKey (1.2.840.10045.2.1) + prime256v1 (1.2.840.10045.3.1.7)
        let spki_alg = der_seq(&[
            der_oid(&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]),
            der_oid(&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]),
        ]);
        let mut pk_bits = Vec::with_capacity(1 + subject_pubkey_sec1.len());
        pk_bits.push(0x00);
        pk_bits.extend_from_slice(subject_pubkey_sec1);
        let spki = der_seq(&[spki_alg, der_tlv(TAG_BIT_STRING, &pk_bits)]);

        // Extensions [3] EXPLICIT SEQUENCE OF Extension
        let mut exts = Vec::new();
        // basicConstraints (2.5.29.19): 0x55, 0x1D, 0x13
        let bc_val = if is_ca {
            der_seq(&[der_tlv(TAG_BOOLEAN, &[0xFF])])
        } else {
            der_seq(&[])
        };
        exts.push(der_seq(&[
            der_oid(&[0x55, 0x1D, 0x13]),
            der_tlv(TAG_BOOLEAN, &[0xFF]),
            der_tlv(TAG_OCTET_STRING, &bc_val),
        ]));
        if let Some(aaguid) = fido_aaguid {
            // id-fido-gen-ce-aaguid (1.3.6.1.4.1.45724.1.1.4):
            // 1.3 -> 0x2B; 6; 1; 4; 1; 45724 -> 0x82,0xE5,0x1C; 1; 1; 4
            let aaguid_oid = der_oid(&[
                0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0xE5, 0x1C, 0x01, 0x01, 0x04,
            ]);
            let inner_oct = der_tlv(TAG_OCTET_STRING, &aaguid);
            exts.push(der_seq(&[
                aaguid_oid,
                der_tlv(TAG_OCTET_STRING, &inner_oct),
            ]));
        }
        let ext_field = der_tlv(TAG_CTX_CONSTRUCTED_3, &der_seq(&exts));

        let tbs = der_seq(&[
            version,
            serial,
            sig_alg.clone(),
            issuer,
            validity,
            subject,
            spki,
            ext_field,
        ]);

        let sig: DerSignature = issuer_signing_key.sign(&tbs);
        let mut sig_bits = Vec::with_capacity(1 + sig.as_bytes().len());
        sig_bits.push(0x00);
        sig_bits.extend_from_slice(sig.as_bytes());

        der_seq(&[tbs, sig_alg, der_tlv(TAG_BIT_STRING, &sig_bits)])
    }
}
