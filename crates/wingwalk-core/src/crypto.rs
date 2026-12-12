#![forbid(unsafe_code)]

//! Audited cryptographic primitives backed by `sha2`, `hmac`, `hkdf`, `subtle`, `zeroize`,
//! and `rand::rngs::OsRng`.

use crate::error::{CoreError, Result};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::RngCore;
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use std::fmt;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

type HmacSha256 = Hmac<Sha256>;

/// Heap-allocated secret byte buffer that zeroizes its memory on drop, compares in constant time,
/// and never leaks in `Debug`.
#[derive(Clone)]
pub struct SecretBytes(Vec<u8>);

impl PartialEq for SecretBytes {
    fn eq(&self, other: &Self) -> bool {
        ct_eq(&self.0, &other.0)
    }
}

impl Eq for SecretBytes {}

impl SecretBytes {
    /// Wraps raw secret bytes in a zeroize-on-drop container.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// Exposes the underlying secret slice for explicit cryptographic operations.
    #[must_use]
    pub fn expose_secret(&self) -> &[u8] {
        &self.0
    }

    /// Returns the length in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns `true` when empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Encodes the secret bytes as lowercase hex (caller owns the returned string).
    #[must_use]
    pub fn to_hex(&self) -> String {
        to_hex(&self.0)
    }
}

impl Zeroize for SecretBytes {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl ZeroizeOnDrop for SecretBytes {}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretBytes([REDACTED; {}])", self.0.len())
    }
}

/// Computes a FIPS 180-4 SHA-256 digest using audited `sha2::Sha256`.
#[must_use]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// Lowercase hex encoding helper.
#[must_use]
pub fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Computes lowercase hex SHA-256 digest.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    to_hex(&sha256(data))
}

/// Computes RFC 2104 HMAC-SHA256 using audited `hmac::Hmac<sha2::Sha256>`.
#[must_use]
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts keys of any length");
    mac.update(msg);
    mac.finalize().into_bytes().into()
}

/// Computes lowercase hex HMAC-SHA256.
#[must_use]
pub fn hmac_sha256_hex(key: &[u8], msg: &[u8]) -> String {
    to_hex(&hmac_sha256(key, msg))
}

/// Derives `out_len` key bytes via RFC 5869 HKDF-SHA256 wrapped in [`SecretBytes`].
pub fn hkdf_sha256(
    ikm: &[u8],
    salt: Option<&[u8]>,
    info: &[u8],
    out_len: usize,
) -> Result<SecretBytes> {
    if out_len == 0 || out_len > 255 * 32 {
        return Err(CoreError::Crypto(format!(
            "invalid HKDF-SHA256 output length: {out_len}"
        )));
    }
    let hk = Hkdf::<Sha256>::new(salt, ikm);
    let mut okm = vec![0_u8; out_len];
    hk.expand(info, &mut okm)
        .map_err(|_| CoreError::Crypto("HKDF-SHA256 expand failed".into()))?;
    Ok(SecretBytes::new(okm))
}

/// Constant-time byte slice equality check backed by `subtle::ConstantTimeEq`.
#[must_use]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    bool::from(a.ct_eq(b))
}

/// Generates `num_bytes` of OS CSPRNG randomness via [`OsRng`] into a [`SecretBytes`] buffer.
#[must_use]
pub fn random_bytes(num_bytes: usize) -> SecretBytes {
    let mut buf = vec![0_u8; num_bytes];
    OsRng.fill_bytes(&mut buf);
    SecretBytes::new(buf)
}

/// Generates `num_bytes` of OS CSPRNG randomness encoded as lowercase hex.
#[must_use]
pub fn random_hex(num_bytes: usize) -> String {
    random_bytes(num_bytes).to_hex()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_nist_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn hmac_sha256_matches_rfc4231_vectors() {
        let key1 = [0x0b_u8; 20];
        assert_eq!(
            hmac_sha256_hex(&key1, b"Hi There"),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        assert_eq!(
            hmac_sha256_hex(b"Jefe", b"what do ya want for nothing?"),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn hkdf_sha256_matches_rfc5869_test_case_1() {
        let ikm = [0x0b_u8; 22];
        let salt: [u8; 13] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
        ];
        let info: [u8; 10] = [0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9];
        let okm = hkdf_sha256(&ikm, Some(&salt), &info, 42).unwrap();
        assert_eq!(
            okm.to_hex(),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
    }

    #[test]
    fn ct_eq_and_secret_bytes_redaction() {
        assert!(ct_eq(b"secret-token", b"secret-token"));
        assert!(!ct_eq(b"secret-token", b"secret-tokeN"));
        assert!(!ct_eq(b"short", b"longer"));

        let s = SecretBytes::new(b"top-secret".to_vec());
        let same = SecretBytes::new(b"top-secret".to_vec());
        let diff = SecretBytes::new(b"top-secreT".to_vec());
        assert_eq!(s, same);
        assert_ne!(s, diff);
        let dbg = format!("{s:?}");
        assert!(!dbg.contains("top-secret"));
        assert!(dbg.contains("REDACTED"));
    }
}
