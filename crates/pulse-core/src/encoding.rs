//! Base64url (no padding) and `sha256:<hex>` hash strings (digest §3.1, D-4).

use std::fmt;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use sha2::{Digest, Sha256};

use crate::error::{CoreError, Result};

/// Encode bytes as base64url without padding.
pub fn b64url_encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Decode canonical base64url without padding. Padding, the standard
/// alphabet, whitespace and non-zero trailing bits are all rejected, so every
/// byte string has exactly one accepted encoding.
pub fn b64url_decode(s: &str) -> Result<Vec<u8>> {
    let bytes = URL_SAFE_NO_PAD
        .decode(s)
        .map_err(|e| CoreError::InvalidBase64(e.to_string()))?;
    if b64url_encode(&bytes) != s {
        return Err(CoreError::InvalidBase64("non-canonical encoding".into()));
    }
    Ok(bytes)
}

/// Decode base64url that must be exactly `N` bytes long.
pub fn b64url_decode_fixed<const N: usize>(s: &str) -> Result<[u8; N]> {
    let v = b64url_decode(s)?;
    v.try_into().map_err(|v: Vec<u8>| {
        CoreError::InvalidBase64(format!("expected {N} bytes, got {}", v.len()))
    })
}

/// SHA-256 of `data`.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// A SHA-256 value. Wire form is `"sha256:" + 64 lowercase hex`; storage and
/// HKDF salts use the raw 32 bytes.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Sha256Hash(pub [u8; 32]);

impl Sha256Hash {
    /// Wire prefix.
    pub const PREFIX: &'static str = "sha256:";

    /// Hash `data`.
    pub fn of(data: &[u8]) -> Self {
        Sha256Hash(sha256(data))
    }

    /// Parse the canonical wire form (uppercase hex or a missing prefix is
    /// rejected).
    pub fn parse(s: &str) -> Result<Self> {
        let hexpart = s
            .strip_prefix(Self::PREFIX)
            .ok_or_else(|| CoreError::InvalidHash(format!("missing sha256: prefix in {s:?}")))?;
        if hexpart.len() != 64
            || !hexpart
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(CoreError::InvalidHash(format!(
                "expected 64 lowercase hex digits in {s:?}"
            )));
        }
        let mut out = [0u8; 32];
        hex::decode_to_slice(hexpart, &mut out)
            .map_err(|e| CoreError::InvalidHash(e.to_string()))?;
        Ok(Sha256Hash(out))
    }

    /// Raw bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Wire form.
    pub fn to_wire(&self) -> String {
        format!("{}{}", Self::PREFIX, hex::encode(self.0))
    }
}

impl fmt::Display for Sha256Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_wire())
    }
}

impl fmt::Debug for Sha256Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Sha256Hash({})", self.to_wire())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_roundtrip_and_strictness() {
        let h = Sha256Hash::of(b"abc");
        assert_eq!(
            h.to_wire(),
            "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(Sha256Hash::parse(&h.to_wire()).unwrap(), h);
        assert!(Sha256Hash::parse(&h.to_wire().to_uppercase()).is_err());
        assert!(Sha256Hash::parse(&h.to_wire()[7..]).is_err());
        assert!(Sha256Hash::parse("sha256:abcd").is_err());
        let upper = format!("sha256:{}", hex::encode_upper(h.0));
        assert!(Sha256Hash::parse(&upper).is_err());
    }

    #[test]
    fn b64url_is_canonical() {
        assert_eq!(b64url_encode(&[0xfb, 0xff]), "-_8");
        assert_eq!(b64url_decode("-_8").unwrap(), vec![0xfb, 0xff]);
        assert!(b64url_decode("-_8=").is_err(), "padding rejected");
        assert!(b64url_decode("+/8").is_err(), "std alphabet rejected");
        assert!(
            b64url_decode("-_9").is_err(),
            "non-zero trailing bits rejected"
        );
        assert!(b64url_decode_fixed::<3>("-_8").is_err());
        assert_eq!(b64url_decode_fixed::<2>("-_8").unwrap(), [0xfb, 0xff]);
    }
}
