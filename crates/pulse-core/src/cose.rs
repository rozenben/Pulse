//! Storage form of credential public keys (`credentials.public_key_cose`).
//!
//! Every credential key (native ASK or WebAuthn) is stored as the canonical
//! CTAP2 COSE_Key for ES256 / P-256 (RFC 9053 §7.1.1), exactly 77 bytes:
//!
//! ```text
//! A5                      map(5)
//!   01 02                 kty: EC2
//!   03 26                 alg: ES256 (-7)
//!   20 01                 crv: P-256 (-1: 1)
//!   21 58 20 <x:32>       x   (-2)
//!   22 58 20 <y:32>       y   (-3)
//! ```
//!
//! The decoder accepts only this exact canonical layout, so one key has one
//! stored representation; converting authenticator-supplied keys into this
//! form is the enrollment verifier's job.

use p256::ecdsa::VerifyingKey;
use p256::EncodedPoint;

use crate::error::{CoreError, Result};

/// Length of the canonical COSE_Key.
pub const COSE_P256_LEN: usize = 77;

const HEADER: [u8; 7] = [0xA5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01];
const X_TAG: [u8; 3] = [0x21, 0x58, 0x20];
const Y_TAG: [u8; 3] = [0x22, 0x58, 0x20];

/// Encode a P-256 public key as the canonical COSE_Key.
pub fn encode_p256(vk: &VerifyingKey) -> Vec<u8> {
    let pt = vk.to_encoded_point(false);
    let mut out = Vec::with_capacity(COSE_P256_LEN);
    out.extend_from_slice(&HEADER);
    out.extend_from_slice(&X_TAG);
    out.extend_from_slice(pt.x().expect("uncompressed point has x"));
    out.extend_from_slice(&Y_TAG);
    out.extend_from_slice(pt.y().expect("uncompressed point has y"));
    out
}

/// Decode the canonical COSE_Key; the point must be on the curve.
pub fn decode_p256(bytes: &[u8]) -> Result<VerifyingKey> {
    let bad = |m: &str| CoreError::InvalidPublicKey(format!("COSE_Key: {m}"));
    if bytes.len() != COSE_P256_LEN {
        return Err(bad("wrong length"));
    }
    if bytes[..7] != HEADER || bytes[7..10] != X_TAG || bytes[42..45] != Y_TAG {
        return Err(bad("not the canonical ES256/P-256 EC2 layout"));
    }
    let mut sec1 = [0u8; 65];
    sec1[0] = 0x04;
    sec1[1..33].copy_from_slice(&bytes[10..42]);
    sec1[33..65].copy_from_slice(&bytes[45..77]);
    let pt = EncodedPoint::from_bytes(sec1).map_err(|_| bad("bad point"))?;
    VerifyingKey::from_encoded_point(&pt).map_err(|_| bad("point not on curve"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::SigningKey;

    #[test]
    fn roundtrip_and_strictness() {
        let sk = SigningKey::from_slice(&[7u8; 32]).unwrap();
        let vk = *sk.verifying_key();
        let c = encode_p256(&vk);
        assert_eq!(c.len(), COSE_P256_LEN);
        assert_eq!(decode_p256(&c).unwrap(), vk);
        let mut alg = c.clone();
        alg[4] = 0x38; // different alg
        assert!(decode_p256(&alg).is_err());
        let mut off = c.clone();
        off[76] ^= 1; // not on curve
        assert!(decode_p256(&off).is_err());
        assert!(decode_p256(&c[..76]).is_err());
    }
}
