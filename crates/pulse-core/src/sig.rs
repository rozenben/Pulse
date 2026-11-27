//! ECDSA P-256 signing and verification (DESIGN §4.6 step 6, D-11).
//!
//! * Signatures are ASN.1 DER. Parsing is strict: the input must be the
//!   unique DER encoding of `(r, s)` (no BER long-form lengths, no padding
//!   zeros, no trailing bytes).
//! * Native ASK and Grace Key signatures must be low-S; a high-S signature is
//!   rejected outright even though it is mathematically valid.
//! * WebAuthn signatures come from third-party authenticators that may emit
//!   high-S, so they are normalized to low-S before verification.
//! * Native signing uses the 32-byte `digest` directly as the ECDSA message
//!   hash (no double hashing, D-1).

use p256::ecdsa::signature::hazmat::{PrehashSigner, PrehashVerifier};
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use p256::pkcs8::DecodePublicKey;

use crate::error::{CoreError, Result};

/// Parse a P-256 public key from SubjectPublicKeyInfo DER.
pub fn public_key_from_spki(der: &[u8]) -> Result<VerifyingKey> {
    VerifyingKey::from_public_key_der(der).map_err(|e| CoreError::InvalidPublicKey(e.to_string()))
}

/// Parse a P-256 public key from SEC1 (uncompressed or compressed) bytes.
pub fn public_key_from_sec1(bytes: &[u8]) -> Result<VerifyingKey> {
    VerifyingKey::from_sec1_bytes(bytes).map_err(|e| CoreError::InvalidPublicKey(e.to_string()))
}

/// Encode a public key as SubjectPublicKeyInfo DER.
pub fn public_key_to_spki(vk: &VerifyingKey) -> Vec<u8> {
    // SEQUENCE { SEQUENCE { id-ecPublicKey, prime256v1 }, BIT STRING (uncompressed point) }
    const PREFIX: [u8; 26] = [
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
    ];
    let point = vk.to_encoded_point(false);
    let mut out = PREFIX.to_vec();
    out.extend_from_slice(point.as_bytes());
    out
}

/// Parse a DER signature, requiring the canonical encoding.
pub fn parse_der_strict(der: &[u8]) -> Result<Signature> {
    let sig = Signature::from_der(der)
        .map_err(|_| CoreError::SignatureInvalid("not a DER ECDSA signature".into()))?;
    if sig.to_der().as_bytes() != der {
        return Err(CoreError::SignatureInvalid("non-canonical DER".into()));
    }
    Ok(sig)
}

/// True if `s > n/2`.
pub fn is_high_s(sig: &Signature) -> bool {
    sig.normalize_s().is_some()
}

/// Verify a native (ASK) or Grace Key signature whose message hash is
/// `digest`. Rejects non-canonical DER and high-S.
pub fn verify_prehash_low_s(vk: &VerifyingKey, digest: &[u8; 32], der: &[u8]) -> Result<()> {
    let sig = parse_der_strict(der)?;
    if is_high_s(&sig) {
        return Err(CoreError::SignatureInvalid(
            "high-S signature rejected".into(),
        ));
    }
    vk.verify_prehash(digest, &sig)
        .map_err(|_| CoreError::SignatureInvalid("signature does not verify".into()))
}

/// Verify a WebAuthn-style signature over `message` (SHA-256 applied by the
/// verifier). High-S is normalized to low-S first; DER must be canonical.
pub fn verify_message_normalizing(vk: &VerifyingKey, message: &[u8], der: &[u8]) -> Result<()> {
    let sig = parse_der_strict(der)?;
    let sig = sig.normalize_s().unwrap_or(sig);
    vk.verify(message, &sig)
        .map_err(|_| CoreError::SignatureInvalid("signature does not verify".into()))
}

/// Sign `digest` as the message hash, returning canonical low-S DER.
pub fn sign_prehash(sk: &SigningKey, digest: &[u8; 32]) -> Vec<u8> {
    let sig: Signature = sk.sign_prehash(digest).expect("32-byte prehash signs");
    let sig = sig.normalize_s().unwrap_or(sig);
    sig.to_der().as_bytes().to_vec()
}

/// Return the other (high-S/low-S) twin of a signature: `(r, n - s)`.
/// Used by tests and vectors to exercise the low-S rule.
pub fn flip_s(der: &[u8]) -> Result<Vec<u8>> {
    let sig = parse_der_strict(der)?;
    let (r, s) = sig.split_scalars();
    let neg_s = -(*s);
    let flipped = Signature::from_scalars(r.to_bytes(), neg_s.to_bytes())
        .map_err(|_| CoreError::SignatureInvalid("cannot flip s".into()))?;
    Ok(flipped.to_der().as_bytes().to_vec())
}

/// Normalize a DER signature to low-S (canonical DER out).
pub fn normalize_low_s(der: &[u8]) -> Result<Vec<u8>> {
    let sig = parse_der_strict(der)?;
    Ok(sig
        .normalize_s()
        .unwrap_or(sig)
        .to_der()
        .as_bytes()
        .to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encoding::sha256;

    fn key() -> SigningKey {
        SigningKey::from_bytes(&sha256(b"pulse-core sig unit test key").into()).unwrap()
    }

    #[test]
    fn low_s_rule() {
        let sk = key();
        let vk = *sk.verifying_key();
        let d = sha256(b"digest");
        let low = sign_prehash(&sk, &d);
        verify_prehash_low_s(&vk, &d, &low).unwrap();
        let high = flip_s(&low).unwrap();
        assert!(is_high_s(&parse_der_strict(&high).unwrap()));
        assert!(matches!(
            verify_prehash_low_s(&vk, &d, &high),
            Err(CoreError::SignatureInvalid(_))
        ));
        assert_eq!(normalize_low_s(&high).unwrap(), low);
    }

    #[test]
    fn webauthn_normalizes() {
        let sk = key();
        let vk = *sk.verifying_key();
        let msg = b"authData||hash(cdj)";
        let sig: Signature = p256::ecdsa::signature::Signer::sign(&sk, msg);
        let der = sig.to_der().as_bytes().to_vec();
        let other = flip_s(&der).unwrap();
        verify_message_normalizing(&vk, msg, &der).unwrap();
        verify_message_normalizing(&vk, msg, &other).unwrap();
        assert!(verify_message_normalizing(&vk, b"other", &der).is_err());
    }

    #[test]
    fn strict_der() {
        let sk = key();
        let d = sha256(b"x");
        let mut der = sign_prehash(&sk, &d);
        der.push(0); // trailing byte
        assert!(parse_der_strict(&der).is_err());
        der.pop();
        // BER long-form length for the outer SEQUENCE.
        let mut ber = vec![0x30, 0x81, der[1]];
        ber.extend_from_slice(&der[2..]);
        assert!(parse_der_strict(&ber).is_err());
        assert!(parse_der_strict(&[]).is_err());
    }

    #[test]
    fn spki_roundtrip() {
        let vk = *key().verifying_key();
        let der = public_key_to_spki(&vk);
        assert_eq!(public_key_from_spki(&der).unwrap(), vk);
        assert!(public_key_from_spki(&der[1..]).is_err());
    }
}
