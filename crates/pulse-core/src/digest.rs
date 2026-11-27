//! Domain-separated digests and assertion signatures (§4.4, §5.6.3).
//!
//! ```text
//! AA digest = SHA-256("PULSE-AA-v1" ‖ 0x00 ‖ JCS(payload))   // ASK assertions (single, batch, mgmt)
//! GA digest = SHA-256("PULSE-GA-v1" ‖ 0x00 ‖ JCS(payload))   // Grace Key messages
//! ```
//!
//! `action_hash` (§11, §18) is the AA digest.

use p256::ecdsa::{SigningKey, VerifyingKey};

use crate::encoding::{sha256, Sha256Hash};
use crate::error::Result;
use crate::jcs;
use crate::payload::{GracePayload, SignedPayload};
use crate::sig;

/// Domain separator for ASK Action Assertions (`PULSE-AA-v1` ‖ 0x00).
pub const DOMAIN_ACTION_ASSERTION: &[u8] = b"PULSE-AA-v1\x00";
/// Domain separator for Grace Key assertions (`PULSE-GA-v1` ‖ 0x00).
pub const DOMAIN_GRACE_ASSERTION: &[u8] = b"PULSE-GA-v1\x00";

/// `SHA-256(domain ‖ canonical_bytes)`.
pub fn domain_digest(domain: &[u8], canonical: &[u8]) -> Sha256Hash {
    let mut buf = Vec::with_capacity(domain.len() + canonical.len());
    buf.extend_from_slice(domain);
    buf.extend_from_slice(canonical);
    Sha256Hash(sha256(&buf))
}

/// Canonical bytes of an Action Assertion payload.
pub fn assertion_jcs(p: &SignedPayload) -> Vec<u8> {
    jcs::canonicalize(&p.to_value()).expect("typed payload canonicalizes")
}

/// Canonical bytes of a grace payload.
pub fn grace_jcs(p: &GracePayload) -> Vec<u8> {
    jcs::canonicalize(&p.to_value()).expect("typed payload canonicalizes")
}

/// AA digest (= `action_hash`) of a single, batch or management payload.
pub fn assertion_digest(p: &SignedPayload) -> Sha256Hash {
    domain_digest(DOMAIN_ACTION_ASSERTION, &assertion_jcs(p))
}

/// GA digest of a grace payload.
pub fn grace_digest(p: &GracePayload) -> Sha256Hash {
    domain_digest(DOMAIN_GRACE_ASSERTION, &grace_jcs(p))
}

/// Sign an Action Assertion payload natively (what a device does after the
/// biometric gate). Returns low-S DER.
pub fn sign_assertion(sk: &SigningKey, p: &SignedPayload) -> Vec<u8> {
    sig::sign_prehash(sk, assertion_digest(p).as_bytes())
}

/// Sign a grace payload with a Grace Key. Returns low-S DER.
pub fn sign_grace(gk: &SigningKey, p: &GracePayload) -> Vec<u8> {
    sig::sign_prehash(gk, grace_digest(p).as_bytes())
}

/// Verify a `pulse-native-v1` assertion signature; returns the digest.
pub fn verify_native_assertion(
    vk: &VerifyingKey,
    p: &SignedPayload,
    sig_der: &[u8],
) -> Result<Sha256Hash> {
    let d = assertion_digest(p);
    sig::verify_prehash_low_s(vk, d.as_bytes(), sig_der)?;
    Ok(d)
}

/// Verify a Grace Key signature; returns the digest.
pub fn verify_grace_assertion(
    gk: &VerifyingKey,
    p: &GracePayload,
    sig_der: &[u8],
) -> Result<Sha256Hash> {
    let d = grace_digest(p);
    sig::verify_prehash_low_s(gk, d.as_bytes(), sig_der)?;
    Ok(d)
}
