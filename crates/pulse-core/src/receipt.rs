//! BAV receipts (`bav_receipt_sig`, §10.2) — tamper evidence over each stored
//! assertion row, verifiable by recipients, backups (§19 check 4) and the
//! offline auditor against the published BAV receipt key.
//!
//! ```text
//! receipt_digest = SHA-256("PULSE-BAV-RCPT-v1" ‖ 0x00 ‖ JCS({
//!     "v": 1, "assertion_id": "aa_…", "batch_index": 0,
//!     "digest": "sha256:…", "content_hash": "sha256:…",
//!     "verified_at": <ms> }))
//! bav_receipt_sig = ECDSA-P256(receipt key, prehash = receipt_digest), low-S DER
//! ```

use p256::ecdsa::{SigningKey, VerifyingKey};
use serde_json::json;

use crate::digest::domain_digest;
use crate::encoding::Sha256Hash;
use crate::error::Result;
use crate::ids::{IdKind, PulseId};
use crate::jcs;
use crate::sig;

/// Domain separator for BAV receipts.
pub const DOMAIN_RECEIPT: &[u8] = b"PULSE-BAV-RCPT-v1\x00";
/// Domain separator for BAV verification tokens (5-second, bound to digest).
pub const DOMAIN_VTOKEN: &[u8] = b"PULSE-BAV-VT-v1\x00";

/// What a receipt covers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptInput {
    pub assertion_id: String,
    pub batch_index: u32,
    /// AA digest (or GA digest for grace rows).
    pub digest: Sha256Hash,
    pub content_hash: Sha256Hash,
    /// BAV acceptance time, ms since the epoch.
    pub verified_at: i64,
}

impl ReceiptInput {
    /// Domain-separated digest that is signed.
    pub fn digest(&self) -> Result<Sha256Hash> {
        PulseId::parse_kind(&self.assertion_id, IdKind::Assertion)?;
        let v = json!({
            "v": 1,
            "assertion_id": self.assertion_id,
            "batch_index": self.batch_index,
            "digest": self.digest.to_wire(),
            "content_hash": self.content_hash.to_wire(),
            "verified_at": self.verified_at,
        });
        Ok(domain_digest(DOMAIN_RECEIPT, &jcs::canonicalize(&v)?))
    }
}

/// Sign a receipt (BAV only).
pub fn sign_receipt(sk: &SigningKey, input: &ReceiptInput) -> Result<Vec<u8>> {
    Ok(sig::sign_prehash(sk, input.digest()?.as_bytes()))
}

/// Verify a receipt (strict DER, low-S).
pub fn verify_receipt(vk: &VerifyingKey, input: &ReceiptInput, der: &[u8]) -> Result<()> {
    sig::verify_prehash_low_s(vk, input.digest()?.as_bytes(), der)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receipt_roundtrip_and_binding() {
        let sk = SigningKey::from_slice(&[9u8; 32]).unwrap();
        let input = ReceiptInput {
            assertion_id: PulseId::from_parts(IdKind::Assertion, 1_767_225_600_000, [1; 10])
                .to_wire(),
            batch_index: 0,
            digest: Sha256Hash::of(b"d"),
            content_hash: Sha256Hash::of(b"c"),
            verified_at: 1_767_225_600_123,
        };
        let s = sign_receipt(&sk, &input).unwrap();
        verify_receipt(sk.verifying_key(), &input, &s).unwrap();
        let mut other = input.clone();
        other.batch_index = 1;
        assert!(verify_receipt(sk.verifying_key(), &other, &s).is_err());
    }
}
