//! Pulse core: canonical payloads, digests and assertion verification.
//!
//! This single crate produces and verifies every signed object for the BAV,
//! the device simulator, the tests and (via WASM) the web client:
//!
//! * [`jcs`] — RFC 8785 canonicalization with strict (duplicate-free) parsing;
//! * [`ids`] — prefixed wire ids <-> UUIDv7 (D-28);
//! * [`encoding`] — base64url and `sha256:<hex>` (D-4);
//! * [`types`], [`payload`] — action/management/batch/grace payloads (§4.4, §5.4, §5.6.3);
//! * [`digest`] — `PULSE-AA-v1` / `PULSE-GA-v1` digests and signatures;
//! * [`sig`] — ECDSA P-256 with strict DER and the low-S rule (§4.6, D-11);
//! * [`content`] — `content_hash` builders (digest §3.3);
//! * [`envelope`] — the §11.2 wire envelope;
//! * [`sealed`] — Sealed Content `C`, padding, commitment, Key Capsule (§7.2, D-19);
//! * [`evidence`] — the §17.9 evidence tuple and byte-exact rebuild of `C`;
//! * [`cose`] — canonical COSE_Key storage form of credential keys;
//! * [`receipt`] — BAV receipt (`bav_receipt_sig`) format;
//! * [`ledger`] — hash-chained device ledger and its verifier (§6.7, D-21);
//! * [`ratchet`] — X3DH + Double Ratchet session layer for Key Capsules (§7.1, §7.4);
//! * [`verify`] — recipient checks 1–4 of §7.3 and grace-chain links (§5.6.3).

#![forbid(unsafe_code)]

pub mod attestation;
pub mod content;
pub mod cose;
pub mod digest;
pub mod encoding;
pub mod enrollment;
pub mod envelope;
pub mod error;
pub mod evidence;
pub mod ids;
pub mod jcs;
pub mod ledger;
pub mod payload;
pub mod ratchet;
pub mod receipt;
pub mod sealed;
pub mod sig;
pub mod types;
pub mod verify;

pub use digest::{DOMAIN_ACTION_ASSERTION, DOMAIN_GRACE_ASSERTION};
pub use encoding::Sha256Hash;
pub use error::{CoreError, Result};
pub use payload::PAYLOAD_VERSION;

/// Re-export of the P-256 ECDSA key types used throughout the API.
pub use p256::ecdsa::{SigningKey, VerifyingKey};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_separators_are_distinct_and_nul_terminated() {
        assert_ne!(DOMAIN_ACTION_ASSERTION, DOMAIN_GRACE_ASSERTION);
        assert_eq!(*DOMAIN_ACTION_ASSERTION.last().unwrap(), 0u8);
        assert_eq!(*DOMAIN_GRACE_ASSERTION.last().unwrap(), 0u8);
        assert_eq!(&DOMAIN_ACTION_ASSERTION[..11], b"PULSE-AA-v1");
    }
}
