//! 1:1 E2EE session layer for Key Capsule transport (DESIGN §7.1, §7.2, §7.4).
//!
//! * [`bundle`] — prekey bundles served by the Key Directory and their
//!   client-side verification against the device ledger (the identity key
//!   must be the ledgered one and must counter-sign the ledgered ASK);
//! * [`x3dh`] — X3DH key agreement (Signal spec, with the Ed25519 identity
//!   key converted to X25519, see docs/DEVIATIONS.md);
//! * [`session`] — the Double Ratchet (Signal spec) with bounded skipped
//!   message keys for out-of-order delivery;
//! * [`store`] — a device's session store: identity, signed and one-time
//!   prekeys, sessions per peer credential, and capsule encrypt/decrypt.
//!
//! Every state transition is transactional: decryption runs on a copy of the
//! session and commits only after the AEAD verifies, so a forged, replayed
//! or truncated message never advances (or corrupts) the ratchet. Capsules
//! can only be encrypted for an assertion that the device's own ASK (or the
//! chain's Grace Key) has already signed (§7.2 order: seal, sign, then
//! encrypt capsules).
//!
//! Fixed encodings (this implementation):
//!
//! ```text
//! SK      = HKDF-SHA256(salt = 0^32, ikm = 0xFF^32 ‖ DH1 ‖ DH2 ‖ DH3 [‖ DH4], info = "PULSE-X3DH-v1")
//! AD      = "PULSE-X3DH-AD-v1" ‖ 0x00 ‖ IK_init ‖ IK_resp ‖ len8 ‖ cred_init ‖ len8 ‖ cred_resp
//! KDF_RK  = HKDF-SHA256(salt = rk, ikm = dh_out, info = "PULSE-DR-RK-v1") → rk' ‖ ck   (64 B)
//! KDF_CK  = mk = HMAC(ck, 0x01), ck' = HMAC(ck, 0x02)
//! msg key = HKDF-SHA256(salt = 0^32, ikm = mk, info = "PULSE-DR-MK-v1") → key(32) ‖ nonce(24)
//! AEAD    = XChaCha20-Poly1305(key, nonce, capsule bytes, aad = AD ‖ JCS(header))
//! ```

pub mod bundle;
pub mod session;
pub mod store;
pub mod x3dh;

use std::fmt;

use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::Sha256;
use x25519_dalek::{PublicKey as XPublic, StaticSecret};
use zeroize::Zeroize;

use crate::encoding::{b64url_decode_fixed, b64url_encode};
use crate::enrollment::{parse_tagged_key, tagged_key};
use crate::error::{CoreError, Result};

pub use bundle::{OneTimePrekey, PeerIdentity, PrekeyBundle};
pub use session::{RatchetHeader, RatchetMessage, Session};
pub use store::SessionStore;
pub use x3dh::PrekeyHeader;

/// Ratchet message format version.
pub const RATCHET_VERSION: u32 = 1;
/// Maximum message keys skipped within one chain (Signal `MAX_SKIP`).
pub const MAX_SKIP: u32 = 1000;
/// Maximum skipped message keys retained per session.
pub const MAX_SKIPPED_TOTAL: usize = 2000;

pub(crate) const INFO_X3DH: &[u8] = b"PULSE-X3DH-v1";
pub(crate) const DOMAIN_AD: &[u8] = b"PULSE-X3DH-AD-v1\x00";
pub(crate) const INFO_RK: &[u8] = b"PULSE-DR-RK-v1";
pub(crate) const INFO_MK: &[u8] = b"PULSE-DR-MK-v1";

pub(crate) fn ratchet_err<T>(msg: impl Into<String>) -> Result<T> {
    Err(CoreError::Ratchet(msg.into()))
}

/// 32 secret bytes, b64url on disk, redacted in `Debug`, zeroized on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct Key32(pub [u8; 32]);

impl Key32 {
    pub fn random() -> Self {
        let mut b = [0u8; 32];
        OsRng.fill_bytes(&mut b);
        Key32(b)
    }
}

impl Drop for Key32 {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for Key32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Key32(<redacted>)")
    }
}

impl Serialize for Key32 {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(&b64url_encode(&self.0))
    }
}

impl<'de> Deserialize<'de> for Key32 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        b64url_decode_fixed::<32>(&s)
            .map(Key32)
            .map_err(serde::de::Error::custom)
    }
}

/// X25519 public key of a secret.
pub fn x25519_public(secret: &[u8; 32]) -> [u8; 32] {
    XPublic::from(&StaticSecret::from(*secret)).to_bytes()
}

/// X25519 DH; refuses non-contributory (low-order) results.
pub(crate) fn dh(secret: &[u8; 32], public: &[u8; 32]) -> Result<[u8; 32]> {
    let shared = StaticSecret::from(*secret).diffie_hellman(&XPublic::from(*public));
    if !shared.was_contributory() {
        return ratchet_err("non-contributory X25519 public key");
    }
    Ok(shared.to_bytes())
}

/// The X25519 secret of an Ed25519 identity seed (RFC 8032 expanded scalar).
pub(crate) fn identity_dh_secret(ed25519_seed: &[u8; 32]) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(ed25519_seed).to_scalar_bytes()
}

/// The X25519 (Montgomery) form of an Ed25519 identity public key.
pub(crate) fn identity_dh_public(ed25519_pub: &[u8; 32]) -> Result<[u8; 32]> {
    let vk = ed25519_dalek::VerifyingKey::from_bytes(ed25519_pub)
        .map_err(|e| CoreError::InvalidPublicKey(e.to_string()))?;
    if vk.is_weak() {
        return Err(CoreError::InvalidPublicKey("weak identity key".into()));
    }
    Ok(vk.to_montgomery().to_bytes())
}

/// Ed25519 public key of an identity seed.
pub(crate) fn identity_public(ed25519_seed: &[u8; 32]) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(ed25519_seed)
        .verifying_key()
        .to_bytes()
}

pub(crate) fn hkdf(salt: &[u8], ikm: &[u8], info: &[u8], out: &mut [u8]) {
    Hkdf::<Sha256>::new(Some(salt), ikm)
        .expand(info, out)
        .expect("HKDF output length is valid");
}

pub(crate) fn x_tag(k: &[u8; 32]) -> String {
    tagged_key("x25519", k)
}

pub(crate) fn parse_x(s: &str) -> Result<[u8; 32]> {
    parse_tagged_key(s, "x25519")
}

pub(crate) fn parse_ed(s: &str) -> Result<[u8; 32]> {
    parse_tagged_key(s, "ed25519")
}
