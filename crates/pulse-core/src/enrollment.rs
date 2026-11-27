//! Enrollment binding (DESIGN §6.8 step 4, digest §3.8).
//!
//! After one biometric prompt the ASK signs the enrollment challenge, the
//! E2EE public keys and the device metadata ([`EnrollmentBinding`]); the E2EE
//! identity key counter-signs the ASK public key ([`identity_xsig_message`]).
//! The BAV verifies both in addition to the platform attestation (§4.3).
//!
//! Encodings (fixed by this implementation, see docs/DECISIONS.md):
//!
//! ```text
//! binding_digest = SHA-256("PULSE-ENROLL-v1" ‖ 0x00 ‖ JCS(binding))   -- ASK ECDSA P-256, low-S, prehash
//! xsig_message   = "PULSE-E2EE-XSIG-v1" ‖ 0x00 ‖ ASK SPKI DER         -- Ed25519 by the identity key
//! spk_message    = "PULSE-SPK-v1" ‖ 0x00 ‖ key_id (u32 BE) ‖ X25519 pub -- Ed25519 by the identity key
//! ```
//!
//! E2EE public keys are written as `"ed25519:" + b64url(32 B)` and
//! `"x25519:" + b64url(32 B)` (the same style as `e_pub` in §18.4).

use ed25519_dalek::{Signature as EdSignature, VerifyingKey as EdVerifyingKey};
use serde::{Deserialize, Serialize};

use crate::digest::domain_digest;
use crate::encoding::{b64url_decode, b64url_decode_fixed, b64url_encode, Sha256Hash};
use crate::error::{malformed, CoreError, Result};
use crate::{jcs, sig};

/// Domain separator for the enrollment binding signature.
pub const DOMAIN_ENROLL_BINDING: &[u8] = b"PULSE-ENROLL-v1\x00";
/// Domain separator for the identity key's counter-signature over the ASK.
pub const DOMAIN_IDENTITY_XSIG: &[u8] = b"PULSE-E2EE-XSIG-v1\x00";
/// Domain separator for the signed prekey signature.
pub const DOMAIN_SIGNED_PREKEY: &[u8] = b"PULSE-SPK-v1\x00";
/// Binding format version.
pub const BINDING_VERSION: u32 = 1;

/// Native credential platform (`credentials.kind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Platform {
    #[serde(rename = "android_keystore")]
    AndroidKeystore,
    #[serde(rename = "ios_se")]
    IosSe,
}

impl Platform {
    pub fn as_str(self) -> &'static str {
        match self {
            Platform::AndroidKeystore => "android_keystore",
            Platform::IosSe => "ios_se",
        }
    }
}

/// The signed prekey (X25519), signed by the identity key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedPrekey {
    pub key_id: u32,
    /// `"x25519:" + b64url(32 B)`.
    pub public: String,
    /// b64url Ed25519 signature over [`signed_prekey_message`].
    pub signature: String,
}

/// E2EE public keys published after the credential leaves PENDING/HOLD.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct E2eeKeys {
    /// `"ed25519:" + b64url(32 B)`.
    pub identity_key: String,
    pub signed_prekey: SignedPrekey,
    /// MLS signature key, `"ed25519:" + b64url(32 B)`.
    pub mls_signature_key: String,
}

/// Device metadata covered by the binding signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceMetadata {
    pub model: String,
    pub os_version: String,
    pub app_version: String,
    pub name: String,
}

/// What the ASK signs at enrollment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollmentBinding {
    pub v: u32,
    /// b64url of the 32-byte enrollment challenge.
    pub enrollment_challenge: String,
    pub platform: Platform,
    /// b64url of the ASK P-256 SPKI DER.
    pub credential_public_key: String,
    pub e2ee: E2eeKeys,
    pub device: DeviceMetadata,
    /// RFC 7638 JWK thumbprint (b64url) of the DPoP key used for this device.
    pub dpop_jkt: String,
}

impl EnrollmentBinding {
    /// Structural validation (decodable keys, 32-byte challenge).
    pub fn validate(&self) -> Result<()> {
        if self.v != BINDING_VERSION {
            return malformed(format!("unsupported binding version {}", self.v));
        }
        b64url_decode_fixed::<32>(&self.enrollment_challenge)?;
        sig::public_key_from_spki(&b64url_decode(&self.credential_public_key)?)?;
        parse_tagged_key(&self.e2ee.identity_key, "ed25519")?;
        parse_tagged_key(&self.e2ee.mls_signature_key, "ed25519")?;
        parse_tagged_key(&self.e2ee.signed_prekey.public, "x25519")?;
        b64url_decode_fixed::<32>(&self.dpop_jkt)?;
        Ok(())
    }

    /// Canonical bytes (JCS).
    pub fn jcs(&self) -> Vec<u8> {
        let v = serde_json::to_value(self).expect("binding serializes");
        jcs::canonicalize(&v).expect("binding canonicalizes")
    }

    /// `SHA-256("PULSE-ENROLL-v1" ‖ 0x00 ‖ JCS(binding))`.
    pub fn digest(&self) -> Sha256Hash {
        domain_digest(DOMAIN_ENROLL_BINDING, &self.jcs())
    }

    /// Verify the ASK binding signature (low-S DER over the digest) and the
    /// identity key's counter-signature and the signed prekey signature.
    pub fn verify(&self, binding_sig_der: &[u8], identity_xsig: &[u8]) -> Result<()> {
        self.validate()?;
        let spki = b64url_decode(&self.credential_public_key)?;
        let vk = sig::public_key_from_spki(&spki)?;
        sig::verify_prehash_low_s(&vk, self.digest().as_bytes(), binding_sig_der)?;
        let id = ed_key(&self.e2ee.identity_key)?;
        ed_verify(&id, &identity_xsig_message(&spki), identity_xsig)?;
        let spk = &self.e2ee.signed_prekey;
        let spk_pub = parse_tagged_key(&spk.public, "x25519")?;
        ed_verify(
            &id,
            &signed_prekey_message(spk.key_id, &spk_pub),
            &b64url_decode(&spk.signature)?,
        )
    }
}

/// Domain separator for the WebAuthn enrollment binding.
pub const DOMAIN_ENROLL_WEB_BINDING: &[u8] = b"PULSE-ENROLL-WEB-v1\x00";

/// WebAuthn enrollment binding (this implementation, D-15). A WebAuthn
/// credential's public key only exists after `navigator.credentials.create`,
/// so the binding cannot contain it. Instead the registration ceremony's
/// `challenge` **is** [`WebEnrollmentBinding::digest`]: the one UV-verified
/// registration commits to the enrollment challenge, the E2EE public keys,
/// the device metadata and the DPoP key. The identity key then counter-signs
/// the new credential's SPKI ([`identity_xsig_message`]), which needs no
/// biometric prompt because E2EE keys are not gated (§7.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebEnrollmentBinding {
    pub v: u32,
    /// b64url of the 32-byte enrollment challenge.
    pub enrollment_challenge: String,
    /// Always `"webauthn"`.
    pub platform: String,
    pub e2ee: E2eeKeys,
    pub device: DeviceMetadata,
    /// RFC 7638 JWK thumbprint (b64url) of the DPoP key.
    pub dpop_jkt: String,
}

impl WebEnrollmentBinding {
    /// Structural validation.
    pub fn validate(&self) -> Result<()> {
        if self.v != BINDING_VERSION {
            return malformed(format!("unsupported binding version {}", self.v));
        }
        if self.platform != "webauthn" {
            return malformed("web binding platform must be \"webauthn\"");
        }
        b64url_decode_fixed::<32>(&self.enrollment_challenge)?;
        parse_tagged_key(&self.e2ee.identity_key, "ed25519")?;
        parse_tagged_key(&self.e2ee.mls_signature_key, "ed25519")?;
        parse_tagged_key(&self.e2ee.signed_prekey.public, "x25519")?;
        b64url_decode_fixed::<32>(&self.dpop_jkt)?;
        Ok(())
    }

    /// Canonical bytes (JCS).
    pub fn jcs(&self) -> Vec<u8> {
        let v = serde_json::to_value(self).expect("binding serializes");
        jcs::canonicalize(&v).expect("binding canonicalizes")
    }

    /// `SHA-256("PULSE-ENROLL-WEB-v1" ‖ 0x00 ‖ JCS(binding))`: the WebAuthn
    /// registration challenge.
    pub fn digest(&self) -> Sha256Hash {
        domain_digest(DOMAIN_ENROLL_WEB_BINDING, &self.jcs())
    }

    /// Verify the identity key's counter-signature over the credential SPKI
    /// and the signed prekey signature.
    pub fn verify_e2ee(&self, credential_spki: &[u8], identity_xsig: &[u8]) -> Result<()> {
        self.validate()?;
        let id = ed_key(&self.e2ee.identity_key)?;
        ed_verify(&id, &identity_xsig_message(credential_spki), identity_xsig)?;
        let spk = &self.e2ee.signed_prekey;
        let spk_pub = parse_tagged_key(&spk.public, "x25519")?;
        ed_verify(
            &id,
            &signed_prekey_message(spk.key_id, &spk_pub),
            &b64url_decode(&spk.signature)?,
        )
    }
}

/// Message the identity key signs over the ASK SPKI.
pub fn identity_xsig_message(ask_spki: &[u8]) -> Vec<u8> {
    [DOMAIN_IDENTITY_XSIG, ask_spki].concat()
}

/// Message the identity key signs over a signed prekey.
pub fn signed_prekey_message(key_id: u32, x25519_pub: &[u8; 32]) -> Vec<u8> {
    [DOMAIN_SIGNED_PREKEY, &key_id.to_be_bytes(), x25519_pub].concat()
}

/// Format a 32-byte key as `"<alg>:" + b64url`.
pub fn tagged_key(alg: &str, key: &[u8; 32]) -> String {
    format!("{alg}:{}", b64url_encode(key))
}

/// Parse `"<alg>:" + b64url(32 B)`.
pub fn parse_tagged_key(s: &str, alg: &str) -> Result<[u8; 32]> {
    let rest = s
        .strip_prefix(alg)
        .and_then(|r| r.strip_prefix(':'))
        .ok_or_else(|| CoreError::InvalidPublicKey(format!("expected {alg}: key")))?;
    b64url_decode_fixed::<32>(rest)
}

pub(crate) fn ed_key(s: &str) -> Result<EdVerifyingKey> {
    EdVerifyingKey::from_bytes(&parse_tagged_key(s, "ed25519")?)
        .map_err(|e| CoreError::InvalidPublicKey(e.to_string()))
}

pub(crate) fn ed_verify(vk: &EdVerifyingKey, msg: &[u8], sig: &[u8]) -> Result<()> {
    let s = EdSignature::from_slice(sig)
        .map_err(|_| CoreError::SignatureInvalid("bad Ed25519 signature encoding".into()))?;
    vk.verify_strict(msg, &s)
        .map_err(|_| CoreError::SignatureInvalid("Ed25519 signature does not verify".into()))
}
