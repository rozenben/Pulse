//! Dev/test platform attestation format (stand-in for Android Key
//! Attestation and Apple App Attest, DESIGN §4.2, §4.3, §6.8).
//!
//! The device simulator issues X.509 chains `leaf → intermediate → test
//! root`. The leaf carries one non-critical extension whose `extnValue` is a
//! DER OCTET STRING containing `JCS(description)`:
//!
//! * [`OID_ANDROID_KEY_DEV`] — [`AndroidKeyDescription`], modelled on the
//!   Android `KeyDescription` (attestation challenge, security levels,
//!   authorization lists, root of trust, application id). The leaf's subject
//!   public key **is** the ASK.
//! * [`OID_APP_ATTEST_DEV`] — [`AppAttestDescription`], modelled on Apple App
//!   Attest. The leaf key is the App Attest key; the ASK is bound through
//!   `nonce = SHA-256(authenticator_data ‖ client_data_hash)` with
//!   `client_data_hash = SHA-256(enrollment_challenge ‖ ASK SPKI)`.
//!
//! Both OIDs sit under the IANA documentation enterprise number 32473
//! (RFC 5612), so they can never collide with a real platform extension. The
//! test root is trusted only when `PULSE_ENV` is `dev` or `test`; production
//! config pins the real Google and Apple roots and never this one (INV-13).

use serde::{Deserialize, Serialize};

use crate::encoding::sha256;

/// Android-key-like extension OID: 1.3.6.1.4.1.32473.1.1.
pub const OID_ANDROID_KEY_DEV: &[u64] = &[1, 3, 6, 1, 4, 1, 32473, 1, 1];
/// App-Attest-like extension OID: 1.3.6.1.4.1.32473.1.2.
pub const OID_APP_ATTEST_DEV: &[u64] = &[1, 3, 6, 1, 4, 1, 32473, 1, 2];
/// Dotted forms of the OIDs above.
pub const OID_ANDROID_KEY_DEV_STR: &str = "1.3.6.1.4.1.32473.1.1";
pub const OID_APP_ATTEST_DEV_STR: &str = "1.3.6.1.4.1.32473.1.2";

/// `attestation.format` values.
pub const FORMAT_ANDROID_KEY_DEV: &str = "android-key-dev";
pub const FORMAT_APP_ATTEST_DEV: &str = "apple-appattest-dev";

/// Pulse application identity the dev attestations carry.
pub const DEV_ANDROID_PACKAGE: &str = "app.pulse.android";
pub const DEV_IOS_APP_ID: &str = "PULSEDEVTM.app.pulse.ios";
/// AAGUID App Attest uses in the development environment.
pub const APP_ATTEST_AAGUID_DEV: &[u8; 16] = b"appattestdevelop";

/// Android security level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SecurityLevel {
    Software,
    TrustedEnvironment,
    StrongBox,
}

/// Android authorization list (the subset the BAV checks, §4.3).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorizationList {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub purpose: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub algorithm: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ec_curve: Option<String>,
    /// Present (true) means the key is usable without user auth: rejected.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub no_auth_required: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub user_auth_type: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_timeout: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unlocked_device_required: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub invalidated_by_biometric_enrollment: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_of_trust: Option<RootOfTrust>,
    /// YYYYMM.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_patch_level: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation_application_id: Option<AttestationApplicationId>,
}

/// Verified boot state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RootOfTrust {
    /// `VERIFIED`, `SELF_SIGNED`, `UNVERIFIED` or `FAILED`.
    pub verified_boot_state: String,
    pub device_locked: bool,
}

/// Package name and signing-certificate digests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttestationApplicationId {
    pub package_name: String,
    /// b64url SHA-256 of the signing certificates.
    pub signature_digests: Vec<String>,
}

/// Android-key-like description in the leaf extension.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AndroidKeyDescription {
    pub attestation_version: u32,
    pub attestation_security_level: SecurityLevel,
    pub keymaster_security_level: SecurityLevel,
    /// b64url of the challenge passed to `setAttestationChallenge`.
    pub attestation_challenge: String,
    pub software_enforced: AuthorizationList,
    pub hardware_enforced: AuthorizationList,
}

/// App-Attest-like description in the leaf extension.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppAttestDescription {
    /// b64url `SHA-256(authenticator_data ‖ client_data_hash)`.
    pub nonce: String,
    pub app_id: String,
    /// `production` or `development`.
    pub environment: String,
    /// `secure_enclave` for a real device; `software` only in negative tests.
    pub key_storage: String,
}

/// Attestation object sent at enrollment (`/devices/enrollment/verify`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttestationObject {
    /// [`FORMAT_ANDROID_KEY_DEV`] or [`FORMAT_APP_ATTEST_DEV`].
    pub format: String,
    /// b64url DER certificates, leaf first; the root is not included.
    pub x5c: Vec<String>,
    /// App Attest only: b64url authenticator data
    /// (`rpIdHash(32) ‖ flags(1) ‖ counter(4 BE) ‖ aaguid(16) ‖ len(2 BE) ‖ key_id`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authenticator_data: Option<String>,
    /// App Attest only: b64url `SHA-256(App Attest public key SPKI)`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
}

/// `client_data_hash = SHA-256(enrollment_challenge ‖ ASK SPKI)` (§4.2).
pub fn app_attest_client_data_hash(challenge: &[u8], ask_spki: &[u8]) -> [u8; 32] {
    sha256(&[challenge, ask_spki].concat())
}

/// `nonce = SHA-256(authenticator_data ‖ client_data_hash)`.
pub fn app_attest_nonce(authenticator_data: &[u8], client_data_hash: &[u8; 32]) -> [u8; 32] {
    sha256(&[authenticator_data, client_data_hash.as_slice()].concat())
}

/// Build App Attest authenticator data.
pub fn app_attest_authenticator_data(app_id: &str, counter: u32, key_id: &[u8; 32]) -> Vec<u8> {
    let mut v = sha256(app_id.as_bytes()).to_vec();
    v.push(0x41); // UP | AT
    v.extend_from_slice(&counter.to_be_bytes());
    v.extend_from_slice(APP_ATTEST_AAGUID_DEV);
    v.extend_from_slice(&(key_id.len() as u16).to_be_bytes());
    v.extend_from_slice(key_id);
    v
}

/// DER OCTET STRING wrapping `content` (the extension's `extnValue` content).
pub fn der_octet_string(content: &[u8]) -> Vec<u8> {
    let mut v = vec![0x04];
    let n = content.len();
    if n < 0x80 {
        v.push(n as u8);
    } else if n <= 0xff {
        v.extend_from_slice(&[0x81, n as u8]);
    } else {
        assert!(n <= 0xffff, "extension too large");
        v.extend_from_slice(&[0x82, (n >> 8) as u8, n as u8]);
    }
    v.extend_from_slice(content);
    v
}

/// Inverse of [`der_octet_string`] (strict, minimal lengths).
pub fn parse_der_octet_string(der: &[u8]) -> Option<&[u8]> {
    let (&tag, rest) = der.split_first()?;
    if tag != 0x04 {
        return None;
    }
    let (&l0, rest) = rest.split_first()?;
    let (len, body) = match l0 {
        n if n < 0x80 => (n as usize, rest),
        0x81 => {
            let (&n, b) = rest.split_first()?;
            (n >= 0x80).then_some((n as usize, b))?
        }
        0x82 => {
            if rest.len() < 2 || rest[0] == 0 {
                return None;
            }
            (((rest[0] as usize) << 8) | rest[1] as usize, &rest[2..])
        }
        _ => return None,
    };
    (body.len() == len).then_some(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn octet_string_roundtrip() {
        for n in [0usize, 5, 127, 128, 255, 256, 4000] {
            let c = vec![7u8; n];
            let d = der_octet_string(&c);
            assert_eq!(parse_der_octet_string(&d), Some(c.as_slice()));
        }
        assert_eq!(
            parse_der_octet_string(&[0x04, 0x81, 0x05, 1, 2, 3, 4, 5]),
            None
        );
        assert_eq!(parse_der_octet_string(&[0x04, 0x02, 1]), None);
    }
}
